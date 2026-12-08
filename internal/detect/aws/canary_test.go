package aws

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/teemow/patty/internal/detect"
)

// canaryAccount is a canarytokens.org account from the list, and
// otherAccount one of another canary service.
const (
	canaryAccount = "171436882533"
	otherAccount  = "044858866125"
)

// canaryKey builds a key id of the given account at runtime.
func canaryKey(t *testing.T, account string) string {
	t.Helper()
	n, err := strconv.ParseUint(account, 10, 64)
	if err != nil || len(account) != 12 {
		t.Fatalf("not a twelve-digit account id: %q", account)
	}
	return keyFor(n)
}

func TestFindMarksEveryCanaryAccount(t *testing.T) {
	if len(canaryAccounts) != 26 {
		t.Fatalf("%d canary accounts; update the docs with the list", len(canaryAccounts))
	}
	for account, service := range canaryAccounts {
		if service != canarytokensOrg && service != otherCanary {
			t.Errorf("%s: unexpected service %q", account, service)
		}
		id := canaryKey(t, account)
		got := find([]byte("aws_access_key_id = " + id + "\naws_secret_access_key = " + mixed + "\n"))
		want := "account " + account + ", canary token (" + service + "), key pair"
		if len(got) != 1 || !got[0].Canary || got[0].Attribution != want || got[0].Secret != mixed {
			t.Errorf("%s: want a canary key pair attributed %q, got %+v", account, want, got)
		}
		temporary := find([]byte("ASIA" + id[prefixLen:]))
		if len(temporary) != 1 || temporary[0].Kind != KindTemporaryKey || !temporary[0].Canary {
			t.Errorf("%s: a temporary key of the account is a canary too: %+v", account, temporary)
		}
	}
	for _, id := range []string{akia(), asia(), keyFor(123456789012)} {
		if got := find([]byte(id)); len(got) != 1 || got[0].Canary || strings.Contains(got[0].Attribution, "canary") {
			t.Errorf("%s is no canary: %+v", id, got)
		}
	}
}

func TestCanaryKeysAreNeverSent(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		t.Errorf("a canary key was sent: %s %s", r.Method, r.URL)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(srv.Close)
	p := &Provider{STSURL: srv.URL, IAMURL: srv.URL, Client: srv.Client()}
	ctx := context.Background()
	id, other := canaryKey(t, canaryAccount), canaryKey(t, otherAccount)
	// Token.Canary is left unset: the provider decodes the account itself
	// and does not depend on how the token was built.
	cases := []struct {
		name    string
		tok     detect.Token
		service string
	}{
		{"key pair", pairOf(KindAccessKey, id, mixed), canarytokensOrg},
		{"key id only", detect.Token{Kind: KindAccessKey, Value: id}, canarytokensOrg},
		{"temporary key", pairOf(KindTemporaryKey, "ASIA"+id[prefixLen:], mixed+"\n"+long), canarytokensOrg},
		{"other canary service", pairOf(KindAccessKey, other, mixed), otherCanary},
	}
	for _, c := range cases {
		v := p.Verify(ctx, c.tok)
		if want := "canary token (" + c.service + "): not verified, verifying would fire its alert"; v.Status != detect.StatusCanary || v.Detail != want {
			t.Errorf("%s: verify %+v, want canary with %q", c.name, v, want)
		}
		err := p.Revoke(ctx, []detect.Token{c.tok})
		if err == nil || !strings.Contains(err.Error(), "canary token ("+c.service+"), not sent anywhere; leave it live") {
			t.Errorf("%s: revoke %v", c.name, err)
		}
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("%d requests for canary keys, want none", n)
	}
}

func TestCanaryARN(t *testing.T) {
	for arn, want := range map[string]bool{
		"arn:aws:iam::123456789012:user/canarytokens.com@@example":      true,
		"arn:aws:iam::123456789012:user/path/canarytokens.com@@example": true,
		"arn:aws:iam::123456789012:user/alice":                          false,
		"arn:aws:iam::123456789012:user/canarytokens.com":               false,
		"arn:aws:sts::123456789012:assumed-role/canarytokens.com@@x/s":  false,
		"arn:aws:iam::123456789012:root":                                false,
		"":                                                              false,
	} {
		if got := canaryARN(arn); got != want {
			t.Errorf("canaryARN(%q) = %v", arn, got)
		}
	}
}
