package scan

import (
	"context"
	"encoding/base32"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/teemow/patty/internal/detect"
	"github.com/teemow/patty/internal/detect/aws"
)

// awsKeyOf builds, at runtime, an access key id that decodes to account:
// the account id shifted left by seven bits in the first six bytes of the
// base32 body.
func awsKeyOf(account uint64) string {
	var raw [10]byte
	v := account << 7
	for i := 5; i >= 0; i-- {
		raw[i] = byte(v)
		v >>= 8
	}
	return "AKIA" + base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw[:])
}

// fakeCanarySTS answers every sts:GetCallerIdentity with a canarytokens.org
// user, and records the key id each request was signed with.
func fakeCanarySTS(t *testing.T) (*detect.Registry, func() []string) {
	t.Helper()
	var (
		mu   sync.Mutex
		sent []string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		keyID, _, _ := strings.Cut(strings.TrimPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential="), "/")
		mu.Lock()
		sent = append(sent, keyID)
		mu.Unlock()
		w.Header().Set("Content-Type", "text/xml")
		_, _ = fmt.Fprint(w, `<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><GetCallerIdentityResult><Arn>arn:aws:iam::123456789012:user/canarytokens.com@@example</Arn><UserId>AIDATEST</UserId><Account>123456789012</Account></GetCallerIdentityResult><ResponseMetadata><RequestId>r</RequestId></ResponseMetadata></GetCallerIdentityResponse>`)
	}))
	t.Cleanup(srv.Close)
	registry := detect.NewRegistry(&aws.Provider{STSURL: srv.URL, IAMURL: srv.URL, Client: srv.Client()})
	return registry, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), sent...)
	}
}

func TestVerifyMarksCanariesAndKeepsThemFromRevocation(t *testing.T) {
	ctx := context.Background()
	registry, sent := fakeCanarySTS(t)
	secret := strings.Repeat("Ab1+", 10)
	listed := awsKeyOf(171436882533) // a canarytokens.org account
	named := awsKeyOf(123456789012)  // an account patty does not know
	dir := t.TempDir()
	write(t, filepath.Join(dir, "listed.md"), "aws_access_key_id = "+listed+"\naws_secret_access_key = "+secret+"\n")
	write(t, filepath.Join(dir, "named.md"), "aws_access_key_id = "+named+"\naws_secret_access_key = "+secret+"\n")

	unverified, err := scanDir(ctx, "docs", dir, Options{Providers: registry, Workers: 1})
	if err != nil || len(unverified.Findings) != 2 {
		t.Fatalf("%v: %+v", err, unverified.Findings)
	}
	for _, f := range unverified.Findings {
		if want := f.Token == listed; f.Canary != want || f.Verification != nil {
			t.Errorf("without --verify only the shape tells, and only for the listed account: %+v", f)
		}
	}

	res, err := scanDir(ctx, "docs", dir, Options{Providers: registry, Workers: 1, Verify: true})
	if err != nil || len(res.Findings) != 2 {
		t.Fatalf("%v: %+v", err, res.Findings)
	}
	if got := sent(); len(got) != 1 || got[0] != named {
		t.Fatalf("only the key of the unknown account may be sent, got %v", got)
	}
	for _, f := range res.Findings {
		if !f.Canary || f.Verification == nil || f.Verification.Status != detect.StatusCanary || f.Active() {
			t.Errorf("both keys are canaries: %+v", f)
		}
	}
	results := []Result{res}
	if cands := Revocable(results, registry); len(cands) != 0 {
		t.Fatalf("a canary is never revocable: %+v", cands)
	}
	if s := Summarize(results); s.Tokens != 2 || s.Active != 0 || s.Canaries != 2 {
		t.Fatalf("summary: %+v", s)
	}
}

func TestMergeKeepsTheCanaryMark(t *testing.T) {
	plain := Finding{Kind: aws.KindAccessKey, Fingerprint: "k", Token: "id"}
	canary := plain
	canary.Canary = true
	for _, order := range [][]Finding{{plain, canary}, {canary, plain}} {
		m := Merge([]Result{{Findings: order[:1]}, {Findings: order[1:]}})
		if len(m) != 1 || !m[0].Canary || !m[0].Detected().Canary {
			t.Fatalf("Merge = %+v", m)
		}
	}
}
