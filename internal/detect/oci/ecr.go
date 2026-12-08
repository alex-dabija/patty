package oci

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/teemow/patty/internal/detect"
)

// ecrLifetime is what an ECR login's attribution says about its password,
// which lives twelve hours: when it expired or expires, read from the
// password itself, or only that it is temporary when the password is not
// one ECR minted.
func ecrLifetime(password string, now time.Time) string {
	expires, ok := ecrExpiry(password)
	switch {
	case !ok:
		return "temporary: expires within 12 hours of being minted"
	case !expires.After(now):
		return "expired on " + day(expires)
	}
	return "temporary: expires " + minute(expires)
}

// ecrExpiry reads the expiry an ECR password carries in the clear. The
// password GetAuthorizationToken returns, for a private registry and for
// public.ecr.aws alike, is the base64 of a JSON document: a payload and a
// data key only ECR can decrypt, a version, the type DATA_KEY, and the
// expiration in Unix seconds, which ECR checks before anything else.
func ecrExpiry(password string) (time.Time, bool) {
	raw, ok := unbase64(password)
	if !ok {
		return time.Time{}, false
	}
	var doc struct {
		Payload    string `json:"payload"`
		Expiration int64  `json:"expiration"`
	}
	if json.Unmarshal(raw, &doc) != nil || doc.Payload == "" || doc.Expiration <= 0 {
		return time.Time{}, false
	}
	return time.Unix(doc.Expiration, 0), true
}

// ecrLogin checks an ECR login. A password past the expiry it carries is
// revoked without asking: ECR refuses it before reading anything else.
// Otherwise the password goes where a pull would send it and where ECR
// judges it, /v2/: as HTTP Basic on a private registry, and on
// public.ecr.aws, whose token endpoint wraps any login in a token without
// checking it, as that token. ECR answers 200 to a live password, 403 to an
// expired one and 400 to one it cannot read; any other answer, a 403 that
// does not say the password expired among them, is no verdict.
func (p *Provider) ecrLogin(ctx context.Context, host, user, password string) detect.Verification {
	expires, known := ecrExpiry(password)
	if known && !expires.After(time.Now()) {
		return detect.Verification{Status: detect.StatusRevoked, Detail: "expired on " + day(expires) + "; ECR refuses an expired token before reading it"}
	}
	target, v, ok := p.challenge(ctx, host)
	if !ok {
		return v
	}
	authorization := basicAuth(user, password)
	if target != p.v2(host) {
		status, token, err := p.token(ctx, target, authorization)
		if err != nil {
			return unknown(err.Error())
		}
		if token == "" {
			return unknown(fmt.Sprintf("HTTP %d without a token from the token endpoint of %s", status, host))
		}
		authorization = "Bearer " + token
	}
	resp, err := p.get(ctx, p.v2(host), authorization)
	if err != nil {
		return unknown(err.Error())
	}
	defer func() { _ = resp.Body.Close() }()
	switch resp.StatusCode {
	case http.StatusOK:
		v := detect.Verification{Status: detect.StatusActive, Detail: host + ", user " + user}
		if known {
			v.Expires = minute(expires)
		}
		return v
	case http.StatusUnauthorized:
		return detect.Verification{Status: detect.StatusRevoked}
	}
	message := ecrDenial(resp.Body)
	if rejected(resp.StatusCode, message) {
		return detect.Verification{Status: detect.StatusRevoked, Detail: host + " rejects it: " + message}
	}
	detail := fmt.Sprintf("HTTP %d from %s/v2/", resp.StatusCode, host)
	if message != "" {
		detail += ": " + message
	}
	return unknown(detail)
}

// rejected reports whether ECR's answer at /v2/ is one of its two
// explicit rejections of a password: 403 because it expired, 400 because it
// is not a password ECR can read.
func rejected(status int, message string) bool {
	lower := strings.ToLower(message)
	switch status {
	case http.StatusForbidden:
		return strings.Contains(lower, "token has expired")
	case http.StatusBadRequest:
		return strings.Contains(lower, "token is invalid")
	}
	return false
}

// ecrDenial reads the message of the DENIED error ECR explains a refusal
// with: {"errors":[{"code":"DENIED","message":"Your authorization token has
// expired. Reauthenticate and try again."}]}.
func ecrDenial(body io.Reader) string {
	var r struct {
		Errors []struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"errors"`
	}
	if json.Unmarshal(detect.ReadBody(body, 1<<16), &r) != nil {
		return ""
	}
	for _, e := range r.Errors {
		if e.Code == "DENIED" && e.Message != "" {
			return strings.TrimSpace(e.Message)
		}
	}
	return ""
}

func day(t time.Time) string    { return t.UTC().Format("2006-01-02") }
func minute(t time.Time) string { return t.UTC().Format("2006-01-02 15:04") + " UTC" }
