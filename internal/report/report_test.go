package report

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"

	"github.com/teemow/patty/internal/detect"
	"github.com/teemow/patty/internal/detect/aws"
	"github.com/teemow/patty/internal/detect/github"
	"github.com/teemow/patty/internal/detect/providers"
	"github.com/teemow/patty/internal/detect/slack"
	"github.com/teemow/patty/internal/detect/sops"
	"github.com/teemow/patty/internal/gitrepo"
	"github.com/teemow/patty/internal/scan"
	"github.com/teemow/patty/internal/source"
)

var registry = providers.Default()

func sample() []scan.Result {
	active := &detect.Verification{Status: detect.StatusActive, Detail: "user patty"}
	commit := &gitrepo.Commit{SHA: "c7655d84dc84a8ac407f36d3cbc562f50e5dfe8a", Author: "Patty", Date: "2026-09-10T11:47:06+02:00", Subject: "add env"}
	return []scan.Result{
		{
			Target: "acme/app",
			Findings: []scan.Finding{
				{Provider: "GitHub", Kind: github.KindOAuth, Fingerprint: "bbbb", Token: "gho_SECRET", Redacted: "gho_S…T", ChecksumVerified: true,
					Locations: []scan.Location{{Repo: "acme/app", Path: "deploy.sh", Line: 3, ObjectType: "blob", Commit: commit, Refs: []string{"refs/heads/main", "refs/pull/7/head", "refs/pull/7/merge", "refs/tags/v1"}}}},
				{Provider: "GitHub", Kind: github.KindPAT, Fingerprint: "aaaa", Token: "ghp_SECRET", Redacted: "ghp_S…T", ChecksumVerified: true, Verification: active,
					Locations: []scan.Location{{Repo: "acme/app", Path: ".env", Line: 1, ObjectType: "blob", Commit: commit, Orphaned: true, Rewrite: "force-pushed away from main on 2026-09-10"}}},
			},
			Stats: scan.Stats{Scanned: 10, Bytes: 2048},
		},
		{
			Target: "acme/lib",
			Findings: []scan.Finding{
				{Provider: "GitHub", Kind: github.KindPAT, Fingerprint: "aaaa", Token: "ghp_SECRET", Redacted: "ghp_S…T", ChecksumVerified: true, Verification: active,
					Locations: []scan.Location{{Repo: "acme/lib", ObjectType: "commit", Commit: commit, Refs: []string{"refs/heads/dev"}}}},
			},
		},
		{Target: "acme/huge", Skipped: true, Err: errors.New("disk budget: too big"), Error: "disk budget: too big"},
	}
}

func TestTextRequiresProviders(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("a nil registry is a programming error and must panic")
		}
	}()
	Text(io.Discard, sample(), Options{})
}

func TestTextMergesAcrossReposAndRedacts(t *testing.T) {
	var buf bytes.Buffer
	Text(&buf, sample(), Options{Providers: registry})
	out := buf.String()
	if strings.Contains(out, "SECRET") {
		t.Fatalf("secrets must be redacted:\n%s", out)
	}
	if !strings.Contains(out, "2 credentials found (1 active)") || !strings.Contains(out, "in 3 repositories, 1 skipped") {
		t.Fatalf("header wrong:\n%s", out)
	}
	// The active token comes first and lists both repositories.
	if strings.Index(out, "ACTIVE") > strings.Index(out, "unverified") {
		t.Fatalf("active token must be listed first:\n%s", out)
	}
	for _, want := range []string{"acme/app  .env:1", "acme/lib  commit message", "orphaned", "force-pushed away from main", "on main, tag v1, PR #7", "c7655d84 2026-09-10 Patty"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}

	buf.Reset()
	Text(&buf, sample(), Options{Providers: registry, ShowSecrets: true})
	if !strings.Contains(buf.String(), "ghp_SECRET") {
		t.Fatal("--show-secrets must print the value")
	}

	buf.Reset()
	Text(&buf, nil, Options{Providers: registry})
	if !strings.Contains(buf.String(), "No credentials found") {
		t.Fatal("empty report")
	}
}

func TestStatusLine(t *testing.T) {
	rs := sample()
	if s := StatusLine(rs[0], Options{}); !strings.HasPrefix(s, "! acme/app") || !strings.Contains(s, "2 credentials") {
		t.Fatalf("findings line: %q", s)
	}
	if s := StatusLine(rs[2], Options{}); !strings.HasPrefix(s, "– acme/huge") || !strings.Contains(s, "skipped: disk budget") {
		t.Fatalf("skipped line: %q", s)
	}
	if s := StatusLine(scan.Result{Target: "x", Err: errors.New("boom"), Notes: []string{"n"}}, Options{}); !strings.HasPrefix(s, "✘ x") || !strings.Contains(s, "note: n") {
		t.Fatalf("failed line: %q", s)
	}
	if s := StatusLine(scan.Result{Target: "ok"}, Options{Color: true}); !strings.Contains(s, "\033[32m✔") {
		t.Fatalf("color: %q", s)
	}
}

func TestJSON(t *testing.T) {
	var buf bytes.Buffer
	if err := JSON(&buf, sample(), Options{Providers: registry}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), "SECRET") {
		t.Fatal("JSON must redact by default")
	}
	var out Output
	if err := json.Unmarshal(buf.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Summary.Tokens != 2 || out.Summary.Active != 1 || out.Summary.Skipped != 1 || out.Summary.Repositories != 3 {
		t.Fatalf("summary: %+v", out.Summary)
	}
	if out.Results[0].Target != "acme/app" || out.Results[2].Error == "" || out.Results[2].Findings == nil {
		t.Fatalf("results: %+v", out.Results)
	}
	buf.Reset()
	_ = JSON(&buf, sample(), Options{Providers: registry, ShowSecrets: true})
	if !strings.Contains(buf.String(), `"token": "ghp_SECRET"`) {
		t.Fatal("--show-secrets in JSON")
	}
}

func TestRefs(t *testing.T) {
	got := Refs([]string{"refs/pull/1/head", "refs/pull/1/merge", "refs/heads/feature", "refs/tags/v2", "refs/heads/main", "refs/remotes/origin/x", "refs/other"}, 4)
	if got != "main, feature, origin/x, tag v2, +2 more" {
		t.Fatalf("Refs = %q", got)
	}
	loc := scan.Location{Commit: &gitrepo.Commit{}, Refs: []string{"refs/pull/3/head", "refs/pull/3/merge", "refs/pull/9/head"}}
	if got := reachability(loc, Options{}, false); got != "not on any branch or tag, only reachable through pull request refs: PR #3, PR #9" {
		t.Fatalf("reachability = %q", got)
	}
}

func TestTextIssuerLocalAndRemediation(t *testing.T) {
	rs := sample()
	rs[0].Findings[1].Verification = &detect.Verification{Status: detect.StatusActive, Detail: "user patty", ClientID: "178c6fc778ccc68e1d6a", App: "GitHub CLI", Expires: "2026-10-01"}
	rs[0].Findings[1].Local = []string{"~/.config/gh/hosts.yml"}
	var buf bytes.Buffer
	Text(&buf, rs, Options{Providers: registry})
	out := buf.String()
	for _, want := range []string{
		"user patty  issued to GitHub CLI  expires 2026-10-01",
		"↳ revoke   at https://github.com/settings/tokens under GitHub CLI; or run again with --revoke",
		"↳ local    still configured in ~/.config/gh/hosts.yml; replace it there after revoking",
		"↳ history  acme/app: in orphaned commits GitHub still serves by SHA (GitHub Support can purge them) · acme/lib: in branch history (rewrite with git filter-repo, then force-push) · forks made in the meantime keep their own copy",
		"↳ revoke   if it is still valid, at https://github.com/settings/applications; or with --verify --revoke",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

func TestRemediationStates(t *testing.T) {
	loc := []scan.Location{{Repo: "r", Commit: &gitrepo.Commit{}, Refs: []string{"refs/pull/1/head"}}}
	revoked := scan.Finding{Kind: github.KindPAT, Verification: &detect.Verification{Status: detect.StatusRevoked}, Local: []string{"~/.config/hub"}, Locations: loc}
	if steps := Remediation(revoked, registry); len(steps) != 0 {
		t.Fatalf("revoked token needs nothing, got %+v", steps)
	}
	done := scan.Finding{Kind: slack.KindBot, Revocation: scan.RevocationDone, Verification: &detect.Verification{Status: detect.StatusRevoked}, Locations: loc}
	if steps := Remediation(done, registry); len(steps) != 1 || steps[0].Text != "done, Slack rejects it now" {
		t.Fatalf("done: %+v", steps)
	}
	pending := scan.Finding{Kind: github.KindPAT, Revocation: scan.RevocationPending, Verification: &detect.Verification{Status: detect.StatusActive}, Locations: loc}
	steps := Remediation(pending, registry)
	if len(steps) != 2 || !strings.HasPrefix(steps[0].Text, "GitHub accepted the revocation") || steps[1].Label != "history" || !strings.Contains(steps[1].Text, "r: only in pull request refs (GitHub Support has to purge those)") {
		t.Fatalf("pending: %+v", steps)
	}
	app := scan.Finding{Kind: github.KindServerToServer, Verification: &detect.Verification{Status: detect.StatusActive}}
	if steps := Remediation(app, registry); len(steps) != 1 || steps[0].Text != "at https://github.com/settings/installations; installation tokens expire within an hour anyway" {
		t.Fatalf("installation token: %+v", steps)
	}
	hook := scan.Finding{Kind: slack.KindWebhook, Verification: &detect.Verification{Status: detect.StatusActive}}
	if steps := Remediation(hook, registry); len(steps) != 1 || steps[0].Text != "at https://api.slack.com/apps; webhooks are removed under the app's Incoming Webhooks, or in Workflow Builder for workflow webhooks" {
		t.Fatalf("webhook: %+v", steps)
	}
	bot := scan.Finding{Kind: slack.KindBot, Verification: &detect.Verification{Status: detect.StatusActive}}
	if steps := Remediation(bot, registry); len(steps) != 1 || steps[0].Text != "at https://api.slack.com/apps; or run again with --revoke" {
		t.Fatalf("bot: %+v", steps)
	}
}

func TestRemediationForKeyPairs(t *testing.T) {
	idOnly := scan.Finding{Kind: aws.KindAccessKey, Verification: &detect.Verification{Status: detect.StatusUnverifiable, Detail: "secret not found near the key id"}}
	steps := Remediation(idOnly, registry)
	if len(steps) != 2 || steps[0].Label != "revoke" || !strings.HasPrefix(steps[0].Text, "if it is still valid, at https://console.aws.amazon.com/iam/home#/users; a key id found without its secret cannot be verified") || strings.Contains(steps[0].Text, "--revoke") {
		t.Fatalf("id only: %+v", steps)
	}
	if steps[1].Label != "audit" || !strings.Contains(steps[1].Text, "CloudTrail") {
		t.Fatalf("audit: %+v", steps)
	}
	pair := scan.Finding{Kind: aws.KindAccessKey, Verification: &detect.Verification{Status: detect.StatusActive, Detail: "arn:aws:iam::123456789012:user/alice, account 123456789012"}}
	if steps := Remediation(pair, registry); len(steps) != 2 || steps[0].Text != "at https://console.aws.amazon.com/iam/home#/users; or run again with --revoke" || steps[1].Label != "audit" {
		t.Fatalf("pair: %+v", steps)
	}
	dead := scan.Finding{Kind: aws.KindAccessKey, Verification: &detect.Verification{Status: detect.StatusRevoked}}
	if steps := Remediation(dead, registry); len(steps) != 1 || steps[0].Label != "audit" {
		t.Fatalf("a dead key still gets the audit advice: %+v", steps)
	}
	temp := scan.Finding{Kind: aws.KindTemporaryKey, Verification: &detect.Verification{Status: detect.StatusActive}}
	if steps := Remediation(temp, registry); len(steps) != 2 || !strings.Contains(steps[0].Text, "STS keys expire on their own within hours") || strings.Contains(steps[0].Text, "--revoke") {
		t.Fatalf("temporary: %+v", steps)
	}
	unverified := scan.Finding{Kind: aws.KindAccessKey}
	if steps := Remediation(unverified, registry); len(steps) != 2 || !strings.HasSuffix(steps[0].Text, "; or with --verify --revoke") {
		t.Fatalf("unverified: %+v", steps)
	}
	loc := []scan.Location{{Repo: "acme/docs", Commit: &gitrepo.Commit{}, Refs: []string{"refs/heads/main"}}}
	for _, v := range []*detect.Verification{nil, {Status: detect.StatusCanary}} {
		canary := scan.Finding{Kind: aws.KindAccessKey, Canary: true, Verification: v, Locations: loc, Local: []string{"~/.aws/credentials"}}
		steps := Remediation(canary, registry)
		if len(steps) != 1 || steps[0].Label != "canary" || !strings.Contains(steps[0].Text, "leave it live") || !strings.Contains(steps[0].Text, "do not revoke it") {
			t.Fatalf("a canary only gets the advice to leave it alone, verified or not: %+v", steps)
		}
	}
}

func TestTextMarksCanaries(t *testing.T) {
	loc := []scan.Location{{Repo: "acme/security", Path: "docs/tripwires.md", Line: 3, ObjectType: "blob", Commit: &gitrepo.Commit{SHA: "abcdef0123456789", Date: "2026-09-10T11:47:06+02:00"}, Refs: []string{"refs/heads/main"}}}
	rs := []scan.Result{{Target: "acme/security", Findings: []scan.Finding{
		{Provider: "AWS", Kind: aws.KindAccessKey, Fingerprint: "eeee", Token: "AKIA-ID", Redacted: "AKIA-…D", Attribution: "account 171436882533, canary token (canarytokens.org), key pair", Canary: true, Locations: loc,
			Verification: &detect.Verification{Status: detect.StatusCanary, Detail: "canary token (canarytokens.org): not verified, verifying would fire its alert"}},
	}}}
	var buf bytes.Buffer
	Text(&buf, rs, Options{Providers: registry})
	out := buf.String()
	for _, want := range []string{"1 credential found (1 canary)", "● canary     aws-access-key", "not verified, verifying would fire its alert", "↳ canary   a tripwire that alerts its owner whenever it is used: leave it live"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	for _, unwanted := range []string{"ACTIVE", "↳ revoke", "↳ history", "↳ audit"} {
		if strings.Contains(out, unwanted) {
			t.Errorf("a canary gets no %q:\n%s", unwanted, out)
		}
	}
	buf.Reset()
	if err := JSON(&buf, rs, Options{Providers: registry}); err != nil {
		t.Fatal(err)
	}
	if out := buf.String(); !strings.Contains(out, `"canary": true`) || !strings.Contains(out, `"canaries": 1`) || !strings.Contains(out, `"status": "canary"`) {
		t.Fatalf("the JSON marks the canary:\n%s", out)
	}
}

func TestTextShowsAttributionPerProvider(t *testing.T) {
	loc := []scan.Location{{Repo: "acme/ops", Path: "bot.env", Line: 2, ObjectType: "blob", Commit: &gitrepo.Commit{SHA: "abcdef0123456789", Date: "2026-09-10T11:47:06+02:00"}, Refs: []string{"refs/heads/main"}}}
	rs := []scan.Result{{Target: "acme/ops", Findings: []scan.Finding{
		{Provider: "Slack", Kind: slack.KindBot, Fingerprint: "cccc", Token: "xoxb-SECRET", Redacted: "xoxb-S…T", Attribution: "team 1234567890, bot 1234567890123", Locations: loc},
		{Provider: "AWS", Kind: aws.KindAccessKey, Fingerprint: "dddd", Token: "AKIA-ID", Secret: "PAIRSECRET", Redacted: "AKIA-…D", Attribution: "account 123456789012, key pair", Locations: loc},
	}}}
	var buf bytes.Buffer
	Text(&buf, rs, Options{Providers: registry, ShowSecrets: true})
	out := buf.String()
	for _, want := range []string{"2 credentials found", "slack-bot-token", "team 1234567890, bot 1234567890123", "(shape match, no checksum)", "↳ revoke   if it is still valid, at https://api.slack.com/apps; or with --verify --revoke",
		"aws-access-key", "AKIA-ID  fp dddd  account 123456789012, key pair", "↳ audit    check CloudTrail"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "PAIRSECRET") {
		t.Fatalf("the companion secret is never shown, not even with --show-secrets:\n%s", out)
	}
	buf.Reset()
	Text(&buf, rs, Options{Providers: registry})
	if out := buf.String(); strings.Contains(out, "SECRET") {
		t.Fatalf("secrets must be redacted:\n%s", out)
	}
	buf.Reset()
	if err := JSON(&buf, rs, Options{Providers: registry, ShowSecrets: true}); err != nil || strings.Contains(buf.String(), "PAIRSECRET") {
		t.Fatalf("the companion secret never reaches the JSON: %v\n%s", err, buf.String())
	}
}

func TestAllRefs(t *testing.T) {
	refs := []string{"refs/heads/a", "refs/heads/b", "refs/heads/c", "refs/heads/d", "refs/heads/e", "refs/heads/f", "refs/heads/g"}
	loc := scan.Location{Commit: &gitrepo.Commit{}, Refs: refs}
	if got := reachability(loc, Options{}, false); got != "on a, b, c, d, e, +2 more" {
		t.Fatalf("default = %q", got)
	}
	if got := reachability(loc, Options{AllRefs: true}, false); got != "on a, b, c, d, e, f, g" {
		t.Fatalf("all = %q", got)
	}
}

func TestRemediationUnlocks(t *testing.T) {
	unverifiable := &detect.Verification{Status: detect.StatusUnverifiable}
	many := scan.Finding{Kind: sops.KindAge, Verification: unverifiable, Unlocks: []scan.Unlock{
		{Repo: "acme/infra", Path: "clusters/prod/a.sops.yaml"}, {Repo: "acme/infra", Path: "clusters/prod/b.sops.yaml"},
		{Repo: "acme/infra", Path: "clusters/prod/c.sops.yaml"}, {Repo: "acme/infra", Path: "clusters/prod/d.sops.yaml"},
		{Repo: "acme/app", Path: ".sops.yaml"},
	}}
	steps := Remediation(many, registry)
	if len(steps) != 2 || steps[0].Label != "decrypts" || steps[0].Text != "acme/infra: 4 files (clusters/prod/a.sops.yaml, clusters/prod/b.sops.yaml, clusters/prod/c.sops.yaml, +1 more) · acme/app: 1 file (.sops.yaml)" {
		t.Fatalf("steps = %+v", steps)
	}
	if steps[1].Label != "revoke" || !strings.Contains(steps[1].Text, "sops updatekeys") || !strings.Contains(steps[1].Text, "rotation protects future commits only") || strings.Contains(steps[1].Text, "--revoke") {
		t.Fatalf("revoke step = %+v", steps[1])
	}
	none := scan.Finding{Kind: sops.KindPGP, Verification: unverifiable}
	if steps := Remediation(none, registry); len(steps) != 2 || steps[0].Text != "no sops file in the scanned repositories lists this key as a recipient" || !strings.Contains(steps[1].Text, "revocation certificate") {
		t.Fatalf("steps = %+v", steps)
	}
	// Other providers do not get the line, even with unlocks set by mistake.
	if steps := Remediation(scan.Finding{Kind: github.KindPAT, Unlocks: many.Unlocks}, registry); len(steps) != 1 || steps[0].Label != "revoke" {
		t.Fatalf("steps = %+v", steps)
	}
}

// git runs git in dir with a fixed identity and no user configuration.
func git(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null", "GIT_CONFIG_NOSYSTEM=1",
		"GIT_AUTHOR_NAME=Selma Bouvier", "GIT_AUTHOR_EMAIL=selma@dmv.springfield",
		"GIT_COMMITTER_NAME=Selma Bouvier", "GIT_COMMITTER_EMAIL=selma@dmv.springfield",
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

// TestTextShowsWhatAnIdentityDecrypts scans a repository that holds an age
// identity, generated at runtime, next to a .sops.yaml and an encrypted file
// naming its recipient, and checks the report end to end.
func TestTextShowsWhatAnIdentityDecrypts(t *testing.T) {
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	recipient := id.Recipient().String()
	dir := t.TempDir()
	git(t, dir, "init", "-q", "-b", "main")
	files := map[string]string{
		"keys.txt":         "# public key: " + recipient + "\n" + id.String() + "\n",
		".sops.yaml":       "creation_rules:\n  - age: " + recipient + "\n",
		"prod.sops.yaml":   "token: ENC[AES256_GCM,data:abc,iv:def,tag:ghi,type:str]\nsops:\n    age:\n        - recipient: " + recipient + "\n          enc: irrelevant\n",
		"public.sops.yaml": "token: ENC[AES256_GCM,data:abc,iv:def,tag:ghi,type:str]\nsops:\n    age:\n        - recipient: age1" + strings.Repeat("q", 58) + "\n",
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	git(t, dir, "add", ".")
	git(t, dir, "commit", "-q", "-m", "add secrets")
	res := scan.Run(context.Background(), []source.Target{{Display: "acme/infra", Local: dir}},
		scan.RunOptions{Options: scan.Options{Providers: registry, Workers: 1, Verify: true}}, nil)[0]
	if res.Err != nil {
		t.Fatal(res.Err)
	}
	var buf bytes.Buffer
	Text(&buf, []scan.Result{res}, Options{Providers: registry})
	out := buf.String()
	if strings.Contains(out, id.String()) {
		t.Fatalf("the identity must be redacted:\n%s", out)
	}
	for _, want := range []string{
		"1 credential found",
		"● unverifiable age-identity             AGE-SECR",
		"recipient " + recipient,
		"no issuer to ask: valid by construction (the checksum holds)",
		"acme/infra  keys.txt:2",
		"↳ decrypts acme/infra: 2 files (.sops.yaml, prod.sops.yaml)",
		"↳ revoke   nothing to revoke, an age identity is valid for as long as it exists; rotate instead: remove it from .sops.yaml, run `sops updatekeys`",
		"rewriting history (see history below) is the only remedy for the past",
		"↳ history  acme/infra: in branch history (rewrite with git filter-repo, then force-push)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "public.sops.yaml") || strings.Contains(out, "shape match") {
		t.Fatalf("a file encrypted to someone else is not listed, and the checksum was verified:\n%s", out)
	}
}

func TestUnlocksAdviceShowsDetails(t *testing.T) {
	unlocks := []scan.Unlock{
		{Repo: "acme/infra", Path: "tls/server.crt", Detail: "certificate for www.example.com, expires 2030-06-01, issuer Example CA"},
		{Repo: "acme/infra", Path: "authorized_keys"},
	}
	want := "acme/infra: 2 files (tls/server.crt: certificate for www.example.com, expires 2030-06-01, issuer Example CA, authorized_keys)"
	if got := unlocksAdvice(unlocks, "none"); got != want {
		t.Fatalf("got %q\nwant %q", got, want)
	}
}

func TestTextRendersFileLocations(t *testing.T) {
	commit := &gitrepo.Commit{SHA: "c7655d84dc84a8ac407f36d3cbc562f50e5dfe8a", Author: "Patty", Date: "2026-09-10T11:47:06+02:00", Subject: "add env"}
	results := []scan.Result{
		{
			Target: "./downloads", Files: true,
			Findings: []scan.Finding{{Provider: "GitHub", Kind: github.KindPAT, Fingerprint: "aaaa", Token: "ghp_SECRET", Redacted: "ghp_S…T", ChecksumVerified: true,
				Local:     []string{"~/.config/gh/hosts.yml"},
				Locations: []scan.Location{{Repo: "./downloads", Path: "config/.env", Line: 1, ObjectType: "file"}}}},
			Stats: scan.Stats{Objects: 3, Scanned: 3, Bytes: 100},
		},
		{
			Target: ".",
			Findings: []scan.Finding{{Provider: "GitHub", Kind: github.KindPAT, Fingerprint: "aaaa", Token: "ghp_SECRET", Redacted: "ghp_S…T", ChecksumVerified: true,
				Locations: []scan.Location{
					{Repo: ".", Path: "deploy.sh", Line: 3, ObjectType: "blob", Commit: commit, Refs: []string{"refs/heads/main"}},
					{Repo: ".", Path: ".env", Line: 1, ObjectType: "file"},
				}}},
			Stats: scan.Stats{Objects: 10, Scanned: 10, Bytes: 2048},
		},
	}
	var buf bytes.Buffer
	Text(&buf, results, Options{Providers: registry})
	out := buf.String()
	for _, want := range []string{
		"1 credential found in 2 targets, 13 objects",
		"./downloads  config/.env:1\n                 on disk\n",
		".  .env:1\n       in the working tree\n",
		".  deploy.sh:3  c7655d84",
		"on main",
		"↳ revoke",
		"↳ local    still configured in ~/.config/gh/hosts.yml",
		"↳ history  .: in branch history",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "commit unknown") || strings.Contains(out, "./downloads:") {
		t.Fatalf("a file has no commit and no history to rewrite:\n%s", out)
	}

	// Every target a file tree: the footer counts files; a single file
	// location still gets the revoke advice and no history line.
	buf.Reset()
	Text(&buf, results[:1], Options{Providers: registry})
	out = buf.String()
	if !strings.Contains(out, "in 1 target, 3 files, 100 B") || !strings.Contains(out, "↳ revoke") || strings.Contains(out, "↳ history") {
		t.Fatalf("file tree report:\n%s", out)
	}
	if s := StatusLine(results[0], Options{}); !strings.Contains(s, "3 files") {
		t.Fatalf("status line: %q", s)
	}

	buf.Reset()
	if err := JSON(&buf, results, Options{}); err != nil {
		t.Fatal(err)
	}
	var doc Output
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Summary.Repositories != 2 || doc.Summary.Files != 1 {
		t.Fatalf("summary: %+v", doc.Summary)
	}
	var tree scan.Result
	for _, r := range doc.Results {
		if r.Files {
			tree = r
		}
	}
	if tree.Target != "./downloads" || len(tree.Findings) != 1 {
		t.Fatalf("file tree result: %+v", tree)
	}
	if loc := tree.Findings[0].Locations[0]; loc.ObjectType != "file" || loc.Path != "config/.env" || loc.Commit != nil || loc.Object != "" {
		t.Fatalf("location: %+v", loc)
	}
	if !strings.Contains(buf.String(), `"object_type": "file"`) || !strings.Contains(buf.String(), `"files": true`) {
		t.Fatalf("json:\n%s", buf.String())
	}
}

func TestElideLongWords(t *testing.T) {
	long := "age1pq1" + strings.Repeat("q", 1952)
	got := elideLongWords("recipient " + long + " (post-quantum)")
	if want := "recipient " + long[:40] + "…" + long[len(long)-24:] + " (post-quantum)"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	if short := "ed25519, unencrypted, comment deploy@ci"; elideLongWords(short) != short {
		t.Fatalf("short words must stay whole: %q", elideLongWords(short))
	}
}
