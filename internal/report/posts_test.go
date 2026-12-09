package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	detectgithub "github.com/teemow/patty/internal/detect/github"
	"github.com/teemow/patty/internal/github"
	"github.com/teemow/patty/internal/gitrepo"
	"github.com/teemow/patty/internal/scan"
)

func postResults() []scan.Result {
	commit := &gitrepo.Commit{SHA: "c7655d84dc84a8ac407f36d3cbc562f50e5dfe8a", Author: "Patty", Date: "2026-09-10T11:47:06+02:00", Subject: "add env"}
	issue := &scan.Post{Kind: github.PostIssue, Number: 12, URL: "https://github.com/acme/app/issues/12", Author: "jane", Date: "2026-03-01T09:00:00Z"}
	comment := &scan.Post{Kind: github.PostPullRequestComment, Number: 7, URL: "https://github.com/acme/app/pull/7#issuecomment-1", Author: "bob", Date: "2026-03-02T09:00:00Z",
		EditedOut: &scan.Edit{Date: "2026-03-04T09:00:00Z", Editor: "jane"}}
	return []scan.Result{{
		Target: "acme/app",
		Findings: []scan.Finding{
			{Provider: "GitHub", Kind: detectgithub.KindPAT, Fingerprint: "aaaa", Token: "ghp_SECRET", Redacted: "ghp_S…T", ChecksumVerified: true,
				Locations: []scan.Location{
					{Repo: "acme/app", Path: ".env", Line: 1, ObjectType: "blob", Commit: commit, Refs: []string{"refs/heads/main"}},
					{Repo: "acme/app", ObjectType: "post", Post: issue},
					{Repo: "acme/app", ObjectType: "post", Post: comment},
				}},
			{Provider: "GitHub", Kind: detectgithub.KindOAuth, Fingerprint: "bbbb", Token: "gho_SECRET", Redacted: "gho_S…T", ChecksumVerified: true,
				Locations: []scan.Location{{Repo: "acme/app", ObjectType: "post", Post: comment}}},
		},
		Stats: scan.Stats{Objects: 10, Scanned: 10, Bytes: 2048, Posts: 40, Versions: 3},
	}}
}

func TestTextRendersPostLocations(t *testing.T) {
	var buf bytes.Buffer
	Text(&buf, postResults(), Options{Providers: registry})
	out := buf.String()
	for _, want := range []string{
		"2 credentials found in 1 repository, 10 objects, 40 posts, ",
		"    acme/app  issue #12  2026-03-01 jane · https://github.com/acme/app/issues/12\n              in the post's current text\n",
		"    acme/app  comment on PR #7  2026-03-02 bob · https://github.com/acme/app/pull/7#issuecomment-1\n              edited out on 2026-03-04 by jane, still in the post's edit history\n",
		"↳ history  acme/app: in branch history (rewrite with git filter-repo, then force-push) and in issues, pull requests or comments (edit it out, then delete every version that holds it from the post's edit history) and in the edit history of issues, pull requests or comments (delete every version that holds it; the author or anyone with write access can) · forks made in the meantime keep their own copy · notification emails already sent keep theirs\n",
		"↳ history  acme/app: in the edit history of issues, pull requests or comments (delete every version that holds it; the author or anyone with write access can) · notification emails already sent keep theirs\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "commit unknown") || strings.Contains(out, "SECRET") {
		t.Fatalf("a post has no commit, and no value is shown:\n%s", out)
	}
	if s := StatusLine(postResults()[0], Options{}); !strings.Contains(s, "40 posts (3 earlier versions)") {
		t.Fatalf("status line: %q", s)
	}

	buf.Reset()
	if err := JSON(&buf, postResults(), Options{}); err != nil {
		t.Fatal(err)
	}
	var doc Output
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Summary.Posts != 40 {
		t.Fatalf("summary: %+v", doc.Summary)
	}
	loc := doc.Results[0].Findings[0].Locations[2]
	if loc.ObjectType != "post" || loc.Post == nil || loc.Post.Kind != github.PostPullRequestComment || loc.Post.EditedOut == nil || loc.Post.EditedOut.Editor != "jane" {
		t.Fatalf("location: %+v", loc)
	}
	for _, want := range []string{`"kind": "pull_request_comment"`, `"edited_out": {`, `"post_versions": 3`} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("missing %s in json:\n%s", want, buf.String())
		}
	}
}

func TestTextRendersTitleLocations(t *testing.T) {
	issue := &scan.Post{Kind: github.PostIssue, Number: 12, URL: "https://github.com/acme/app/issues/12", Author: "jane", Date: "2026-03-01T09:00:00Z", Title: true}
	pr := &scan.Post{Kind: github.PostPullRequest, Number: 9, URL: "https://github.com/acme/app/pull/9", Author: "bob", Date: "2026-03-03T09:00:00Z", Title: true,
		EditedOut: &scan.Edit{Date: "2026-03-05T09:00:00Z", Editor: "bob"}}
	results := []scan.Result{{
		Target: "acme/app",
		Findings: []scan.Finding{{Provider: "GitHub", Kind: detectgithub.KindPAT, Fingerprint: "aaaa", Token: "ghp_SECRET", Redacted: "ghp_S…T", ChecksumVerified: true,
			Locations: []scan.Location{{Repo: "acme/app", ObjectType: "post", Post: issue}, {Repo: "acme/app", ObjectType: "post", Post: pr}}}},
		Stats: scan.Stats{Posts: 2, Versions: 1},
	}}

	var buf bytes.Buffer
	Text(&buf, results, Options{Providers: registry})
	out := buf.String()
	for _, want := range []string{
		"    acme/app  title of issue #12  2026-03-01 jane · https://github.com/acme/app/issues/12\n              in the current title\n",
		"    acme/app  title of PR #9  2026-03-03 bob · https://github.com/acme/app/pull/9\n              renamed on 2026-03-05 by bob, the old title still shows in the timeline\n",
		"↳ history  acme/app: in issue titles (a rename leaves the old title in the timeline; only deleting the issue removes it, which takes admin access and, in an organization, its owners allowing issues to be deleted) and in pull request titles (a rename leaves the old title in the timeline, and a pull request cannot be deleted; only GitHub Support can remove it) · notification emails already sent keep theirs\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "edit it out") {
		t.Fatalf("a title cannot be edited clean:\n%s", out)
	}

	buf.Reset()
	if err := JSON(&buf, results, Options{}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), `"title": true`) {
		t.Fatalf("missing the title flag in json:\n%s", buf.String())
	}
}

func TestPostName(t *testing.T) {
	for _, tc := range []struct {
		post scan.Post
		want string
	}{
		{scan.Post{Kind: github.PostIssue, Number: 1}, "issue #1"},
		{scan.Post{Kind: github.PostPullRequest, Number: 2}, "PR #2"},
		{scan.Post{Kind: github.PostIssueComment, Number: 3}, "comment on issue #3"},
		{scan.Post{Kind: github.PostPullRequestComment, Number: 4}, "comment on PR #4"},
		{scan.Post{Kind: github.PostReview, Number: 5}, "review of PR #5"},
		{scan.Post{Kind: github.PostReviewComment, Number: 6}, "review comment on PR #6"},
		{scan.Post{Kind: github.PostCommitComment, Commit: "abcdef0123456789"}, "comment on commit abcdef01"},
	} {
		if got := postName(tc.post); got != tc.want {
			t.Errorf("postName(%+v) = %q, want %q", tc.post, got, tc.want)
		}
	}
}
