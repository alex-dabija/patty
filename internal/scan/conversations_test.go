package scan

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/teemow/patty/internal/detect"
	detectgithub "github.com/teemow/patty/internal/detect/github"
	"github.com/teemow/patty/internal/detect/sops"
	"github.com/teemow/patty/internal/github"
	"github.com/teemow/patty/internal/gitrepo"
)

const (
	pastedRandom = "PastedPastedPastedPastedPasted"
	editedRandom = "EditedEditedEditedEditedEdited"
)

// posts serves two pages of posts and the error a list failed with.
func posts(pages [][]github.Post, err error) func(func([]github.Post)) error {
	return func(fn func([]github.Post)) error {
		for _, page := range pages {
			fn(page)
		}
		return err
	}
}

func TestConversationsLocatesTokensInPostsAndTheirHistory(t *testing.T) {
	pasted, edited := token("ghp_", pastedRandom), token("gho_", editedRandom)
	day := func(d int) time.Time { return time.Date(2026, 3, d, 9, 0, 0, 0, time.UTC) }
	issue := github.Post{
		Kind: github.PostIssue, Number: 12, URL: "https://github.com/acme/app/issues/12", Author: "jane", Created: day(1),
		Title: "build fails", Text: "export GITHUB_TOKEN=" + pasted,
	}
	// The token went in with an edit and came out with the next one.
	comment := github.Post{
		Kind: github.PostPullRequestComment, Number: 7, URL: "https://github.com/acme/app/pull/7#issuecomment-1", Author: "bob", Created: day(2),
		Text: "use the token from the vault",
		Versions: []github.Version{
			{Text: "use the token", ReplacedAt: day(3), ReplacedBy: "bob"},
			{Text: "use " + edited, ReplacedAt: day(4), ReplacedBy: "jane"},
		},
	}
	// Still there now, and in the version before: what it says now wins.
	review := github.Post{
		Kind: github.PostReview, Number: 7, URL: "https://github.com/acme/app/pull/7#pullrequestreview-1", Author: "carol", Created: day(5),
		Text:     "same as in #12: " + pasted,
		Versions: []github.Version{{Text: pasted, ReplacedAt: day(6), ReplacedBy: "carol"}},
	}
	failed := errors.Join(errors.New("reading review comments: 403 Resource not accessible"), errors.New("reading edit histories: GraphQL: no"))

	res, err := scanConversations(context.Background(), "acme/app", posts([][]github.Post{{issue, comment}, {review}}, failed), Options{Providers: defaultProviders})
	if err != nil {
		t.Fatal(err)
	}
	if res.Stats.Posts != 3 || res.Stats.Versions != 3 || res.Stats.Bytes == 0 {
		t.Fatalf("stats %+v", res.Stats)
	}
	if len(res.Notes) != 2 || !strings.Contains(res.Notes[0], "conversations incomplete: reading review comments") {
		t.Fatalf("notes %q", res.Notes)
	}
	byKind := map[detect.Kind]Finding{}
	for _, f := range res.Findings {
		byKind[f.Kind] = f
	}
	if len(res.Findings) != 2 {
		t.Fatalf("want 2 findings, got %+v", res.Findings)
	}

	f := byKind[detectgithub.KindPAT]
	if len(f.Locations) != 2 || f.Occurrences != 3 {
		t.Fatalf("pasted token: %+v", f)
	}
	loc := f.Locations[0]
	if loc.Repo != "acme/app" || loc.ObjectType != "post" || loc.Commit != nil || loc.Post == nil {
		t.Fatalf("issue location %+v", loc)
	}
	if p := loc.Post; p.Kind != github.PostIssue || p.Number != 12 || p.URL != issue.URL || p.Author != "jane" || p.Date != "2026-03-01T09:00:00Z" || p.EditedOut != nil {
		t.Fatalf("issue post %+v", p)
	}
	if p := f.Locations[1].Post; p.Kind != github.PostReview || p.EditedOut != nil {
		t.Fatalf("review post %+v", p)
	}

	f = byKind[detectgithub.KindOAuth]
	if len(f.Locations) != 1 {
		t.Fatalf("edited token: %+v", f)
	}
	if p := f.Locations[0].Post; p.Kind != github.PostPullRequestComment || p.Number != 7 || p.EditedOut == nil || p.EditedOut.Date != "2026-03-04T09:00:00Z" || p.EditedOut.Editor != "jane" {
		t.Fatalf("edited out of the comment: %+v %+v", p, p.EditedOut)
	}
}

func TestConversationsLocatesTokensInTitles(t *testing.T) {
	renamed, titled := token("ghp_", pastedRandom), token("gho_", editedRandom)
	day := func(d int) time.Time { return time.Date(2026, 3, d, 9, 0, 0, 0, time.UTC) }
	// Renamed away, and still in the description: the title and the text
	// are two places, cleaned two ways.
	pr := github.Post{
		Kind: github.PostPullRequest, Number: 9, URL: "https://github.com/acme/app/pull/9", Author: "bob", Created: day(1),
		Title: "rotate the key", Titles: []github.Version{{Text: "rotate " + renamed, ReplacedAt: day(2), ReplacedBy: "jane"}},
		Text: "the old one was " + renamed,
	}
	// In the title now, and before the rename that kept it.
	issue := github.Post{
		Kind: github.PostIssue, Number: 12, URL: "https://github.com/acme/app/issues/12", Author: "jane", Created: day(3),
		Title: "leaked " + titled + " again", Titles: []github.Version{{Text: "leaked " + titled, ReplacedAt: day(4), ReplacedBy: "jane"}},
	}

	res, err := scanConversations(context.Background(), "acme/app", posts([][]github.Post{{pr, issue}}, nil), Options{Providers: defaultProviders})
	if err != nil {
		t.Fatal(err)
	}
	if res.Stats.Posts != 2 || res.Stats.Versions != 2 {
		t.Fatalf("stats %+v", res.Stats)
	}
	byKind := map[detect.Kind]Finding{}
	for _, f := range res.Findings {
		byKind[f.Kind] = f
	}

	f := byKind[detectgithub.KindPAT]
	if len(f.Locations) != 2 {
		t.Fatalf("renamed token: %+v", f)
	}
	if p := f.Locations[0].Post; !p.Title || p.Kind != github.PostPullRequest || p.EditedOut == nil || p.EditedOut.Date != "2026-03-02T09:00:00Z" || p.EditedOut.Editor != "jane" {
		t.Fatalf("renamed title: %+v %+v", p, p.EditedOut)
	}
	if p := f.Locations[1].Post; p.Title || p.URL != pr.URL || p.EditedOut != nil {
		t.Fatalf("description: %+v", p)
	}

	f = byKind[detectgithub.KindOAuth]
	if len(f.Locations) != 1 {
		t.Fatalf("titled token: %+v", f)
	}
	if p := f.Locations[0].Post; !p.Title || p.Kind != github.PostIssue || p.EditedOut != nil {
		t.Fatalf("current title: %+v", p)
	}
}

func TestConversationsStopsWhenCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := scanConversations(ctx, "acme/app", posts(nil, ctx.Err()), Options{Providers: defaultProviders})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
}

func TestCombineMakesOneFindingOfGitAndPosts(t *testing.T) {
	pasted := token("ghp_", pastedRandom)
	tok := detect.Token{Kind: detectgithub.KindPAT, Value: pasted, ChecksumVerified: true}
	inGit := *NewFinding(defaultProviders, tok)
	inGit.Occurrences = 1
	inGit.Locations = []Location{{Repo: "acme/app", Path: ".env", Line: 1, ObjectType: "blob", Commit: &gitrepo.Commit{SHA: "abc"}}}
	inPost := *NewFinding(defaultProviders, tok)
	inPost.Occurrences = 2
	inPost.Locations = []Location{{Repo: "acme/app", ObjectType: "post", Post: &Post{Kind: github.PostIssue, Number: 1}}}

	res := combine(context.Background(),
		Result{Target: "acme/app", Findings: []Finding{inGit}, Stats: Stats{Scanned: 10, Bytes: 100}},
		Result{Target: "acme/app", Findings: []Finding{inPost}, Stats: Stats{Posts: 3, Versions: 1, Bytes: 50}, Notes: []string{"conversations incomplete: x"}},
		Options{Providers: defaultProviders})
	if len(res.Findings) != 1 || len(res.Findings[0].Locations) != 2 || res.Findings[0].Occurrences != 3 || res.Findings[0].Locations[0].Post != nil {
		t.Fatalf("findings %+v", res.Findings)
	}
	if res.Stats.Scanned != 10 || res.Stats.Posts != 3 || res.Stats.Versions != 1 || res.Stats.Bytes != 150 || len(res.Notes) != 1 {
		t.Fatalf("stats %+v notes %q", res.Stats, res.Notes)
	}
	if d := Describe(res); !strings.Contains(d, "3 posts (1 earlier version)") {
		t.Fatalf("Describe = %q", d)
	}
}

func TestConversationsNeedAToken(t *testing.T) {
	anonymous, err := github.NewClient("")
	if err != nil {
		t.Fatal(err)
	}
	authenticated, err := github.NewClient("t")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		opts RunOptions
		want bool
	}{
		{RunOptions{Conversations: true}, false},
		{RunOptions{Conversations: true, GitHub: anonymous}, false},
		{RunOptions{Conversations: true, GitHub: authenticated}, true},
		{RunOptions{GitHub: authenticated}, false},
	} {
		if got := tc.opts.conversations(); got != tc.want {
			t.Errorf("%+v: conversations() = %v, want %v", tc.opts, got, tc.want)
		}
	}
}

// A key pasted only into an issue is matched with the sops files of the
// repository once mirrored combines the two scans and Run links them.
func TestConversationKeysAreMatchedWithFiles(t *testing.T) {
	ctx := context.Background()
	id := newIdentity(t)
	dir := repoWith(t, map[string]string{"app.sops.yaml": sopsFileFor(id.Recipient().String())})
	repo, err := gitrepo.Open(ctx, dir)
	must(t, err)
	opts := Options{Providers: defaultProviders, Workers: 1}
	history := finish(ctx, "acme/app", repo, Remote{}, opts)
	must(t, history.Err)
	issue := github.Post{
		Kind: github.PostIssue, Number: 3, URL: "https://github.com/acme/app/issues/3", Author: "jane",
		Created: time.Date(2026, 3, 1, 9, 0, 0, 0, time.UTC), Title: "decrypt fails", Text: "SOPS_AGE_KEY=" + id.String(),
	}
	talk, err := scanConversations(ctx, "acme/app", posts([][]github.Post{{issue}}, nil), opts)
	must(t, err)

	res, _ := linked(combine(ctx, history, talk, opts), nil)
	got := findingOfKind(t, res, sops.KindAge).Unlocks
	if want := []Unlock{{Repo: "acme/app", Path: "app.sops.yaml"}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("unlocks %+v, want %+v", got, want)
	}
}
