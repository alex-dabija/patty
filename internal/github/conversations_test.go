package github

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// conversationsAPI fakes the REST lists and GraphQL queries Conversations
// makes for o/r: an issue and a pull request on two cursor-linked pages, a
// comment, a review comment, a commit comment, a pull request with one
// approval and one review with text, the edit histories of the issue (with
// a version deleted from it) and the comment (over two pages), and the
// renames of the issue (over two pages) and the pull request.
func conversationsAPI(t *testing.T, failing string) *httptest.Server {
	t.Helper()
	const created, updated = "2026-01-01T10:00:00Z", "2026-01-02T10:00:00Z"
	rest := map[string]string{
		"/repos/o/r/issues/comments": `[{"node_id":"C1","body":"see above","html_url":"https://github.com/o/r/pull/2#issuecomment-1","issue_url":"https://api.github.com/repos/o/r/issues/2","user":{"login":"bob"},"created_at":"` + created + `","updated_at":"` + updated + `"}]`,
		"/repos/o/r/pulls/comments":  `[{"node_id":"RC1","body":"nit","html_url":"https://github.com/o/r/pull/2#discussion_r1","pull_request_url":"https://api.github.com/repos/o/r/pulls/2","user":{"login":"carol"},"created_at":"` + created + `","updated_at":"` + created + `"}]`,
		"/repos/o/r/comments":        `[{"node_id":"CC1","body":"why?","html_url":"https://github.com/o/r/commit/abc#commitcomment-1","commit_id":"abcdef0123456789","user":{"login":"dave"},"created_at":"` + created + `","updated_at":"` + created + `"}]`,
	}
	edits := map[string]string{
		// newest first: the current text, a version deleted from the
		// history, the version before it, and the original
		"I1": `{"pageInfo":{"hasNextPage":false},"nodes":[
			{"editedAt":"2026-01-04T00:00:00Z","editor":{"login":"erin"},"diff":"fixed\r\nnow"},
			{"editedAt":"2026-01-03T00:00:00Z","deletedAt":"2026-01-05T00:00:00Z","editor":{"login":"frank"},"diff":null},
			{"editedAt":"2026-01-02T00:00:00Z","editor":{"login":"alice"},"diff":"second"},
			{"editedAt":"2026-01-01T10:00:00Z","editor":{"login":"alice"},"diff":"original"}]}`,
		"C1": `{"pageInfo":{"hasNextPage":true,"endCursor":"E1"},"nodes":[
			{"editedAt":"2026-01-03T00:00:00Z","editor":null,"diff":"see above"}]}`,
	}
	// oldest first, as the timeline lists them
	renames := map[string]string{
		"I1": `{"pageInfo":{"hasNextPage":true,"endCursor":"T1"},"nodes":[
			{"createdAt":"2026-01-02T12:00:00Z","actor":{"login":"alice"},"previousTitle":"crsh"}]}`,
		"P2": `{"pageInfo":{"hasNextPage":false},"nodes":[{},
			{"createdAt":"2026-01-02T12:00:00Z","actor":{"login":"bob"},"previousTitle":"wip"}]}`,
	}
	orNull := func(json string) string {
		if json == "" {
			return "null"
		}
		return json
	}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == failing {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"message":"Resource not accessible by personal access token"}`))
			return
		}
		switch {
		case r.URL.Path == "/repos/o/r/issues":
			if q := r.URL.Query(); q.Get("state") != "all" || q.Get("per_page") != "100" {
				t.Errorf("issues query %v", q)
			}
			if r.URL.Query().Get("after") == "" {
				w.Header().Set("Link", `<http://x/repositories/1/issues?state=all&per_page=100&after=CUR&page=2>; rel="next"`)
				_, _ = w.Write([]byte(`[{"node_id":"I1","number":1,"title":"crash","body":"fixed\nnow","html_url":"https://github.com/o/r/issues/1","user":{"login":"alice"},"created_at":"` + created + `","updated_at":"` + updated + `"}]`))
				return
			}
			_, _ = w.Write([]byte(`[{"node_id":"P2","number":2,"title":"fix","body":"","html_url":"https://github.com/o/r/pull/2","pull_request":{"url":"x"},"user":{"login":"bob"},"created_at":"` + created + `","updated_at":"` + updated + `"}]`))
		case rest[r.URL.Path] != "":
			_, _ = w.Write([]byte(rest[r.URL.Path]))
		case r.URL.Path == "/graphql":
			var req struct {
				Query     string         `json:"query"`
				Variables map[string]any `json:"variables"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Fatal(err)
			}
			switch {
			case strings.Contains(req.Query, "pullRequests("):
				_, _ = w.Write([]byte(`{"data":{"repository":{"pullRequests":{"pageInfo":{"hasNextPage":false},"nodes":[{"id":"P2","number":2,"reviews":{"pageInfo":{"hasNextPage":false},"nodes":[
					{"id":"R1","url":"https://github.com/o/r/pull/2#pullrequestreview-1","body":"","createdAt":"` + created + `","lastEditedAt":null,"author":{"login":"carol"}},
					{"id":"R2","url":"https://github.com/o/r/pull/2#pullrequestreview-2","body":"looks good","createdAt":"` + created + `","lastEditedAt":null,"author":{"login":"carol"}}]}}]}}}}`))
			case strings.Contains(req.Query, "nodes(ids:"):
				var nodes []string
				for _, id := range req.Variables["ids"].([]any) {
					id := id.(string)
					nodes = append(nodes, `{"id":"`+id+`","userContentEdits":`+orNull(edits[id])+`,"renames":`+orNull(renames[id])+`}`)
				}
				_, _ = w.Write([]byte(`{"data":{"nodes":[` + strings.Join(nodes, ",") + `]}}`))
			case strings.Contains(req.Query, "userContentEdits(first: 100, after:"):
				if req.Variables["id"] != "C1" || req.Variables["after"] != "E1" {
					t.Errorf("more history for %v", req.Variables)
				}
				_, _ = w.Write([]byte(`{"data":{"node":{"page":{"pageInfo":{"hasNextPage":false},"nodes":[
					{"editedAt":"2026-01-01T10:00:00Z","editor":{"login":"bob"},"diff":"see above, oops"}]}}}}`))
			case strings.Contains(req.Query, "timelineItems(first: 100, after:"):
				if req.Variables["id"] != "I1" || req.Variables["after"] != "T1" {
					t.Errorf("more renames for %v", req.Variables)
				}
				_, _ = w.Write([]byte(`{"data":{"node":{"page":{"pageInfo":{"hasNextPage":false},"nodes":[
					{"createdAt":"2026-01-03T12:00:00Z","actor":null,"previousTitle":"crash!"}]}}}}`))
			default:
				t.Errorf("unexpected query %s", req.Query)
			}
		default:
			http.NotFound(w, r)
		}
	}))
}

func TestConversationsReadsEveryPostWithItsHistory(t *testing.T) {
	srv := conversationsAPI(t, "")
	defer srv.Close()
	c, _ := testClient(srv.URL, true)

	var posts []Post
	if err := c.Conversations(context.Background(), "o", "r", func(page []Post) { posts = append(posts, page...) }); err != nil {
		t.Fatal(err)
	}
	byURL := map[string]Post{}
	for _, p := range posts {
		byURL[p.URL] = p
	}
	if len(posts) != 6 || len(byURL) != 6 {
		t.Fatalf("want 6 posts (the approval without text left out), got %d: %+v", len(posts), posts)
	}

	issue := byURL["https://github.com/o/r/issues/1"]
	if issue.Kind != PostIssue || issue.Number != 1 || issue.Author != "alice" || issue.Title != "crash" || issue.Text != "fixed\nnow" || !issue.Created.Equal(time.Date(2026, 1, 1, 10, 0, 0, 0, time.UTC)) {
		t.Fatalf("issue %+v", issue)
	}
	// Every title it had before, over two pages, with the rename that
	// replaced it.
	wantTitles := []Version{
		{Text: "crsh", ReplacedAt: time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC), ReplacedBy: "alice"},
		{Text: "crash!", ReplacedAt: time.Date(2026, 1, 3, 12, 0, 0, 0, time.UTC)},
	}
	if len(issue.Titles) != len(wantTitles) {
		t.Fatalf("issue titles %+v", issue.Titles)
	}
	for i, v := range wantTitles {
		if got := issue.Titles[i]; got.Text != v.Text || !got.ReplacedAt.Equal(v.ReplacedAt) || got.ReplacedBy != v.ReplacedBy {
			t.Fatalf("issue title %d: %+v, want %+v", i, got, v)
		}
	}
	// The newest edit is the current text and is left out; the version
	// deleted from the history has no text but still replaced "second".
	want := []Version{
		{Text: "original", ReplacedAt: time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC), ReplacedBy: "alice"},
		{Text: "second", ReplacedAt: time.Date(2026, 1, 3, 0, 0, 0, 0, time.UTC), ReplacedBy: "frank"},
	}
	if len(issue.Versions) != len(want) {
		t.Fatalf("issue versions %+v", issue.Versions)
	}
	for i, v := range want {
		if got := issue.Versions[i]; got.Text != v.Text || !got.ReplacedAt.Equal(v.ReplacedAt) || got.ReplacedBy != v.ReplacedBy {
			t.Fatalf("issue version %d: %+v, want %+v", i, got, v)
		}
	}

	pr := byURL["https://github.com/o/r/pull/2"]
	if pr.Kind != PostPullRequest || pr.Number != 2 || pr.Title != "fix" || len(pr.Versions) != 0 || len(pr.Titles) != 1 || pr.Titles[0].Text != "wip" || pr.Titles[0].ReplacedBy != "bob" {
		t.Fatalf("pull request %+v", pr)
	}
	comment := byURL["https://github.com/o/r/pull/2#issuecomment-1"]
	if comment.Kind != PostPullRequestComment || comment.Number != 2 || len(comment.Versions) != 1 || comment.Versions[0].Text != "see above, oops" || comment.Versions[0].ReplacedBy != "" {
		t.Fatalf("comment over two history pages: %+v", comment)
	}
	if rc := byURL["https://github.com/o/r/pull/2#discussion_r1"]; rc.Kind != PostReviewComment || rc.Number != 2 || rc.Author != "carol" {
		t.Fatalf("review comment %+v", rc)
	}
	if cc := byURL["https://github.com/o/r/commit/abc#commitcomment-1"]; cc.Kind != PostCommitComment || cc.Commit != "abcdef0123456789" || cc.Number != 0 {
		t.Fatalf("commit comment %+v", cc)
	}
	if review := byURL["https://github.com/o/r/pull/2#pullrequestreview-2"]; review.Kind != PostReview || review.Number != 2 || review.Text != "looks good" {
		t.Fatalf("review %+v", review)
	}
}

func TestConversationsCarriesOnPastAFailingList(t *testing.T) {
	srv := conversationsAPI(t, "/repos/o/r/pulls/comments")
	defer srv.Close()
	c, _ := testClient(srv.URL, true)

	n := 0
	err := c.Conversations(context.Background(), "o", "r", func(page []Post) { n += len(page) })
	if err == nil || !strings.Contains(err.Error(), "reading review comments") || !strings.Contains(err.Error(), "Resource not accessible") {
		t.Fatalf("error %v", err)
	}
	if n != 5 {
		t.Fatalf("the other lists must still be read: %d posts", n)
	}
}

func TestGraphQLWaitsOutItsRateLimit(t *testing.T) {
	t.Parallel()
	var calls atomic.Int32
	reset := time.Now().Truncate(time.Second).Add(time.Second)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			// GitHub answers a query over the GraphQL limit with 200.
			w.Header().Set("X-RateLimit-Limit", "5000")
			w.Header().Set("X-RateLimit-Remaining", "0")
			w.Header().Set("X-RateLimit-Reset", strconv.FormatInt(reset.Unix(), 10))
			w.Header().Set("X-RateLimit-Resource", "graphql")
			_, _ = w.Write([]byte(`{"errors":[{"type":"RATE_LIMITED","message":"API rate limit already exceeded for user ID 1."}]}`))
			return
		}
		_, _ = w.Write([]byte(`{"data":{"viewer":{"login":"patty"}}}`))
	}))
	defer srv.Close()
	c, told := testClient(srv.URL, true)

	data, err := graphQL[struct {
		Viewer actor `json:"viewer"`
	}](context.Background(), c, `{ viewer { login } }`, nil)
	if err != nil || data.Viewer.Login != "patty" {
		t.Fatalf("got %+v, %v", data, err)
	}
	if calls.Load() != 2 || time.Now().Before(reset) {
		t.Fatalf("want one retry after the reset, got %d calls", calls.Load())
	}
	if lines := told.get(); len(lines) != 1 || !strings.Contains(lines[0], "GitHub API rate limit reached") {
		t.Fatalf("operator told %q", lines)
	}
}

func TestGraphQLErrorsLeaveOutDeletedPosts(t *testing.T) {
	if err := graphQLErrors(nil, []graphQLError{{Type: "NOT_FOUND", Message: "gone"}}); err != nil {
		t.Fatalf("NOT_FOUND is no error: %v", err)
	}
	err := graphQLErrors(nil, []graphQLError{{Type: "FORBIDDEN", Message: "no"}, {Type: "FORBIDDEN", Message: "no"}, {Type: "NOT_FOUND", Message: "gone"}})
	if err == nil || err.Error() != "GraphQL: no" {
		t.Fatalf("got %v", err)
	}
}

func TestTrailingNumber(t *testing.T) {
	for url, want := range map[string]int{
		"https://api.github.com/repos/o/r/issues/12": 12,
		"https://api.github.com/repos/o/r/pulls/7":   7,
		"": 0,
	} {
		if got := trailingNumber(url); got != want {
			t.Errorf("trailingNumber(%q) = %d, want %d", url, got, want)
		}
	}
}
