package github

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/google/go-github/v93/github"
)

// PostKind says what a post is and what it belongs to.
type PostKind string

const (
	// PostIssue is the title and description of an issue.
	PostIssue PostKind = "issue"
	// PostPullRequest is the title and description of a pull request.
	PostPullRequest PostKind = "pull_request"
	// PostIssueComment is a comment in an issue's conversation.
	PostIssueComment PostKind = "issue_comment"
	// PostPullRequestComment is a comment in a pull request's conversation.
	PostPullRequestComment PostKind = "pull_request_comment"
	// PostReview is the text a review of a pull request was submitted with.
	PostReview PostKind = "review"
	// PostReviewComment is a comment on a line of a pull request's diff.
	PostReviewComment PostKind = "review_comment"
	// PostCommitComment is a comment on a commit.
	PostCommitComment PostKind = "commit_comment"
)

// Post is one text of a repository's conversations, which live on GitHub
// rather than in git: an issue or pull request with its title, a review, or
// a comment.
type Post struct {
	Kind PostKind
	// Number is the issue or pull request the post belongs to; 0 for a
	// commit comment.
	Number int
	// Commit is the commit a commit comment is on.
	Commit  string
	URL     string
	Author  string
	Created time.Time
	// Title is what an issue or pull request is called now; empty for any
	// other post.
	Title string
	// Titles are the earlier titles of an issue or pull request, oldest
	// first, each with the rename that replaced it: its timeline shows every
	// one of them.
	Titles []Version
	// Text is what the post says now: for an issue or pull request its
	// description.
	Text string
	// Versions are the earlier versions of the text its edit history keeps,
	// oldest first: none for a post nobody edited, or whose history could
	// not be read.
	Versions []Version

	id     string // GraphQL node id
	edited bool   // changed after it was written, so it may have a history
}

// Version is an earlier version of a post's text, as its edit history
// keeps it, or an earlier title, with the edit or rename that replaced it.
type Version struct {
	Text string
	// ReplacedAt and ReplacedBy describe the edit or rename that replaced
	// this version; zero when the history does not say.
	ReplacedAt time.Time
	ReplacedBy string
}

// perPage is the most items GitHub returns per request, REST or GraphQL.
const perPage = 100

// Conversations reads every post of a repository: issues and pull requests,
// the comments of their conversations, review comments, commit comments and
// reviews, each with the earlier versions its edit history keeps, and every
// issue and pull request with the titles it had before. It hands them to fn
// a page at a time, so a repository with a million comments is never held
// in memory at once.
//
// Four REST lists, a hundred posts a request, carry everything but the
// reviews, which REST only lists per pull request and GraphQL lists for a
// hundred pull requests at once. The edit histories and title changes of
// the posts on a page that changed after they were written come from
// GraphQL too, one request per page. Both APIs wait out their rate limits the way call does. A list
// that fails does not stop the others: the error names every list and
// history that could not be read completely.
func (c *Client) Conversations(ctx context.Context, owner, name string, fn func([]Post)) error {
	var errs errorSet
	page := func(posts []Post) {
		errs.add(c.histories(ctx, posts))
		fn(posts)
	}
	lists := []struct {
		what string
		read func(ctx context.Context, owner, name string, fn func([]Post)) error
	}{
		{"issues and pull requests", c.issues},
		{"issue and pull request comments", c.issueComments},
		{"review comments", c.reviewComments},
		{"commit comments", c.commitComments},
		{"reviews", c.reviews},
	}
	for _, l := range lists {
		if err := l.read(ctx, owner, name, page); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			errs.add(fmt.Errorf("reading %s: %w", l.what, err))
		}
	}
	return errs.err()
}

// restList reads every page of a REST list, by page number or by cursor,
// whichever its Link header uses, and hands each page to fn as posts.
func restList[T any](ctx context.Context, c *Client, list func(page int, after string) ([]T, *github.Response, error), post func(T) Post, fn func([]Post)) error {
	page, after := 0, ""
	for {
		batch, resp, err := call(ctx, c, func() ([]T, *github.Response, error) { return list(page, after) })
		if err != nil {
			return err
		}
		posts := make([]Post, 0, len(batch))
		for _, item := range batch {
			posts = append(posts, post(item))
		}
		fn(posts)
		if len(batch) == 0 || (resp.NextPage == 0 && resp.After == "") {
			return nil
		}
		if resp.NextPage == page && resp.After == after {
			return fmt.Errorf("page %d links to itself", page)
		}
		page, after = resp.NextPage, resp.After
	}
}

// restPost is the post a REST item describes. Its updated_at moves with
// every edit, and for an issue with every comment and label too, which only
// means its history is asked for when it has none.
func restPost(kind PostKind, number int, body, nodeID, url string, user *github.User, created, updated github.Timestamp) Post {
	return Post{
		Kind: kind, Number: number, URL: url, Author: user.GetLogin(), Created: created.Time,
		Text: body, id: nodeID, edited: updated.After(created.Time),
	}
}

func (c *Client) issues(ctx context.Context, owner, name string, fn func([]Post)) error {
	return restList(ctx, c, func(page int, after string) ([]*github.Issue, *github.Response, error) {
		opts := &github.IssueListByRepoOptions{State: "all", Sort: "created", Direction: "asc"}
		opts.ListOptions = github.ListOptions{PerPage: perPage, Page: page}
		opts.After = after
		return c.gh.Issues.ListByRepo(ctx, owner, name, opts)
	}, func(i *github.Issue) Post {
		kind := PostIssue
		if i.IsPullRequest() {
			kind = PostPullRequest
		}
		p := restPost(kind, i.GetNumber(), i.GetBody(), i.GetNodeID(), i.GetHTMLURL(), i.User, i.GetCreatedAt(), i.GetUpdatedAt())
		p.Title = i.GetTitle()
		return p
	}, fn)
}

func (c *Client) issueComments(ctx context.Context, owner, name string, fn func([]Post)) error {
	return restList(ctx, c, func(page int, _ string) ([]*github.IssueComment, *github.Response, error) {
		opts := &github.IssueListCommentsOptions{Sort: new("created"), Direction: new("asc"), ListOptions: github.ListOptions{PerPage: perPage, Page: page}}
		return c.gh.Issues.ListComments(ctx, owner, name, 0, opts)
	}, func(ic *github.IssueComment) Post {
		kind := PostIssueComment
		if strings.Contains(ic.GetHTMLURL(), "/pull/") {
			kind = PostPullRequestComment
		}
		return restPost(kind, trailingNumber(ic.GetIssueURL()), ic.GetBody(), ic.GetNodeID(), ic.GetHTMLURL(), ic.User, ic.GetCreatedAt(), ic.GetUpdatedAt())
	}, fn)
}

func (c *Client) reviewComments(ctx context.Context, owner, name string, fn func([]Post)) error {
	return restList(ctx, c, func(page int, _ string) ([]*github.PullRequestComment, *github.Response, error) {
		opts := &github.PullRequestListCommentsOptions{Sort: "created", Direction: "asc", ListOptions: github.ListOptions{PerPage: perPage, Page: page}}
		return c.gh.PullRequests.ListComments(ctx, owner, name, 0, opts)
	}, func(rc *github.PullRequestComment) Post {
		return restPost(PostReviewComment, trailingNumber(rc.GetPullRequestURL()), rc.GetBody(), rc.GetNodeID(), rc.GetHTMLURL(), rc.User, rc.GetCreatedAt(), rc.GetUpdatedAt())
	}, fn)
}

func (c *Client) commitComments(ctx context.Context, owner, name string, fn func([]Post)) error {
	return restList(ctx, c, func(page int, _ string) ([]*github.RepositoryComment, *github.Response, error) {
		return c.gh.Repositories.ListComments(ctx, owner, name, &github.ListOptions{PerPage: perPage, Page: page})
	}, func(rc *github.RepositoryComment) Post {
		p := restPost(PostCommitComment, 0, rc.GetBody(), rc.GetNodeID(), rc.GetHTMLURL(), rc.User, rc.GetCreatedAt(), rc.GetUpdatedAt())
		p.Commit = rc.GetCommitID()
		return p
	}, fn)
}

// trailingNumber is the number an API URL ends in: the issue of
// .../issues/12, the pull request of .../pulls/7.
func trailingNumber(url string) int {
	n, _ := strconv.Atoi(url[strings.LastIndexByte(url, '/')+1:])
	return n
}

type pageInfo struct {
	HasNextPage bool   `json:"hasNextPage"`
	EndCursor   string `json:"endCursor"`
}

// connection is one page of a GraphQL list.
type connection[T any] struct {
	PageInfo pageInfo `json:"pageInfo"`
	Nodes    []T      `json:"nodes"`
}

// rest reads the pages of a node's list that follow first. query takes the
// node's $id and an $after cursor and selects the list as page.
func rest[T any](ctx context.Context, c *Client, query, id string, first connection[T]) ([]T, error) {
	nodes, page := first.Nodes, first.PageInfo
	for page.HasNextPage {
		data, err := graphQL[struct {
			Node *struct {
				Page connection[T] `json:"page"`
			} `json:"node"`
		}](ctx, c, query, map[string]any{"id": id, "after": page.EndCursor})
		if err != nil {
			return nil, err
		}
		if data.Node == nil {
			break
		}
		nodes, page = append(nodes, data.Node.Page.Nodes...), data.Node.Page.PageInfo
	}
	return nodes, nil
}

// actor is the author or editor of a post; null for a deleted account.
type actor struct {
	Login string `json:"login"`
}

func (a *actor) login() string {
	if a == nil {
		return ""
	}
	return a.Login
}

// cursor is the GraphQL value of an after argument: null for the first page.
func cursor(after string) any {
	if after == "" {
		return nil
	}
	return after
}

const reviewsFragment = `
fragment reviews on PullRequestReviewConnection {
  pageInfo { hasNextPage endCursor }
  nodes { id url body createdAt lastEditedAt author { login } }
}`

const reviewsQuery = `query($owner: String!, $name: String!, $after: String) {
  repository(owner: $owner, name: $name) {
    pullRequests(first: 100, after: $after, orderBy: {field: CREATED_AT, direction: ASC}) {
      pageInfo { hasNextPage endCursor }
      nodes { id number reviews(first: 100) { ...reviews } }
    }
  }
}` + reviewsFragment

const moreReviewsQuery = `query($id: ID!, $after: String) {
  node(id: $id) { ... on PullRequest { page: reviews(first: 100, after: $after) { ...reviews } } }
}` + reviewsFragment

type review struct {
	ID           string     `json:"id"`
	URL          string     `json:"url"`
	Body         string     `json:"body"`
	CreatedAt    time.Time  `json:"createdAt"`
	LastEditedAt *time.Time `json:"lastEditedAt"`
	Author       *actor     `json:"author"`
}

type pullRequestPage struct {
	Repository *struct {
		PullRequests struct {
			PageInfo pageInfo `json:"pageInfo"`
			Nodes    []struct {
				ID      string             `json:"id"`
				Number  int                `json:"number"`
				Reviews connection[review] `json:"reviews"`
			} `json:"nodes"`
		} `json:"pullRequests"`
	} `json:"repository"`
}

// reviews reads the text every review was submitted with, a hundred pull
// requests a request, and pages through the reviews of a pull request that
// has more than a hundred. A review submitted without text, an approval,
// has nothing to scan, unless it was edited.
func (c *Client) reviews(ctx context.Context, owner, name string, fn func([]Post)) error {
	after := ""
	for {
		data, err := graphQL[pullRequestPage](ctx, c, reviewsQuery, map[string]any{"owner": owner, "name": name, "after": cursor(after)})
		if err != nil {
			return err
		}
		if data.Repository == nil {
			return errors.New("repository not found")
		}
		var posts []Post
		for _, pr := range data.Repository.PullRequests.Nodes {
			reviews, err := rest(ctx, c, moreReviewsQuery, pr.ID, pr.Reviews)
			if err != nil {
				return err
			}
			posts = appendReviews(posts, pr.Number, reviews)
		}
		fn(posts)
		next := data.Repository.PullRequests.PageInfo
		if !next.HasNextPage {
			return nil
		}
		after = next.EndCursor
	}
}

func appendReviews(posts []Post, number int, reviews []review) []Post {
	for _, r := range reviews {
		if r.Body == "" && r.LastEditedAt == nil {
			continue
		}
		posts = append(posts, Post{
			Kind: PostReview, Number: number, URL: r.URL, Author: r.Author.login(), Created: r.CreatedAt,
			Text: r.Body, id: r.ID, edited: r.LastEditedAt != nil,
		})
	}
	return posts
}

const editsFragment = `
fragment edits on UserContentEditConnection {
  pageInfo { hasNextPage endCursor }
  nodes { editedAt deletedAt editor { login } diff }
}`

// renamesFragments select the title changes in the timeline of an issue
// and of a pull request: two types of list with the same fields.
const renamesFragments = `
fragment issueRenames on IssueTimelineItemsConnection {` + renamesSelection + `}
fragment pullRequestRenames on PullRequestTimelineItemsConnection {` + renamesSelection + `}`

const renamesSelection = `
  pageInfo { hasNextPage endCursor }
  nodes { ... on RenamedTitleEvent { createdAt actor { login } previousTitle } }
`

const historiesQuery = `query($ids: [ID!]!) {
  nodes(ids: $ids) {
    id
    ... on Comment { userContentEdits(first: 100) { ...edits } }
    ... on Issue { renames: timelineItems(first: 100, itemTypes: [RENAMED_TITLE_EVENT]) { ...issueRenames } }
    ... on PullRequest { renames: timelineItems(first: 100, itemTypes: [RENAMED_TITLE_EVENT]) { ...pullRequestRenames } }
  }
}` + editsFragment + renamesFragments

const moreEditsQuery = `query($id: ID!, $after: String) {
  node(id: $id) { ... on Comment { page: userContentEdits(first: 100, after: $after) { ...edits } } }
}` + editsFragment

const moreRenamesQuery = `query($id: ID!, $after: String) {
  node(id: $id) {
    ... on Issue { page: timelineItems(first: 100, after: $after, itemTypes: [RENAMED_TITLE_EVENT]) { ...issueRenames } }
    ... on PullRequest { page: timelineItems(first: 100, after: $after, itemTypes: [RENAMED_TITLE_EVENT]) { ...pullRequestRenames } }
  }
}` + renamesFragments

// edit is one entry of a post's edit history. Despite its name, diff holds
// the whole text as it stood after the edit; it is null once someone
// deleted that version from the history.
type edit struct {
	EditedAt  time.Time  `json:"editedAt"`
	DeletedAt *time.Time `json:"deletedAt"`
	Editor    *actor     `json:"editor"`
	Diff      *string    `json:"diff"`
}

// rename is a title change in the timeline of an issue or pull request.
type rename struct {
	CreatedAt     time.Time `json:"createdAt"`
	Actor         *actor    `json:"actor"`
	PreviousTitle string    `json:"previousTitle"`
}

// history is what GraphQL keeps of a post beyond what it says now: the
// first page of its edit history and, for an issue or pull request, of its
// title changes.
type history struct {
	ID      string              `json:"id"`
	Edits   *connection[edit]   `json:"userContentEdits"`
	Renames *connection[rename] `json:"renames"`
}

// histories reads the edit history and title changes of every post on the
// page that changed after it was written, a hundred posts a request, and
// fills in their Versions and Titles.
func (c *Client) histories(ctx context.Context, posts []Post) error {
	index := map[string]int{}
	var ids []string
	for i, p := range posts {
		if p.edited && p.id != "" {
			index[p.id] = i
			ids = append(ids, p.id)
		}
	}
	for len(ids) > 0 {
		batch := ids[:min(len(ids), perPage)]
		ids = ids[len(batch):]
		data, err := graphQL[struct {
			Nodes []*history `json:"nodes"`
		}](ctx, c, historiesQuery, map[string]any{"ids": batch})
		if err != nil {
			return fmt.Errorf("reading edit histories: %w", err)
		}
		for _, h := range data.Nodes {
			if h == nil {
				continue
			}
			if err := c.fill(ctx, &posts[index[h.ID]], h); err != nil {
				return fmt.Errorf("reading edit histories: %w", err)
			}
		}
	}
	return nil
}

// fill sets a post's earlier versions and titles from its history, reading
// whatever did not fit on the first page.
func (c *Client) fill(ctx context.Context, p *Post, h *history) error {
	if h.Edits != nil && len(h.Edits.Nodes) > 0 {
		edits, err := rest(ctx, c, moreEditsQuery, h.ID, *h.Edits)
		if err != nil {
			return err
		}
		p.Versions = versions(edits, p.Text)
	}
	if h.Renames != nil && len(h.Renames.Nodes) > 0 {
		renames, err := rest(ctx, c, moreRenamesQuery, h.ID, *h.Renames)
		if err != nil {
			return err
		}
		p.Titles = titles(renames)
	}
	return nil
}

// titles turns the title changes of an issue or pull request, oldest first
// as its timeline lists them, into its earlier titles, each with the rename
// that replaced it.
func titles(renames []rename) []Version {
	var out []Version
	for _, r := range renames {
		if r.PreviousTitle != "" {
			out = append(out, Version{Text: r.PreviousTitle, ReplacedAt: r.CreatedAt, ReplacedBy: r.Actor.login()})
		}
	}
	return out
}

// versions turns an edit history, newest edit first as GitHub lists it,
// into the earlier versions of a post's text, oldest first, each with the
// edit that replaced it. The newest edit is left out when it is what the
// post says now. A version deleted from the history has no text to scan,
// but its edit still replaced the version before it.
func versions(edits []edit, current string) []Version {
	var out []Version
	for i := len(edits) - 1; i >= 0; i-- {
		e := edits[i]
		if e.Diff == nil || e.DeletedAt != nil {
			continue
		}
		if i == 0 && sameText(*e.Diff, current) {
			break
		}
		v := Version{Text: *e.Diff}
		if i > 0 {
			v.ReplacedAt, v.ReplacedBy = edits[i-1].EditedAt, edits[i-1].Editor.login()
		}
		out = append(out, v)
	}
	return out
}

// sameText compares two versions of a text the way a browser submits them,
// with either line ending.
func sameText(a, b string) bool {
	return strings.ReplaceAll(a, "\r\n", "\n") == strings.ReplaceAll(b, "\r\n", "\n")
}
