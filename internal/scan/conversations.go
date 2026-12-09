package scan

import (
	"context"
	"errors"
	"sort"
	"time"

	"github.com/teemow/patty/internal/github"
)

// postHit is one place a token was found in a repository's conversations:
// the post, whether in its title or its text, and which version of that
// part, counted from the oldest GitHub keeps; the number of earlier versions
// is what the post says now.
type postHit struct {
	postPart
	version int
}

// postPart is the title or the text of a post. A title has no edit history
// to delete versions from: its timeline shows every earlier one, so a token
// in it is located apart from the post's text.
type postPart struct {
	url   string
	title bool
}

// scanConversations scans the posts of a repository's conversations as read
// hands them over, a page at a time: what every issue, pull request, review
// and comment says now, every earlier version its edit history keeps, and
// every title an issue or pull request had before. A token is located in
// the post, and when it is no longer in what the post says now, by the edit
// or rename that took it out: either leaves the token where everyone who
// can read the post can still see it. What read could not read is noted in
// the result; only a cancelled ctx is an error. The findings have no
// unlocks yet: Run links them once every target is scanned.
func scanConversations(ctx context.Context, name string, read func(fn func([]github.Post)) error, opts Options) (Result, error) {
	start := time.Now()
	res := Result{Target: name}
	s := postScan{c: newCollector[postHit](opts), held: map[string]github.Post{}}
	err := read(func(page []github.Post) {
		var n int64
		for _, p := range page {
			n += s.post(p)
			res.Stats.Posts++
			res.Stats.Versions += len(p.Versions) + len(p.Titles)
		}
		s.c.read(n)
	})
	if ctx.Err() != nil {
		return res, ctx.Err()
	}
	for _, e := range unjoin(err) {
		res.Notes = append(res.Notes, "conversations incomplete: "+e.Error())
	}
	res.Stats.Bytes = s.c.bytes

	for value, hits := range s.c.hits {
		f := s.c.findings[value]
		newest := map[postPart]int{} // the newest version of a part that holds the token
		for h := range hits {
			if v, ok := newest[h.postPart]; !ok || h.version > v {
				newest[h.postPart] = h.version
			}
		}
		for part, version := range newest {
			f.Locations = append(f.Locations, postLocation(name, s.held[part.url], part.title, version))
		}
		sortPostLocations(f.Locations)
	}
	identify(s.c.registry, s.c.findings)
	s.c.bind(func(h postHit) string { return h.url })
	res.Findings = s.c.results(ctx, opts)
	res.Stats.Duration = time.Since(start)
	return res, nil
}

// postScan collects the tokens in posts and keeps what a location needs of
// the posts they were found in.
type postScan struct {
	c    *collector[postHit]
	held map[string]github.Post // the posts a token was found in, without their texts
}

// post scans a post's title and text, each with its earlier versions, and
// returns how many bytes that was.
func (s *postScan) post(p github.Post) int64 {
	return s.part(p, true, p.Titles, p.Title) + s.part(p, false, p.Versions, p.Text)
}

func (s *postScan) part(p github.Post, title bool, earlier []github.Version, now string) int64 {
	at := func(version int) func(int) postHit {
		return func(int) postHit {
			if _, ok := s.held[p.URL]; !ok {
				s.held[p.URL] = withoutTexts(p)
			}
			return postHit{postPart{p.URL, title}, version}
		}
	}
	var n int64
	for i, v := range earlier {
		s.c.find([]byte(v.Text), at(i))
		n += int64(len(v.Text))
	}
	if now != "" {
		s.c.observe(p.URL, []byte(now))
	}
	s.c.find([]byte(now), at(len(earlier)))
	return n + int64(len(now))
}

// withoutTexts keeps what a location needs of a post: everything but the
// texts, which a long scan must not hold on to.
func withoutTexts(p github.Post) github.Post {
	p.Title, p.Text = "", ""
	p.Titles, p.Versions = withoutText(p.Titles), withoutText(p.Versions)
	return p
}

func withoutText(versions []github.Version) []github.Version {
	out := make([]github.Version, len(versions))
	for i, v := range versions {
		out[i] = github.Version{ReplacedAt: v.ReplacedAt, ReplacedBy: v.ReplacedBy}
	}
	return out
}

// postLocation places a token in a post's title or text; version is the
// newest version of that part that holds it.
func postLocation(repo string, p github.Post, title bool, version int) Location {
	post := &Post{Kind: p.Kind, Number: p.Number, Commit: p.Commit, URL: p.URL, Author: p.Author, Date: timestamp(p.Created), Title: title}
	earlier := p.Versions
	if title {
		earlier = p.Titles
	}
	if version < len(earlier) {
		v := earlier[version]
		post.EditedOut = &Edit{Date: timestamp(v.ReplacedAt), Editor: v.ReplacedBy}
	}
	return Location{Repo: repo, ObjectType: "post", Post: post}
}

func timestamp(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// sortPostLocations orders the posts a token was found in by when they were
// written, then by URL, a post's title before its text.
func sortPostLocations(locs []Location) {
	sort.Slice(locs, func(i, j int) bool {
		a, b := locs[i].Post, locs[j].Post
		if a.Date != b.Date {
			return a.Date < b.Date
		}
		if a.URL != b.URL {
			return a.URL < b.URL
		}
		return a.Title && !b.Title
	})
}

// unjoin lists the errors errors.Join combined, or err alone.
func unjoin(err error) []error {
	if err == nil {
		return nil
	}
	var joined interface{ Unwrap() []error }
	if errors.As(err, &joined) {
		return joined.Unwrap()
	}
	return []error{err}
}

// conversations reports whether a run reads the conversations of its GitHub
// repositories: they are asked for, and there is a token to read them with.
// GraphQL, which holds the edit histories and the reviews, refuses
// anonymous requests, and sixty requests an hour would not get far.
func (o RunOptions) conversations() bool {
	return o.Conversations && o.GitHub != nil && o.GitHub.Authenticated()
}
