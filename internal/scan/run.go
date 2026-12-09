package scan

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/teemow/patty/internal/disk"
	"github.com/teemow/patty/internal/github"
	"github.com/teemow/patty/internal/gitrepo"
	"github.com/teemow/patty/internal/source"
)

// RunOptions configure a run over many targets.
type RunOptions struct {
	Options
	// Cache holds the mirrors of GitHub targets.
	Cache *disk.Cache
	// Keep leaves mirrors in the cache after the scan for faster re-runs.
	Keep bool
	// Auth is used for HTTPS clones; nil for anonymous.
	Auth *gitrepo.Auth
	// GitHub is needed for the activity feed; nil disables it.
	GitHub *github.Client
	// Rewrites fetches commits the activity feed reports as force-pushed or deleted.
	Rewrites bool
	// ActivityPages caps the activity feed pages read per type and repository.
	ActivityPages int
	// Conversations scans the issues, pull requests, reviews and comments of
	// GitHub repositories too, and the earlier versions of their texts that
	// the edit histories keep. It needs a token: see conversations.
	Conversations bool
	// Parallel is the number of repositories processed at once.
	Parallel int
	// Progress receives phase messages; may be nil.
	Progress func(target, msg string)
}

// sizeSlack scales GitHub's reported repository size to what a mirror
// occupies on disk: pull request refs and fetched rewritten commits are not
// part of that figure, and a large repository has been measured at three
// times the reported size.
const sizeSlack = 3

// Run scans all targets and calls onResult as each completes, one call at
// a time. Results are returned in target order. With Verify, a credential
// several targets hold is verified once, and each of them reports the same
// answer. What a credential unlocks is known only after the last target:
// onResult sees findings without unlocks, and Run sets them afterwards on
// those same findings, in every target's result.
func Run(ctx context.Context, targets []source.Target, opts RunOptions, onResult func(Result)) []Result {
	if opts.Verify {
		opts.verdicts = newVerdicts()
	}
	results := make([]Result, len(targets))
	parallel := max(opts.Parallel, 1)
	sem := make(chan struct{}, parallel)
	var (
		wg       sync.WaitGroup
		reportMu sync.Mutex
	)
	for i, t := range targets {
		if ctx.Err() != nil {
			results[i] = Result{Target: t.Display, Err: ctx.Err(), Error: ctx.Err().Error()}
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			res := runOne(ctx, t, opts)
			if res.Err != nil {
				res.Error = res.Err.Error()
			}
			results[i] = res
			if onResult != nil {
				reportMu.Lock()
				onResult(res)
				reportMu.Unlock()
			}
		}()
	}
	wg.Wait()
	ix := newUnlockIndex(results...)
	for _, r := range results {
		ix.link(r.Findings, r.Target)
	}
	return results
}

func runOne(ctx context.Context, t source.Target, opts RunOptions) Result {
	progress := func(msg string) {
		if opts.Progress != nil {
			opts.Progress(t.Display, msg)
		}
	}
	if t.Local != "" {
		repo, err := gitrepo.Open(ctx, t.Local)
		if err != nil {
			return Result{Target: t.Display, Err: err}
		}
		if t.Dir != "" {
			return withFiles(ctx, t, repo, opts.Options, progress)
		}
		progress("scanning")
		return finish(ctx, t.Display, repo, Remote{}, opts.Options)
	}
	if t.Dir != "" {
		progress("scanning files")
		res, err := scanDir(ctx, t.Display, t.Dir, opts.Options)
		res.Err = err
		return res
	}
	return mirrored(ctx, t, opts, progress)
}

// mirrored mirrors a GitHub repository into the cache, fetches the commits
// its activity feed reports as rewritten, and scans every object and, when
// the run asks for them, the repository's conversations, verifying what
// both found once.
func mirrored(ctx context.Context, t source.Target, opts RunOptions, progress func(string)) Result {
	estimate := int64(float64(t.Repo.SizeKB)*1024*sizeSlack) + disk.MiB
	path := opts.Cache.RepoPath("github.com", t.Repo.Owner, t.Repo.Name)
	if err := opts.Cache.Admit(path, estimate); err != nil {
		res := Result{Target: t.Display, Err: err}
		res.Skipped = errors.Is(err, disk.ErrBudget)
		return res
	}
	defer opts.Cache.Release(path)
	if !opts.Keep {
		defer removeMirror(path, opts.Cache.Dir)
	}

	progress(fmt.Sprintf("mirroring (~%s)", disk.FormatSize(estimate)))
	repo, err := gitrepo.Mirror(ctx, t.Repo.CloneURL(), path, opts.Auth)
	if err != nil {
		return Result{Target: t.Display, Err: err}
	}
	disk.Touch(path)
	var notes []string
	if free, err := disk.Free(path); err == nil && free < opts.Cache.MinFree {
		notes = append(notes, fmt.Sprintf("mirror is %s, drive is down to %s free (below --min-free %s)", disk.FormatSize(repo.DiskUsage()), disk.FormatSize(free), disk.FormatSize(opts.Cache.MinFree)))
	}

	var remote Remote
	var fetched, lost int
	if opts.Rewrites && opts.GitHub != nil {
		var more []string
		remote.Rewrites, fetched, lost, more, err = fetchRewrites(ctx, t, repo, opts, progress)
		if err != nil {
			return Result{Target: t.Display, Err: err}
		}
		notes = append(notes, more...)
	}
	if opts.GitHub != nil && opts.GitHub.Authenticated() {
		if remote.Contributors, err = opts.GitHub.Contributors(ctx, t.Repo.Owner, t.Repo.Name, maxLogins); err != nil {
			notes = append(notes, "contributors unavailable: "+err.Error())
		}
	}

	talk := opts.conversations()
	scanOpts := opts.Options
	scanOpts.Verify = opts.Verify && !talk
	progress("scanning")
	res := finish(ctx, t.Display, repo, remote, scanOpts)
	if talk && res.Err == nil {
		progress("reading issues, pull requests and comments")
		posts, err := scanConversations(ctx, t.Display, func(fn func([]github.Post)) error {
			return opts.GitHub.Conversations(ctx, t.Repo.Owner, t.Repo.Name, fn)
		}, scanOpts)
		if err != nil {
			res.Err = err
			return res
		}
		res = combine(ctx, res, posts, opts.Options)
	}
	res.Stats.Rewrites = fetched
	res.Stats.Unavailable = lost
	res.Stats.Disk = repo.DiskUsage()
	res.Notes = append(res.Notes, notes...)
	return res
}

// fetchRewrites reads the activity feed for force pushes and branch
// deletions and fetches the commits they took away into the mirror. It
// returns the rewrites and how many of their commits GitHub still served
// and no longer did.
func fetchRewrites(ctx context.Context, t source.Target, repo *gitrepo.Repo, opts RunOptions, progress func(string)) (rewrites []Rewrite, fetched, lost int, notes []string, err error) {
	progress("reading activity feed")
	rws, err := opts.GitHub.Rewrites(ctx, t.Repo.Owner, t.Repo.Name, max(opts.ActivityPages, 1))
	if err != nil {
		notes = append(notes, "activity feed unavailable: "+err.Error())
	}
	byBefore := map[string]github.Rewrite{}
	var shas []string
	for _, rw := range rws {
		if _, dup := byBefore[rw.Before]; !dup {
			byBefore[rw.Before] = rw
			shas = append(shas, rw.Before)
		}
	}
	if len(shas) == 0 {
		return nil, 0, 0, notes, nil
	}
	progress(fmt.Sprintf("fetching %d rewritten commits", len(shas)))
	got, unavailable, err := repo.FetchSHAs(ctx, shas)
	if err != nil {
		return nil, 0, 0, notes, err
	}
	for sha, rw := range byBefore {
		rewrites = append(rewrites, Rewrite{SHA: sha, Description: rw.Describe()})
	}
	if len(unavailable) > 0 {
		notes = append(notes, fmt.Sprintf("%d rewritten commits are no longer served by GitHub", len(unavailable)))
	}
	return rewrites, len(got), len(unavailable), notes, nil
}

// withFiles scans a repository's object database and the files below the
// target's directory, and merges both into one result, so a credential
// found in history and on disk is one finding with every location. The
// findings are verified once, after the merge.
func withFiles(ctx context.Context, t source.Target, repo *gitrepo.Repo, opts Options, progress func(string)) Result {
	scanOpts := opts
	scanOpts.Verify = false
	progress("scanning")
	res := finish(ctx, t.Display, repo, Remote{}, scanOpts)
	if res.Err != nil {
		return res
	}
	progress("scanning working tree")
	files, err := scanDir(ctx, t.Display, t.Dir, scanOpts)
	if err != nil {
		res.Err = err
		return res
	}
	return combine(ctx, res, files, opts)
}

// combine merges a second scan of the same target into res, so a credential
// both found is one finding with every location, and verifies the merged
// findings once when opts asks for it; the scans themselves must not have.
func combine(ctx context.Context, res, more Result, opts Options) Result {
	res.Findings = Merge([]Result{res, more})
	res.sightings = append(res.sightings, more.sightings...)
	res.Stats.add(more.Stats)
	res.Notes = append(res.Notes, more.Notes...)
	if opts.Verify {
		verify(ctx, opts, res.Findings)
		SortFindings(res.Findings)
	}
	return res
}

func finish(ctx context.Context, name string, repo *gitrepo.Repo, remote Remote, opts Options) Result {
	res, err := scanRepo(ctx, name, repo, remote, opts)
	if err != nil {
		res.Err = err
		return res
	}
	if n, err := repo.RefCount(ctx); err == nil {
		res.Stats.Refs = n
	}
	return res
}

// removeMirror deletes a mirror and the owner/host directories it leaves
// empty below the cache root, so a cache dir never fills with empty folders.
func removeMirror(path, root string) {
	_ = os.RemoveAll(path)
	root = filepath.Clean(root)
	for dir := filepath.Dir(path); dir != root && strings.HasPrefix(dir, root+string(filepath.Separator)); dir = filepath.Dir(dir) {
		if os.Remove(dir) != nil { // not empty: stop
			return
		}
	}
}
