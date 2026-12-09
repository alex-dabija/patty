// Package report renders scan results for terminals and machines.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/teemow/patty/internal/detect"
	"github.com/teemow/patty/internal/disk"
	"github.com/teemow/patty/internal/scan"
)

// Options control text rendering.
type Options struct {
	Color       bool
	ShowSecrets bool
	// AllRefs lists every ref a commit is on instead of the first few.
	AllRefs bool
	// Providers answers where a credential of each kind is revoked. It is
	// required for Text: the caller assembles it, so this package need not
	// know any provider. A nil registry is a programming error and panics.
	Providers *detect.Registry
}

func (o Options) providers() *detect.Registry {
	if o.Providers == nil {
		panic("report: Options.Providers is nil")
	}
	return o.Providers
}

// refLimit is how many refs a location line names before "+N more".
const refLimit = 5

func (o Options) refLimit() int {
	if o.AllRefs {
		return 0
	}
	return refLimit
}

const (
	reset  = "\033[0m"
	bold   = "\033[1m"
	dim    = "\033[2m"
	red    = "\033[31m"
	green  = "\033[32m"
	yellow = "\033[33m"
)

// printer writes report text; write errors on a terminal are not actionable.
type printer struct{ w io.Writer }

func (p printer) f(format string, args ...any) { _, _ = fmt.Fprintf(p.w, format, args...) }

func (p printer) ln() { _, _ = fmt.Fprintln(p.w) }

func (o Options) paint(code, s string) string {
	if !o.Color || s == "" {
		return s
	}
	return code + s + reset
}

// StatusLine renders the one-line outcome for a target as it completes.
func StatusLine(r scan.Result, o Options) string {
	mark, color := "✔", green
	switch {
	case r.Skipped:
		mark, color = "–", yellow
	case r.Err != nil:
		mark, color = "✘", red
	case len(r.Findings) > 0:
		mark, color = "!", red
	}
	line := fmt.Sprintf("%s %-32s %s", o.paint(color, mark), r.Target, o.paint(dim, scan.Describe(r)))
	if n := len(r.Findings); n > 0 {
		line += " · " + o.paint(bold+red, fmt.Sprintf("%d %s", n, Plural(n, "credential", "credentials")))
	}
	for _, note := range r.Notes {
		line += "\n  " + o.paint(yellow, "note: "+note)
	}
	return line
}

// Text writes the final report: every distinct credential with all the
// places it was found, followed by a summary line.
func Text(w io.Writer, results []scan.Result, o Options) {
	p := printer{w}
	findings := scan.Merge(results)
	s := scan.Summarize(results)
	registry := o.providers()
	onDisk := fileTargets(results)

	if len(findings) == 0 {
		p.f("\n%s %s\n", o.paint(green+bold, "No credentials found"), o.paint(dim, footer(s)))
		return
	}

	head := fmt.Sprintf("%d %s found", len(findings), Plural(len(findings), "credential", "credentials"))
	var counts []string
	if s.Active > 0 {
		counts = append(counts, o.paint(red+bold, fmt.Sprintf("%d active", s.Active)))
	}
	if s.Canaries > 0 {
		counts = append(counts, o.paint(green, fmt.Sprintf("%d %s", s.Canaries, Plural(s.Canaries, "canary", "canaries"))))
	}
	if len(counts) > 0 {
		head += " (" + strings.Join(counts, ", ") + ")"
	}
	p.f("\n%s %s\n", o.paint(bold, head), o.paint(dim, footer(s)))

	for _, f := range findings {
		value := f.Redacted
		if o.ShowSecrets {
			value = f.Token
		}
		state, color := "unverified", yellow
		if f.Verification != nil {
			state = string(f.Verification.Status)
			switch f.Verification.Status {
			case detect.StatusActive:
				state, color = "ACTIVE", red+bold
			case detect.StatusRevoked:
				color = green
			}
		}
		if f.Canary {
			state, color = string(detect.StatusCanary), green
		}
		p.f("\n%s %-10s %-24s %s  %s", o.paint(color, "●"), o.paint(color, state), f.Kind, o.paint(bold, value), o.paint(dim, "fp "+f.Fingerprint))
		if f.Attribution != "" {
			p.f("  %s", o.paint(dim, elideLongWords(f.Attribution)))
		}
		if v := f.Verification; v != nil {
			for _, part := range []string{v.Detail, issuedTo(*v), expires(*v)} {
				if part != "" {
					p.f("  %s", o.paint(dim, part))
				}
			}
		}
		if !f.ChecksumVerified {
			p.f("  %s", o.paint(dim, "(shape match, no checksum)"))
		}
		p.ln()
		for _, l := range f.Locations {
			where := l.Path
			if l.ObjectType == "commit" {
				where = "commit message"
			} else if where == "" {
				where = "object " + short(l.Object)
			} else {
				where = fmt.Sprintf("%s:%d", where, l.Line)
			}
			p.f("    %s  %s", o.paint(bold, l.Repo), where)
			if c := l.Commit; c != nil {
				p.f("  %s %s %s %s", o.paint(dim, short(c.SHA)), o.paint(dim, day(c.Date)), c.Author, o.paint(dim, "· "+truncate(c.Subject, 60)))
			}
			p.ln()
			p.f("    %s  %s\n", strings.Repeat(" ", len(l.Repo)), o.paint(dim, reachability(l, o, onDisk[l.Repo])))
		}
		for _, line := range Remediation(f, registry) {
			p.f("    %s %-8s %s\n", o.paint(color, "↳"), o.paint(bold, line.Label), line.Text)
		}
	}
	p.ln()
}

func issuedTo(v detect.Verification) string {
	if issuer := v.Issuer(); issuer != "" {
		return "issued to " + issuer
	}
	return ""
}

func expires(v detect.Verification) string {
	if v.Expires != "" {
		return "expires " + v.Expires
	}
	return ""
}

// Step is one line of advice under a finding.
type Step struct {
	Label string
	Text  string
}

// unlockLimit is how many files the unlocks line names per repository
// before "+N more".
const unlockLimit = 3

// canaryAdvice is all the report says about a canary token.
const canaryAdvice = "a tripwire that alerts its owner whenever it is used: leave it live and where it is, and do not revoke it or rewrite it out of history; if --verify set it off, tell its owner the alert came from this scan"

// Remediation says what to do about a credential: what it unlocks in the
// scanned repositories when its provider can tell, how to revoke it, where
// it is still configured on this machine, and what its history needs. A
// credential its provider already rejects needs nothing, and a canary
// token only the advice to leave it alone.
func Remediation(f scan.Finding, registry *detect.Registry) []Step {
	if f.Canary {
		return []Step{{"canary", canaryAdvice}}
	}
	var steps []Step
	provider := registry.ProviderName(f.Kind)
	if info := registry.Info(f.Kind); info.UnlocksLabel != "" {
		steps = append(steps, Step{info.UnlocksLabel, unlocksAdvice(f.Unlocks, info.UnlocksNone)})
	}
	switch {
	case f.Revocation == scan.RevocationPending:
		steps = append(steps, Step{"revoke", provider + " accepted the revocation and is still processing it; run again with --verify to confirm"})
	case f.Revocation == scan.RevocationDone:
		steps = append(steps, Step{"revoke", "done, " + provider + " rejects it now"})
	case f.Revoked():
	default:
		steps = append(steps, Step{"revoke", revokeAdvice(f, registry.Info(f.Kind))})
	}
	if len(f.Local) > 0 && !f.Revoked() {
		steps = append(steps, Step{"local", "still configured in " + strings.Join(f.Local, ", ") + "; replace it there after revoking"})
	}
	if !f.Revoked() {
		if h := historyAdvice(f.Locations); h != "" {
			steps = append(steps, Step{"history", h})
		}
	}
	if note := registry.Info(f.Kind).AuditNote; note != "" {
		steps = append(steps, Step{"audit", note})
	}
	return steps
}

// revokeAdvice tells where to revoke by hand and, when the API can do it,
// how to let patty do it; otherwise what the provider's note says instead.
// A credential patty cannot verify is never submitted by --revoke, so it
// gets the note too.
func revokeAdvice(f scan.Finding, info detect.KindInfo) string {
	var parts []string
	if info.RevokePage != "" {
		s := "at " + info.RevokePage
		if f.Verification != nil && f.Verification.App != "" {
			s += " under " + f.Verification.App
		}
		if !f.Active() {
			s = "if it is still valid, " + s
		}
		parts = append(parts, s)
	}
	switch {
	case info.Revocable && f.Active():
		parts = append(parts, "or run again with --revoke")
	case info.Revocable && !f.Unverifiable():
		parts = append(parts, "or with --verify --revoke")
	case info.RevokeNote != "":
		parts = append(parts, info.RevokeNote)
	}
	return strings.Join(parts, "; ")
}

// unlocksAdvice lists, per repository, how many files the credential opens
// or that name it, and the first few of them: "acme/infra: 42 files
// (a.yaml, b.yaml, c.yaml, +39 more) · acme/app: 1 file (secrets.yaml)". A
// file that says more about the credential, the certificate a key belongs
// to, has that after its path: "tls.crt: certificate for example.com, …".
func unlocksAdvice(unlocks []scan.Unlock, none string) string {
	if len(unlocks) == 0 {
		return none
	}
	byRepo := map[string][]string{}
	var repos []string
	for _, u := range unlocks {
		if _, ok := byRepo[u.Repo]; !ok {
			repos = append(repos, u.Repo)
		}
		entry := u.Path
		if u.Detail != "" {
			entry += ": " + u.Detail
		}
		byRepo[u.Repo] = append(byRepo[u.Repo], entry)
	}
	parts := make([]string, 0, len(repos))
	for _, repo := range repos {
		paths := byRepo[repo]
		parts = append(parts, fmt.Sprintf("%s: %d %s (%s)", repo, len(paths), Plural(len(paths), "file", "files"), join(paths, unlockLimit)))
	}
	return strings.Join(parts, " · ")
}

// historyAdvice summarises, per repository, how a token can be removed from
// history and who has to do it.
func historyAdvice(locs []scan.Location) string {
	type state struct{ branches, pulls, orphaned bool }
	states := map[string]*state{}
	var repos []string
	for _, l := range locs {
		st, ok := states[l.Repo]
		if !ok {
			st = &state{}
			states[l.Repo] = st
			repos = append(repos, l.Repo)
		}
		switch {
		case l.Commit == nil:
		case l.Orphaned:
			st.orphaned = true
		default:
			g := groupRefs(l.Refs)
			if len(g.branches) > 0 || len(g.tags) > 0 || len(g.other) > 0 {
				st.branches = true
			} else {
				st.pulls = true
			}
		}
	}
	var parts []string
	for _, repo := range repos {
		st := states[repo]
		var how []string
		if st.branches {
			how = append(how, "in branch history (rewrite with git filter-repo, then force-push)")
		}
		if st.pulls {
			how = append(how, "only in pull request refs (GitHub Support has to purge those)")
		}
		if st.orphaned {
			how = append(how, "in orphaned commits GitHub still serves by SHA (GitHub Support can purge them)")
		}
		if len(how) > 0 {
			parts = append(parts, repo+": "+strings.Join(how, " and "))
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return strings.Join(parts, " · ") + " · forks made in the meantime keep their own copy"
}

// fileTargets names the targets that were scanned as files on disk, with
// no repository behind them.
func fileTargets(results []scan.Result) map[string]bool {
	out := map[string]bool{}
	for _, r := range results {
		if r.Files {
			out[r.Target] = true
		}
	}
	return out
}

// reachability says how a location can still be reached: through which
// refs for a commit, or as a file on disk, which for a repository target
// means the working tree. onDisk is true for a target that is no repository.
func reachability(l scan.Location, o Options, onDisk bool) string {
	if l.ObjectType == "file" {
		if onDisk {
			return "on disk"
		}
		return "in the working tree"
	}
	if l.Commit == nil {
		return "commit unknown"
	}
	if l.Orphaned {
		s := o.paint(red, "orphaned: no branch, tag or PR reaches this commit")
		if l.Rewrite != "" {
			s += " · " + l.Rewrite
		}
		return s
	}
	g := groupRefs(l.Refs)
	if len(g.branches) == 0 && len(g.tags) == 0 {
		return o.paint(yellow, "not on any branch or tag, only reachable through pull request refs: "+join(g.pulls, o.refLimit()))
	}
	return "on " + Refs(l.Refs, o.refLimit())
}

type refGroups struct {
	branches, tags, pulls, other []string
}

// groupRefs sorts refs into branches (default branches first), tags, pull
// request refs and the rest, with display names and duplicates removed.
func groupRefs(refs []string) refGroups {
	var g refGroups
	seen := map[string]bool{}
	add := func(list *[]string, name string) {
		if !seen[name] {
			seen[name] = true
			*list = append(*list, name)
		}
	}
	for _, r := range refs {
		switch {
		case strings.HasPrefix(r, "refs/heads/"):
			add(&g.branches, strings.TrimPrefix(r, "refs/heads/"))
		case strings.HasPrefix(r, "refs/tags/"):
			add(&g.tags, "tag "+strings.TrimPrefix(r, "refs/tags/"))
		case strings.HasPrefix(r, "refs/pull/"):
			num, _, _ := strings.Cut(strings.TrimPrefix(r, "refs/pull/"), "/")
			add(&g.pulls, "PR #"+num)
		case strings.HasPrefix(r, "refs/remotes/"):
			add(&g.branches, strings.TrimPrefix(r, "refs/remotes/"))
		default:
			add(&g.other, r)
		}
	}
	sort.SliceStable(g.branches, func(i, j int) bool { return isDefault(g.branches[i]) && !isDefault(g.branches[j]) })
	return g
}

func isDefault(branch string) bool {
	switch strings.TrimPrefix(branch, "origin/") {
	case "main", "master", "trunk", "develop":
		return true
	}
	return false
}

// Refs renders ref names compactly: branches by name (default branches
// first), tags as "tag v1", pull request refs as "PR #12", at most limit
// entries; limit 0 means all of them.
func Refs(refs []string, limit int) string {
	g := groupRefs(refs)
	names := append(append(append(g.branches, g.tags...), g.pulls...), g.other...)
	return join(names, limit)
}

func join(names []string, limit int) string {
	if limit > 0 && len(names) > limit {
		return strings.Join(names[:limit], ", ") + fmt.Sprintf(", +%d more", len(names)-limit)
	}
	return strings.Join(names, ", ")
}

// footer counts what was scanned: repositories, or targets when a plain
// directory or file was among them; objects, or files when every target
// was one.
func footer(s scan.Summary) string {
	what, unit := Plural(s.Repos, "repository", "repositories"), Plural(s.Objects, "object", "objects")
	switch {
	case s.Files == s.Repos:
		what, unit = Plural(s.Repos, "target", "targets"), Plural(s.Objects, "file", "files")
	case s.Files > 0:
		what = Plural(s.Repos, "target", "targets")
	}
	parts := []string{fmt.Sprintf("%d %s", s.Repos, what)}
	if s.Failed > 0 {
		parts = append(parts, fmt.Sprintf("%d failed", s.Failed))
	}
	if s.Skipped > 0 {
		parts = append(parts, fmt.Sprintf("%d skipped", s.Skipped))
	}
	parts = append(parts, fmt.Sprintf("%d %s", s.Objects, unit), disk.FormatSize(s.Bytes))
	return "in " + strings.Join(parts, ", ")
}

// Output is the JSON document written by JSON.
type Output struct {
	Summary summary       `json:"summary"`
	Results []scan.Result `json:"results"`
}

type summary struct {
	// Repositories counts every target; Files the ones scanned as files on
	// disk only, with no repository behind them.
	Repositories int   `json:"repositories"`
	Files        int   `json:"files,omitempty"`
	Failed       int   `json:"failed"`
	Skipped      int   `json:"skipped"`
	Tokens       int   `json:"tokens"`
	Active       int   `json:"active"`
	Canaries     int   `json:"canaries,omitempty"`
	Objects      int   `json:"objects"`
	Bytes        int64 `json:"bytes"`
}

// JSON writes results as one JSON document. Credential values are redacted
// unless ShowSecrets is set.
func JSON(w io.Writer, results []scan.Result, o Options) error {
	s := scan.Summarize(results)
	out := Output{
		Summary: summary{Repositories: s.Repos, Files: s.Files, Failed: s.Failed, Skipped: s.Skipped, Tokens: s.Tokens, Active: s.Active, Canaries: s.Canaries, Objects: s.Objects, Bytes: s.Bytes},
		Results: make([]scan.Result, len(results)),
	}
	for i, r := range results {
		r.Findings = append([]scan.Finding(nil), r.Findings...)
		for j := range r.Findings {
			if o.ShowSecrets {
				r.Findings[j].Redacted = r.Findings[j].Token
			}
		}
		if r.Findings == nil {
			r.Findings = []scan.Finding{}
		}
		out.Results[i] = r
	}
	sort.SliceStable(out.Results, func(i, j int) bool { return len(out.Results[i].Findings) > len(out.Results[j].Findings) })
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}

// Plural picks the singular or plural form for n.
func Plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

func short(sha string) string {
	if len(sha) > 8 {
		return sha[:8]
	}
	return sha
}

func day(date string) string {
	if t, err := time.Parse(time.RFC3339, date); err == nil {
		return t.UTC().Format("2006-01-02")
	}
	if len(date) >= 10 {
		return date[:10]
	}
	return date
}

// longWord is the length past which a word of an attribution is shown by
// its start and end: the recipient of a post-quantum age key is almost two
// thousand characters long. The JSON report keeps every word whole.
const longWord = 64

// elideLongWords shortens every word of s longer than longWord.
func elideLongWords(s string) string {
	words := strings.Split(s, " ")
	for i, w := range words {
		if len(w) > longWord {
			words[i] = detect.Elide(w, longWord*5/8, longWord*3/8)
		}
	}
	return strings.Join(words, " ")
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-1] + "…"
}
