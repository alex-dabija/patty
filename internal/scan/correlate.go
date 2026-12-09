package scan

import (
	"context"
	"path"
	"sort"

	"github.com/teemow/patty/internal/detect"
)

// sighting is an identifier a correlating provider saw in the file at path.
type sighting struct {
	path string
	detect.Sighting
}

// located gives each sighting the path of its content, once per identifier
// and path. Content without a path, such as a blob no commit reaches, is
// dropped.
func located(sightings map[string][]detect.Sighting, pathOf func(key string) string) []sighting {
	var out []sighting
	at := map[[2]string]int{} // identifier and path -> index in out
	for key, ss := range sightings {
		p := pathOf(key)
		if p == "" {
			continue
		}
		for _, s := range ss {
			k := [2]string{s.ID, p}
			if i, ok := at[k]; ok {
				if out[i].Detail == "" {
					out[i].Detail = s.Detail
				}
				continue
			}
			at[k] = len(out)
			out = append(out, sighting{p, s})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].path != out[j].path {
			return out[i].path < out[j].path
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// correlate sets what depends on the finding's own target: its
// identifiers, including those adopted from files in its directory, the
// committer attribution and the kind. Classification uses only the
// target's own sightings.
func correlate(ctx context.Context, registry *detect.Registry, findings map[string]*Finding, sightings []sighting, logins []string) {
	var (
		named   = map[string]bool{}       // identifiers some file of the target names
		byDir   = map[string][]sighting{} // directory -> sightings in it
		matches = map[detect.CommitterCorrelator]map[string]string{}
	)
	for _, s := range sightings {
		named[s.ID] = true
		byDir[path.Dir(s.path)] = append(byDir[path.Dir(s.path)], s)
	}
	for _, f := range findings {
		provider := registry.Provider(f.Kind)
		c, ok := provider.(detect.Correlator)
		if !ok {
			continue
		}
		tok := f.Detected()
		f.ids = c.Identifiers(tok)
		if near, ok := provider.(detect.ProximityCorrelator); ok {
			for _, dir := range f.dirs() {
				for _, s := range byDir[dir] {
					f.ids = appendUnique(f.ids, near.Adjacent(f.Kind, s.Sighting)...)
				}
			}
		}
		var matched []string
		if cc, ok := provider.(detect.CommitterCorrelator); ok && len(logins) > 0 {
			if matches[cc] == nil {
				matches[cc] = cc.Committers(ctx, logins)
			}
			for _, id := range f.ids {
				if m := matches[cc][id]; m != "" {
					matched = appendUnique(matched, id)
					f.Attribution = joinAttribution(f.Attribution, m)
				}
			}
		}
		for _, id := range f.ids {
			if named[id] {
				matched = appendUnique(matched, id)
			}
		}
		if pc, ok := provider.(detect.PathClassifier); ok {
			if kind := pc.Classify(tok, f.paths(), matched); kind != "" && kind != f.Kind && registry.Provider(kind) == provider {
				f.Kind = kind
			}
		}
	}
}

// unlockIndex maps an identifier to the files that name it.
type unlockIndex map[string][]Unlock

func newUnlockIndex(results ...Result) unlockIndex {
	ix := unlockIndex{}
	for _, r := range results {
		for _, s := range r.sightings {
			ix[s.ID] = append(ix[s.ID], Unlock{Repo: r.Target, Path: s.path, Detail: s.Detail})
		}
	}
	return ix
}

// link sets the unlocks of each finding, the files of own first. It
// replaces earlier unlocks, so Run can link again with every target's
// sightings.
func (ix unlockIndex) link(findings []Finding, own string) {
	for i := range findings {
		f := &findings[i]
		var us []Unlock
		for _, id := range f.ids {
			us = addUnlocks(us, ix[id]...)
		}
		sortUnlocks(us, own)
		f.Unlocks = us
	}
}

// addUnlocks appends the unlocks whose repository and path are not in list.
func addUnlocks(list []Unlock, more ...Unlock) []Unlock {
	have := make(map[[2]string]bool, len(list))
	for _, u := range list {
		have[[2]string{u.Repo, u.Path}] = true
	}
	for _, u := range more {
		k := [2]string{u.Repo, u.Path}
		if !have[k] {
			have[k] = true
			list = append(list, u)
		}
	}
	return list
}

// sortUnlocks puts the files of own first, then the other targets by name.
func sortUnlocks(us []Unlock, own string) {
	sort.SliceStable(us, func(i, j int) bool {
		a, b := us[i], us[j]
		if (a.Repo == own) != (b.Repo == own) {
			return a.Repo == own
		}
		if a.Repo != b.Repo {
			return a.Repo < b.Repo
		}
		return a.Path < b.Path
	})
}
