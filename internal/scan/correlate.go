package scan

import (
	"cmp"
	"context"
	"path"
	"slices"
	"sort"

	"github.com/teemow/patty/internal/detect"
)

// sighting is an identifier a correlating provider saw in the file at path.
type sighting struct {
	path string
	detect.Sighting
}

// located gives each sighting the path of its content, once per identifier
// and path, with a detail when any version of the file has one. Content
// without a path, such as a blob no commit reaches, is dropped.
func located(sightings map[string][]detect.Sighting, pathOf func(key string) string) []sighting {
	var out []sighting
	for key, ss := range sightings {
		if p := pathOf(key); p != "" {
			for _, s := range ss {
				out = append(out, sighting{p, s})
			}
		}
	}
	slices.SortFunc(out, func(a, b sighting) int {
		return cmp.Or(cmp.Compare(a.path, b.path), cmp.Compare(a.ID, b.ID), cmp.Compare(b.Detail, a.Detail))
	})
	return slices.CompactFunc(out, func(a, b sighting) bool { return a.path == b.path && a.ID == b.ID })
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
	identify(registry, findings)
	for _, f := range findings {
		provider := registry.Provider(f.Kind)
		if _, ok := provider.(detect.Correlator); !ok {
			continue
		}
		tok := f.Detected()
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

// identify sets the identifiers a correlating provider knows each
// finding's credential by, which is all Run needs to link it with the
// files of every target that name it, wherever the credential was found.
func identify(registry *detect.Registry, findings map[string]*Finding) {
	for _, f := range findings {
		if c, ok := registry.Provider(f.Kind).(detect.Correlator); ok {
			f.ids = c.Identifiers(f.Detected())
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

// link sets the unlocks of each finding, the files of own first.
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

// addUnlocks appends the unlocks whose repository and path are not in
// list, and gives one that is in list without a detail the detail of its
// duplicate. It is the one rule for a file named twice: by two identifiers
// of a credential, in history and in the working tree, or by two targets.
func addUnlocks(list []Unlock, more ...Unlock) []Unlock {
	at := make(map[[2]string]int, len(list))
	for i, u := range list {
		at[[2]string{u.Repo, u.Path}] = i
	}
	for _, u := range more {
		k := [2]string{u.Repo, u.Path}
		if i, ok := at[k]; !ok {
			at[k] = len(list)
			list = append(list, u)
		} else if list[i].Detail == "" {
			list[i].Detail = u.Detail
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
