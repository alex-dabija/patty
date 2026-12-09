package scan

import (
	"sort"

	"github.com/teemow/patty/internal/detect"
)

// correlateAcross adds to every finding of a correlating provider the files
// of the run's other targets that name it: a key committed to one
// repository is matched with the sops files encrypted to it, the
// authorized_keys that list it and the certificates it belongs to in every
// repository scanned with it. correlate has listed the files of the
// finding's own target already. Adopting a sighting from the key's
// directory, attributing it to a committer and reclassifying it stay
// within the target, since they depend on where the key itself was found.
func correlateAcross(results []Result, registry *detect.Registry) {
	if registry == nil || len(results) < 2 {
		return
	}
	byID := map[string][]Unlock{}
	for _, r := range results {
		for _, s := range r.sightings {
			byID[s.id] = append(byID[s.id], Unlock{Repo: r.Target, Path: s.path, Detail: s.detail})
		}
	}
	if len(byID) == 0 {
		return
	}
	for i := range results {
		r := &results[i]
		for j := range r.Findings {
			f := &r.Findings[j]
			c, ok := registry.Provider(f.Kind).(detect.Correlator)
			if !ok {
				continue
			}
			ids := f.ids
			if ids == nil {
				ids = c.Identifiers(f.Detected())
			}
			var found []Unlock
			for _, id := range ids {
				for _, u := range byID[id] {
					if u.Repo != r.Target {
						found = append(found, u)
					}
				}
			}
			if len(found) == 0 {
				continue
			}
			f.Unlocks = addUnlocks(f.Unlocks, found...)
			sortUnlocks(f.Unlocks, r.Target)
		}
	}
}

// addUnlocks appends the unlocks not in list yet, one per repository and
// path.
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

// sortUnlocks orders the files of the finding's own target first, then
// the other targets by name, each by path.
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
