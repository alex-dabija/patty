package scan

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"filippo.io/age"

	"github.com/teemow/patty/internal/detect"
	"github.com/teemow/patty/internal/detect/sops"
	"github.com/teemow/patty/internal/disk"
	"github.com/teemow/patty/internal/source"
)

// repoWith commits files to a new repository and returns its directory.
func repoWith(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	git(t, dir, "init", "-q", "-b", "main")
	for p, content := range files {
		must(t, os.MkdirAll(filepath.Dir(filepath.Join(dir, p)), 0o755))
		write(t, filepath.Join(dir, p), content)
	}
	git(t, dir, "add", ".")
	git(t, dir, "commit", "-q", "-m", "add files")
	return dir
}

// sopsFileFor returns a sops-encrypted YAML file for recipients.
func sopsFileFor(recipients ...string) string {
	s := "password: ENC[AES256_GCM,data:abc,iv:def,tag:ghi,type:str]\nsops:\n    age:\n"
	for _, r := range recipients {
		s += "        - recipient: " + r + "\n          enc: irrelevant\n"
	}
	return s + "    version: 3.9.0\n"
}

func identityFile(id *age.X25519Identity) string {
	return "# public key: " + id.Recipient().String() + "\n" + id.String() + "\n"
}

func newIdentity(t *testing.T) *age.X25519Identity {
	t.Helper()
	id, err := age.GenerateX25519Identity()
	must(t, err)
	return id
}

func runLocal(t *testing.T, targets ...source.Target) []Result {
	t.Helper()
	results := Run(context.Background(), targets,
		RunOptions{Options: Options{Providers: defaultProviders, Workers: 2}, Cache: &disk.Cache{Dir: t.TempDir(), MaxBytes: disk.GiB}, Parallel: 2}, nil)
	for _, r := range results {
		if r.Err != nil {
			t.Fatalf("%s: %v", r.Target, r.Err)
		}
	}
	return results
}

// linked lists the files of r itself on r's findings, as Run does with
// the files of every target, for tests that scan one target with scanRepo
// or scanDir.
func linked(r Result, err error) (Result, error) {
	newUnlockIndex(r).link(r.Findings, r.Target)
	return r, err
}

func findingOfKind(t *testing.T, r Result, kind detect.Kind) Finding {
	t.Helper()
	for _, f := range r.Findings {
		if f.Kind == kind {
			return f
		}
	}
	t.Fatalf("%s: no %s finding in %+v", r.Target, kind, r.Findings)
	return Finding{}
}

// The repository with the sops files holds no credential, and one file is
// only in an orphaned commit.
func TestRunMatchesIdentitiesWithSopsFilesOfOtherRepositories(t *testing.T) {
	id, other := newIdentity(t), newIdentity(t)
	mine := id.Recipient().String()
	keys := repoWith(t, map[string]string{"keys.txt": identityFile(id)})
	secrets := repoWith(t, map[string]string{
		".sops.yaml":           "creation_rules:\n  - age: " + mine + "\n",
		"secrets/db.sops.yaml": sopsFileFor(mine, other.Recipient().String()),
		"secrets/x.sops.yaml":  sopsFileFor(other.Recipient().String()),
	})
	// Leave old.sops.yaml only in an orphaned commit.
	write(t, filepath.Join(secrets, "old.sops.yaml"), sopsFileFor(mine))
	git(t, secrets, "add", ".")
	git(t, secrets, "commit", "-q", "-m", "add old")
	git(t, secrets, "reset", "-q", "--hard", "HEAD~1")
	git(t, secrets, "reflog", "expire", "--expire=now", "--all")
	unrelated := repoWith(t, map[string]string{"app.sops.yaml": sopsFileFor(other.Recipient().String())})

	results := runLocal(t,
		source.Target{Display: "acme/keys", Local: keys},
		source.Target{Display: "acme/secrets", Local: secrets},
		source.Target{Display: "acme/unrelated", Local: unrelated},
	)
	if len(results[1].Findings) != 0 || len(results[2].Findings) != 0 {
		t.Fatalf("only acme/keys holds a credential: %+v", results)
	}
	f := findingOfKind(t, results[0], sops.KindAge)
	want := []Unlock{
		{Repo: "acme/secrets", Path: ".sops.yaml"},
		{Repo: "acme/secrets", Path: "old.sops.yaml"},
		{Repo: "acme/secrets", Path: "secrets/db.sops.yaml"},
	}
	if !reflect.DeepEqual(f.Unlocks, want) {
		t.Fatalf("unlocks %+v, want %+v", f.Unlocks, want)
	}
}

func TestRunListsOwnFilesFirstAndMergesEachFileOnce(t *testing.T) {
	id := newIdentity(t)
	mine := id.Recipient().String()
	a := repoWith(t, map[string]string{"keys.txt": identityFile(id), "a.sops.yaml": sopsFileFor(mine)})
	b := repoWith(t, map[string]string{"keys.txt": identityFile(id), "b.sops.yaml": sopsFileFor(mine)})

	results := runLocal(t, source.Target{Display: "acme/b", Local: b}, source.Target{Display: "acme/a", Local: a})
	gotB := findingOfKind(t, results[0], sops.KindAge).Unlocks
	wantB := []Unlock{{Repo: "acme/b", Path: "b.sops.yaml"}, {Repo: "acme/a", Path: "a.sops.yaml"}}
	if !reflect.DeepEqual(gotB, wantB) {
		t.Fatalf("acme/b unlocks %+v, want %+v", gotB, wantB)
	}
	merged := Merge(results)
	if len(merged) != 1 || len(merged[0].Unlocks) != 2 {
		t.Fatalf("merged %+v", merged)
	}
}

func TestRunMatchesADirectoryWithARepository(t *testing.T) {
	id := newIdentity(t)
	keysDir := t.TempDir()
	write(t, filepath.Join(keysDir, "keys.txt"), identityFile(id))
	secrets := repoWith(t, map[string]string{"db.sops.yaml": sopsFileFor(id.Recipient().String())})

	results := runLocal(t, source.Target{Display: "keys", Dir: keysDir}, source.Target{Display: "acme/secrets", Local: secrets})
	got := findingOfKind(t, results[0], sops.KindAge).Unlocks
	if want := []Unlock{{Repo: "acme/secrets", Path: "db.sops.yaml"}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("unlocks %+v, want %+v", got, want)
	}
}

func TestRunMatchesPrivateKeysWithAuthorizedKeysOfOtherRepositories(t *testing.T) {
	key := genEd25519(t)
	keys := repoWith(t, map[string]string{"deploy/id_ed25519": opensshPEM(t, key, "deploy@ci", "")})
	hosts := repoWith(t, map[string]string{"hosts/web/authorized_keys": authorized(t, key.Public()) + " deploy@ci\n"})

	results := runLocal(t, source.Target{Display: "acme/keys", Local: keys}, source.Target{Display: "acme/hosts", Local: hosts})
	if len(results[0].Findings) != 1 {
		t.Fatalf("findings %+v", results[0].Findings)
	}
	got := results[0].Findings[0].Unlocks
	if len(got) != 1 || got[0].Repo != "acme/hosts" || got[0].Path != "hosts/web/authorized_keys" || got[0].Detail == "" {
		t.Fatalf("unlocks %+v", got)
	}
}

// The key is only in history, the sops file only in the working tree.
func TestRunMatchesHistoryWithWorkingTree(t *testing.T) {
	id := newIdentity(t)
	dir := repoWith(t, map[string]string{"keys.txt": identityFile(id)})
	git(t, dir, "rm", "-q", "keys.txt")
	git(t, dir, "commit", "-q", "-m", "remove key")
	write(t, filepath.Join(dir, "app.sops.yaml"), sopsFileFor(id.Recipient().String()))

	results := runLocal(t, source.Target{Display: "acme/app", Local: dir, Dir: dir})
	got := findingOfKind(t, results[0], sops.KindAge).Unlocks
	if want := []Unlock{{Repo: "acme/app", Path: "app.sops.yaml"}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("unlocks %+v, want %+v", got, want)
	}
}

func TestLocatedNamesEachIdentifierAndPathOnce(t *testing.T) {
	sightings := map[string][]detect.Sighting{
		"blob1":  {{ID: "k1"}, {ID: "k2", Detail: "certificate"}},
		"blob2":  {{ID: "k1", Detail: "later version"}},
		"blob3":  {{ID: "k1"}},
		"nopath": {{ID: "k3"}},
	}
	paths := map[string]string{"blob1": "a.yaml", "blob2": "a.yaml", "blob3": "b.yaml"}
	got := located(sightings, func(key string) string { return paths[key] })
	want := []sighting{
		{"a.yaml", detect.Sighting{ID: "k1", Detail: "later version"}},
		{"a.yaml", detect.Sighting{ID: "k2", Detail: "certificate"}},
		{"b.yaml", detect.Sighting{ID: "k1"}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("located %+v, want %+v", got, want)
	}
}

func TestAddUnlocksListsEachFileOnceAndKeepsADetail(t *testing.T) {
	got := addUnlocks(
		[]Unlock{{Repo: "a", Path: "authorized_keys"}, {Repo: "a", Path: "tls/server.crt", Detail: "certificate"}},
		Unlock{Repo: "a", Path: "authorized_keys", Detail: "deploy@ci"},
		Unlock{Repo: "a", Path: "tls/server.crt", Detail: "later"},
		Unlock{Repo: "b", Path: "authorized_keys"},
	)
	want := []Unlock{
		{Repo: "a", Path: "authorized_keys", Detail: "deploy@ci"},
		{Repo: "a", Path: "tls/server.crt", Detail: "certificate"},
		{Repo: "b", Path: "authorized_keys"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("unlocks %+v, want %+v", got, want)
	}
}
