package sops

import (
	"reflect"
	"strings"
	"testing"

	"github.com/teemow/patty/internal/detect"
)

func TestObserveSopsRules(t *testing.T) {
	a, b := identity(t).Recipient().String(), identity(t).Recipient().String()
	_, key := pgpKey(t, "D", "d@dmv.springfield", "")
	fp := Fingerprint(key.PrimaryKey)
	rules := "creation_rules:\n  - path_regex: clusters/prod/.*\n    age: >-\n      " + a + ",\n      " + b + "\n    pgp: " + strings.ToLower(fp) + "\n  - age: " + a + "\n"
	got := New().Observe([]byte(rules))
	if want := detect.Sightings([]string{a, b, fp}); !reflect.DeepEqual(got, want) {
		t.Fatalf("Observe(.sops.yaml) = %v, want %v", got, want)
	}
}

func TestObserveEncryptedFiles(t *testing.T) {
	r := identity(t).Recipient().String()
	_, key := pgpKey(t, "E", "e@dmv.springfield", "")
	fp := Fingerprint(key.PrimaryKey)
	yaml := "password: ENC[AES256_GCM,data:abc,iv:def,tag:ghi,type:str]\nsops:\n    age:\n        - recipient: " + r + "\n          enc: irrelevant\n    pgp:\n        - created_at: \"2026-01-01T00:00:00Z\"\n          fp: " + fp + "\n    version: 3.9.0\n"
	if got := New().Observe([]byte(yaml)); !reflect.DeepEqual(got, detect.Sightings([]string{r, fp})) {
		t.Fatalf("Observe(yaml) = %v", got)
	}
	// JSON puts quotes between "sops" and the colon; the ENC[ marker still applies.
	js := `{"password": "ENC[AES256_GCM,data:abc,iv:def,tag:ghi,type:str]", "sops": {"age": [{"recipient": "` + r + `"}]}}`
	if got := New().Observe([]byte(js)); !reflect.DeepEqual(got, detect.Sightings([]string{r})) {
		t.Fatalf("Observe(json) = %v", got)
	}
	// A metadata block without encrypted values (sops --extract, or a stub).
	meta := "sops:\n  age:\n  - recipient: " + r + "\n"
	if got := New().Observe([]byte(meta)); !reflect.DeepEqual(got, detect.Sightings([]string{r})) {
		t.Fatalf("Observe(metadata) = %v", got)
	}
}

func TestObserveIgnoresOtherContent(t *testing.T) {
	id := identity(t)
	r := id.Recipient().String()
	cases := map[string]string{
		"identity file": "# created: 2026-01-01\n# public key: " + r + "\n" + id.String() + "\n",
		"readme":        "Encrypt secrets to " + r + " before committing.\n",
		"empty":         "",
		"unrelated":     "sops: is a tool\nage: 42\n",
	}
	for name, c := range cases {
		if got := New().Observe([]byte(c)); got != nil {
			t.Errorf("%s: want nil, got %v", name, got)
		}
	}
}

func TestObserveChecksRecipientsAndBoundaries(t *testing.T) {
	r := identity(t).Recipient().String()
	bad := r[:len(r)-1] + map[bool]string{true: "p", false: "q"}[r[len(r)-1] == 'q']
	content := "creation_rules:\n- age: " + bad + "\n- age: x" + r + "\n- age: " + r + "z\n- pgp: " + strings.Repeat("A", 39) + "\n- pgp: " + strings.Repeat("B", 41) + "\n- pgp: X" + strings.Repeat("C", 40) + "\n"
	if got := New().Observe([]byte(content)); got != nil {
		t.Fatalf("lookalikes must not count as recipients, got %v", got)
	}
	// A fingerprint is only looked for when the file mentions pgp at all.
	content = "creation_rules:\n- age: " + r + "\n- key: " + strings.Repeat("D", 40) + "\n"
	if got := New().Observe([]byte(content)); !reflect.DeepEqual(got, detect.Sightings([]string{r})) {
		t.Fatalf("hex without pgp context, got %v", got)
	}
	// Nor when "pgp" only appears inside a word, as it does in about 2 in
	// 1,000 recipients.
	content = "creation_rules:\n- age: " + r + "\n- note: age1xpgpev8\n- key: " + strings.Repeat("D", 40) + "\n"
	if got := New().Observe([]byte(content)); !reflect.DeepEqual(got, detect.Sightings([]string{r})) {
		t.Fatalf("pgp inside a word, got %v", got)
	}
}

func TestMentionsPGP(t *testing.T) {
	cases := map[string]bool{
		"sops:\n    pgp:\n":              true,
		`{"sops": {"pgp": []}}`:          true,
		"sops_pgp__list_0__map_fp=":      true, // dotenv
		"[sops]\npgp__list_0__map_fp = ": true, // INI
		"pgp":                            true,
		"age1xpgpev8":                    false,
		"mypgpkeys:":                     false,
		"pgp2:":                          false,
		"":                               false,
	}
	for content, want := range cases {
		if got := mentionsPGP([]byte(content)); got != want {
			t.Errorf("mentionsPGP(%q) = %v, want %v", content, got, want)
		}
	}
}

func TestObserveFindsFingerprintsInEveryFormat(t *testing.T) {
	_, key := pgpKey(t, "F", "f@dmv.springfield", "")
	fp := Fingerprint(key.PrimaryKey)
	enc := "ENC[AES256_GCM,data:abc,iv:def,tag:ghi,type:str]"
	cases := map[string]string{
		"yaml":   "password: " + enc + "\nsops:\n    pgp:\n        - fp: " + fp + "\n",
		"json":   `{"password": "` + enc + `", "sops": {"pgp": [{"fp": "` + fp + `"}]}}`,
		"dotenv": "PASSWORD=" + enc + "\nsops_pgp__list_0__map_fp=" + fp + "\n",
	}
	for name, c := range cases {
		if got := New().Observe([]byte(c)); !reflect.DeepEqual(got, detect.Sightings([]string{fp})) {
			t.Errorf("%s: got %v", name, got)
		}
	}
}

func TestObserveHybridRecipients(t *testing.T) {
	r := hybridIdentity(t).Recipient().String()
	if len(r) != len(hybridAge.recipientPrefix)+hybridAge.recipientBodyLen {
		t.Fatalf("age changed its post-quantum recipient format: %d characters", len(r))
	}
	classic := identity(t).Recipient().String()
	rules := "creation_rules:\n  - age: " + r + "," + classic + "\n"
	if got := New().Observe([]byte(rules)); !reflect.DeepEqual(got, detect.Sightings([]string{classic, r})) {
		t.Fatalf("Observe(.sops.yaml) = %.80v", got)
	}
	yaml := "password: ENC[AES256_GCM,data:abc,iv:def,tag:ghi,type:str]\nsops:\n    age:\n        - recipient: " + r + "\n          enc: irrelevant\n"
	if got := New().Observe([]byte(yaml)); !reflect.DeepEqual(got, detect.Sightings([]string{r})) {
		t.Fatalf("Observe(yaml) = %.80v", got)
	}
	bad := corruptIn(r, bech32Lower)
	lookalikes := "creation_rules:\n- age: " + bad + "\n- age: " + r[:len(r)-1] + "\n- age: " + r + "z\n- age: x" + r + "\n"
	if got := New().Observe([]byte(lookalikes)); got != nil {
		t.Fatalf("lookalikes must not count as recipients, got %.80v", got)
	}
}

func TestIdentifiers(t *testing.T) {
	id := identity(t)
	p := New()
	if got := p.Identifiers(detect.Token{Kind: KindAge, Value: id.String()}); !reflect.DeepEqual(got, []string{id.Recipient().String()}) {
		t.Fatalf("age identifiers = %v", got)
	}
	if got := p.Identifiers(detect.Token{Kind: KindAge, Value: corrupt(id.String())}); got != nil {
		t.Fatalf("corrupted identity has no identifier, got %v", got)
	}
	hybrid := hybridIdentity(t)
	if got := p.Identifiers(detect.Token{Kind: KindAge, Value: hybrid.String()}); !reflect.DeepEqual(got, []string{hybrid.Recipient().String()}) {
		t.Fatalf("post-quantum age identifiers = %.80v", got)
	}
	fp := strings.Repeat("ab", 20)
	if got := p.Identifiers(detect.Token{Kind: KindPGP, Value: fp}); !reflect.DeepEqual(got, []string{strings.ToUpper(fp)}) {
		t.Fatalf("pgp identifiers = %v", got)
	}
	if got := p.Identifiers(detect.Token{Kind: "github-pat", Value: "x"}); got != nil {
		t.Fatalf("foreign kind, got %v", got)
	}
}
