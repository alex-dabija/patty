package detect

import (
	"bytes"
	"context"
	"sort"
	"strings"
)

// Provider is one credential issuer: it knows the token formats it hands
// out and how to ask whether one is still live. A provider whose API also
// revokes credentials implements Revoker.
//
// A provider never stores or logs a token value, and never contacts its API
// from Find.
type Provider interface {
	// Name is how the provider is called in reports: "GitHub", "Slack".
	Name() string
	// Kinds describes every credential family the provider detects.
	Kinds() []KindInfo
	// Find returns every credential of this provider in content. Offsets
	// are set; line numbers are filled in by the Registry.
	Find(content []byte) []Token
	// Verify asks the provider whether the credential is still accepted.
	// Only the provider's explicit invalid-credentials answer is reported as
	// revoked; anything else that is not a clean acceptance is unknown. It
	// does not read tok.Attribution, which differs with where the credential
	// was found: a scan asks once per run for each credential and hands the
	// answer to every repository that holds it.
	Verify(ctx context.Context, tok Token) Verification
	// LocalSources lists where tools keep this provider's credentials on a
	// developer machine.
	LocalSources() LocalSources
}

// Revoker is a Provider whose API revokes credentials. A provider without
// it has no one to revoke with, age identities and Kubernetes certificates
// are rotated by their owner, and the Registry treats none of its kinds as
// revocable, whatever their KindInfo says.
type Revoker interface {
	// Revoke asks the provider to revoke the given credentials. A nil error
	// means every request was accepted; the caller confirms the outcome with
	// Verify.
	Revoke(ctx context.Context, tokens []Token) error
}

// Correlator is a Provider whose credentials unlock content that may sit in
// the scanned repositories themselves: an age identity decrypts every sops
// file encrypted to its recipient. The scan shows it every object and asks
// afterwards what each credential opens, so the report can say how much a
// leak is worth.
type Correlator interface {
	// Observe returns the identifiers under which content names credentials
	// of this provider (the recipients an encrypted file lists), or nil when
	// the object is of no interest. It runs on every scanned object and has
	// to be cheap; it must not keep a reference to content.
	Observe(content []byte) []Sighting
	// Identifiers returns what the credential is known as in such content:
	// the public key of an identity. The scan matches them against what
	// Observe reported.
	Identifiers(tok Token) []string
}

// Sighting is one identifier a Correlator saw in scanned content, and what
// the content says about it when the identifier alone does not: the names
// and expiry of the certificate a public key belongs to.
type Sighting struct {
	ID string
	// Detail is shown next to the file that names the credential; empty
	// when the file itself says enough (a sops recipient list).
	Detail string
}

// Sightings wraps bare identifiers, for a Correlator whose sightings need
// no detail.
func Sightings(ids []string) []Sighting {
	if len(ids) == 0 {
		return nil
	}
	out := make([]Sighting, len(ids))
	for i, id := range ids {
		out[i] = Sighting{ID: id}
	}
	return out
}

// CommitterCorrelator is a Correlator that also relates its credentials to
// the people who committed to a scanned repository, through what the
// hosting service publishes about them: the SSH keys of a GitHub account.
type CommitterCorrelator interface {
	Correlator
	// Committers is handed the distinct GitHub logins of a repository's
	// authors and contributors and returns, per identifier (in the form
	// Identifiers reports them), what a match means: "matches octocat's
	// GitHub SSH key". It may fetch public data and is called once per
	// repository, after the scan, only when the repository holds a
	// credential of this provider.
	Committers(ctx context.Context, logins []string) map[string]string
}

// ProximityCorrelator is a Correlator with credentials that say nothing
// about their public half, an encrypted cosign key, so they are related
// to the sightings in the directory they were found in instead: the
// cosign.pub next to cosign.key.
type ProximityCorrelator interface {
	Correlator
	// Adjacent returns the identifiers a credential of this kind adopts
	// from a sighting found in the same directory, or nil when the
	// sighting is not one it should.
	Adjacent(kind Kind, s Sighting) []string
}

// PathClassifier is a Provider whose kinds are told apart by where a
// credential lives and what names it rather than by its shape alone: a
// PEM private key is an SSH key in id_rsa or when an authorized_keys file
// lists its public key, and a TLS key in server.key.
type PathClassifier interface {
	// Classify returns the kind for a credential found under paths and
	// matched by the identifiers in matched, or "" to keep the kind Find
	// gave it. The scan applies it after attribution and correlation.
	Classify(tok Token, paths []string, matched []string) Kind
}

// InstanceObserver is a Provider whose credentials are accepted by one
// instance the credential itself does not name: a Grafana service account
// token works on exactly one Grafana, a GitLab token on one GitLab. Verify
// has to know where to ask, so the scan shows the provider every object,
// collects the instances the scanned repository names, and binds them to
// each of the provider's findings before Verify, the ones named in the
// same object first. What Verify does with a discovered instance is
// subject to the ServerPolicy of a ServerVerifier.
type InstanceObserver interface {
	// Instances returns the origins (`https://host[:port]`) of the
	// instances content names for this provider, or nil. It runs on every
	// scanned object and has to be cheap; it must not keep a reference to
	// content.
	Instances(content []byte) []string
	// Bind returns the token with instances recorded on it, in whatever
	// form Verify reads them back.
	Bind(tok Token, instances []string) Token
}

// InstanceSighting is one instance an InstanceObserver saw in scanned
// content, and who saw it.
type InstanceSighting struct {
	Observer InstanceObserver
	Origin   string
}

// Configurable is a Provider that takes operator configuration from the
// environment: a privileged credential of the operator's own, such as an
// organization's admin key, that lets the provider revoke credentials its
// API would otherwise only accept as callers. Configure runs once, before
// the provider joins a Registry, so Kinds may depend on what is configured.
type Configurable interface {
	Configure(env func(string) string)
}

// ServerVerifier is a Provider that verifies credentials against servers
// named in the scanned content itself, the API server of a kubeconfig,
// rather than a fixed public API. Such a provider refuses servers on
// private, loopback and link-local addresses unless told otherwise: a
// repository must not be able to point patty at the operator's own network.
type ServerVerifier interface {
	AllowPrivateServers(allow bool)
}

// Configure hands every provider that takes operator configuration the
// environment to read it from, and returns the providers for NewRegistry.
func Configure(env func(string) string, providers ...Provider) []Provider {
	for _, p := range providers {
		if c, ok := p.(Configurable); ok {
			c.Configure(env)
		}
	}
	return providers
}

// DryRunRevoker is a Revoker whose revocation endpoint can rehearse a
// revocation: it answers as it would for the real request without revoking
// anything. patty uses it to preview a revocation before asking for
// confirmation.
type DryRunRevoker interface {
	DryRunRevoke(ctx context.Context, tok Token) error
}

// KindInfo describes one credential family.
type KindInfo struct {
	Kind Kind
	// Description is the human name: "personal access token (classic)".
	Description string
	// Revocable reports whether the provider's revocation endpoint accepts this kind.
	Revocable bool
	// RevokePage is where the owner revokes a credential of this kind by hand.
	RevokePage string
	// RevokeNote is added to the manual revocation advice when the API cannot
	// revoke the kind: what to check instead, or why it does not matter.
	RevokeNote string
	// RevokeEffect names a side effect of revoking through the API that is
	// easy to miss. The placeholder {app} stands for the issuing application.
	RevokeEffect string
	// AuditNote says how to find out whether a leaked credential of this kind
	// was used while it was exposed, and what the provider does on its own
	// when it spots the leak. Shown for every finding, revoked or not.
	AuditNote string
	// UnlocksLabel labels the advice line that lists what a credential of
	// this kind opens in the scanned repositories ("decrypts"). Set only for
	// the kinds of a Correlator.
	UnlocksLabel string
	// UnlocksNone is that line when nothing scanned names the credential.
	UnlocksNone string
	// PublicValue reports that Token.Value names the credential without
	// revealing it, such as a registry login's host and username whose
	// secret is the password in Token.Secret; the report shows it in full.
	PublicValue bool
	// Opaque reports that a finding of this kind names secret material of
	// no recognised shape, a plaintext Kubernetes Secret, which no provider
	// can verify. The report lists such findings after every credential it
	// can put a name to.
	Opaque bool
}

// LocalSources names where a provider's credentials are configured on the
// machine running patty. Paths may contain globs.
type LocalSources struct {
	// Env lists environment variables tools read the credential from.
	Env []string
	// EnvFiles lists environment variables whose value is the path of a
	// file holding the credential, or a list of such paths separated the
	// way PATH is.
	EnvFiles []string
	// ConfigFiles are relative to the XDG config directory (~/.config).
	ConfigFiles []string
	// HomeFiles are relative to the home directory.
	HomeFiles []string
	// Commands print a credential to stdout, such as `gh auth token`.
	Commands [][]string
}

// Registry is the set of providers a scan looks for. It dispatches by Kind
// and merges the providers' findings into one offset-ordered list.
type Registry struct {
	providers []Provider
	kinds     map[Kind]KindInfo
	owner     map[Kind]Provider
}

// NewRegistry builds a registry from providers, in report order.
func NewRegistry(providers ...Provider) *Registry {
	r := &Registry{providers: providers, kinds: map[Kind]KindInfo{}, owner: map[Kind]Provider{}}
	for _, p := range providers {
		for _, k := range p.Kinds() {
			r.kinds[k.Kind] = k
			r.owner[k.Kind] = p
		}
	}
	return r
}

// Providers returns the registered providers in order.
func (r *Registry) Providers() []Provider {
	return r.providers
}

// Find returns every credential of every provider in content, sorted by
// offset, with line numbers filled in. The values of a Kubernetes Secret
// manifest are decoded and searched too: a credential found inside one is
// placed at the line of its key and attributed to the Secret.
func (r *Registry) Find(content []byte) []Token {
	found := r.rescan(r.find(content), content)
	if len(found) == 0 {
		return nil
	}
	sort.Slice(found, func(i, j int) bool { return found[i].Offset < found[j].Offset })
	for i := range found {
		found[i].Line = bytes.Count(content[:found[i].Offset], []byte{'\n'}) + 1
	}
	return found
}

func (r *Registry) find(content []byte) []Token {
	var found []Token
	for _, p := range r.providers {
		found = append(found, p.Find(content)...)
	}
	return found
}

// rescan searches the decoded values of every Secret manifest in content,
// one base64 layer deep, and adds what it finds to found. A credential a
// provider already found in the same value, in the clear under stringData
// or decoded on its own, is not reported twice; it gets the Secret's
// context instead. Values that are sops ciphertext, templates or empty are
// left alone.
func (r *Registry) rescan(found []Token, content []byte) []Token {
	for _, s := range Secrets(content) {
		if s.Sops {
			continue
		}
		for _, v := range s.Plaintext() {
			for _, tok := range r.find(v.Value) {
				tok.Offset = v.Offset
				tok.Attribution = InSecret(s.Ref(), v.Key, tok.Attribution)
				found = attribute(found, tok, v.End)
			}
		}
	}
	return found
}

// InSecret prefixes a credential's attribution with the Secret manifest and
// key it was found under.
func InSecret(ref, key, attribution string) string {
	where := "in Secret " + ref + ", key " + key
	if attribution == "" {
		return where
	}
	return where + " (" + attribution + ")"
}

// attribute adds a token found inside the Secret value spanning [tok.Offset,
// end) to found, unless a provider already found the same credential in
// that span, in which case that finding learns the Secret context.
func attribute(found []Token, tok Token, end int) []Token {
	for i := range found {
		f := &found[i]
		if f.Kind == tok.Kind && f.Value == tok.Value && f.Offset >= tok.Offset && f.Offset < end {
			if !strings.HasPrefix(f.Attribution, "in Secret ") {
				f.Attribution = tok.Attribution
			}
			return found
		}
	}
	return append(found, tok)
}

// AllowPrivateServers tells every provider that verifies against servers
// named in the scanned content whether private, loopback and link-local
// addresses may be contacted.
func (r *Registry) AllowPrivateServers(allow bool) {
	for _, p := range r.providers {
		if v, ok := p.(ServerVerifier); ok {
			v.AllowPrivateServers(allow)
		}
	}
}

// Correlators returns the registered providers that relate their
// credentials to the content they unlock, in order.
func (r *Registry) Correlators() []Correlator {
	var out []Correlator
	for _, p := range r.providers {
		if c, ok := p.(Correlator); ok {
			out = append(out, c)
		}
	}
	return out
}

// Observe shows content to every correlating provider and returns what
// they saw. The decoded values of the Kubernetes Secret manifests in
// content are shown too, so a certificate committed as the tls.crt of a
// Secret names the key it belongs to like one committed as a file.
func (r *Registry) Observe(content []byte) []Sighting {
	correlators := r.Correlators()
	if len(correlators) == 0 {
		return nil
	}
	var seen []Sighting
	observe := func(b []byte) {
		for _, c := range correlators {
			seen = append(seen, c.Observe(b)...)
		}
	}
	observe(content)
	for _, s := range Secrets(content) {
		if s.Sops {
			continue
		}
		for _, v := range s.Plaintext() {
			observe(v.Value)
		}
	}
	return seen
}

// Instances shows content to every provider whose credentials are bound
// to an instance the credential does not name, and returns the instances
// they saw. The decoded values of the Kubernetes Secret manifests in
// content are shown too, so an instance URL committed as a Secret value
// counts like one committed in the clear.
func (r *Registry) Instances(content []byte) []InstanceSighting {
	var observers []InstanceObserver
	for _, p := range r.providers {
		if o, ok := p.(InstanceObserver); ok {
			observers = append(observers, o)
		}
	}
	if len(observers) == 0 {
		return nil
	}
	var seen []InstanceSighting
	observe := func(b []byte) {
		for _, o := range observers {
			for _, origin := range o.Instances(b) {
				seen = append(seen, InstanceSighting{Observer: o, Origin: origin})
			}
		}
	}
	observe(content)
	for _, s := range Secrets(content) {
		if s.Sops {
			continue
		}
		for _, v := range s.Plaintext() {
			observe(v.Value)
		}
	}
	return seen
}

// Provider returns the provider that issues credentials of this kind, or nil.
func (r *Registry) Provider(kind Kind) Provider {
	return r.owner[kind]
}

// ProviderName returns the name of the provider of this kind, or "".
func (r *Registry) ProviderName(kind Kind) string {
	if p := r.owner[kind]; p != nil {
		return p.Name()
	}
	return ""
}

// Info describes the kind; the zero KindInfo for an unknown one.
func (r *Registry) Info(kind Kind) KindInfo {
	return r.kinds[kind]
}

// Revocable reports whether the kind's provider revokes it through its API:
// the kind is marked revocable and its provider is a Revoker.
func (r *Registry) Revocable(kind Kind) bool {
	_, ok := r.owner[kind].(Revoker)
	return ok && r.kinds[kind].Revocable
}

// RevokePage is where the owner revokes a credential of this kind by hand.
func (r *Registry) RevokePage(kind Kind) string {
	return r.kinds[kind].RevokePage
}

// Verify dispatches to the token's provider.
func (r *Registry) Verify(ctx context.Context, tok Token) Verification {
	p := r.owner[tok.Kind]
	if p == nil {
		return Verification{Status: StatusUnknown, Detail: "no provider for " + string(tok.Kind)}
	}
	return p.Verify(ctx, tok)
}
