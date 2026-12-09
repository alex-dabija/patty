package sops

import (
	"strings"

	"filippo.io/age"

	"github.com/teemow/patty/internal/detect"
)

const (
	// KindAge is an age identity, the private half of an age1… recipient:
	// a classic X25519 one (AGE-SECRET-KEY-1…) or a post-quantum hybrid
	// ML-KEM-768 + X25519 one (AGE-SECRET-KEY-PQ-1…, recipient age1pq1…),
	// which age-keygen makes by default since age 1.3.
	KindAge detect.Kind = "age-identity"
	// KindPGP is an armored PGP private key block, named by the fingerprint
	// of its primary key.
	KindPGP detect.Kind = "pgp-private-key"
)

const (
	agePrefix = "AGE-SECRET-KEY-1"
	// hybridPrefix starts a post-quantum identity. Its 32-byte seed makes
	// the body as long as a classic identity's.
	hybridPrefix = "AGE-SECRET-KEY-PQ-1"
	ageBodyLen   = 58 // Bech32 data and checksum characters after the prefix
	ageLen       = len(agePrefix) + ageBodyLen
	// shownRecipient caps the length of the recipient in the attribution:
	// a post-quantum recipient is almost two thousand characters long.
	shownRecipient = 80
	// bech32Upper is the Bech32 alphabet as an identity is written: age
	// requires one case throughout, and the prefix fixes it to upper case.
	bech32Upper = "QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L"
)

// Find implements detect.Provider: one substring pass for each age prefix
// and one for the PGP armor header.
func (*Provider) Find(content []byte) []detect.Token {
	found := detect.ScanPrefix(nil, content, agePrefix, func(start int) (detect.Token, bool) { return ageAt(content, start, agePrefix) })
	found = detect.ScanPrefix(found, content, hybridPrefix, func(start int) (detect.Token, bool) { return ageAt(content, start, hybridPrefix) })
	return findPGP(found, content)
}

// ageAt checks the exact shape of an identity starting with prefix at start
// and then the Bech32 checksum by parsing it. A string that fails the
// checksum is not an identity and is not reported, like a classic GitHub
// token with a wrong CRC.
func ageAt(content []byte, start int, prefix string) (detect.Token, bool) {
	end := start + len(prefix) + ageBodyLen
	if end > len(content) || (start > 0 && detect.IsAlnum(content[start-1])) || detect.AlnumAt(content, end) {
		return detect.Token{}, false
	}
	if !detect.All(content[start+len(prefix):end], isBech32Upper) {
		return detect.Token{}, false
	}
	value := string(content[start:end])
	recipient, ok := Recipient(value)
	if !ok {
		return detect.Token{}, false
	}
	return detect.Token{Kind: KindAge, Value: value, Offset: start, ChecksumVerified: true, Attribution: attribution(recipient)}, true
}

// Recipient derives the public key (age1… or age1pq1…) of an identity,
// which is what a .sops.yaml lists and is not secret. It reports false when
// the identity does not parse, which means its checksum failed.
func Recipient(identity string) (string, bool) {
	if strings.HasPrefix(identity, hybridPrefix) {
		id, err := age.ParseHybridIdentity(identity)
		if err != nil {
			return "", false
		}
		return id.Recipient().String(), true
	}
	id, err := age.ParseX25519Identity(identity)
	if err != nil {
		return "", false
	}
	return id.Recipient().String(), true
}

// attribution names the recipient of an identity, shortened to its start
// and end when it is a post-quantum one, and says which kind it is.
func attribution(recipient string) string {
	if !strings.HasPrefix(recipient, hybridRecipientPrefix) {
		return "recipient " + recipient
	}
	if len(recipient) > shownRecipient {
		recipient = recipient[:shownRecipient/2] + "…" + recipient[len(recipient)-shownRecipient/4:]
	}
	return "recipient " + recipient + " (post-quantum)"
}

func isBech32Upper(c byte) bool { return strings.IndexByte(bech32Upper, c) >= 0 }
