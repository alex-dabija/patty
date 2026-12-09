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

// ageFormat is one type of age key: how its identity and its recipient
// are written, and how the age library reads them.
type ageFormat struct {
	// identityPrefix is followed by ageBodyLen upper-case Bech32 characters.
	identityPrefix string
	// recipientPrefix is followed by recipientBodyLen lower-case ones.
	recipientPrefix  string
	recipientBodyLen int
	// note is said after the recipient in the attribution, if anything.
	note string
	// recipientOf derives the recipient of an identity; it fails when the
	// checksum does.
	recipientOf func(identity string) (string, error)
	// parseRecipient fails when a recipient's checksum does.
	parseRecipient func(recipient string) error
}

// ageFormats are the age keys patty knows: the classic X25519 one, and the
// post-quantum hybrid ML-KEM-768 + X25519 one age-keygen makes by default
// since age 1.3, whose 32-byte seed makes its identity as long as a
// classic one and whose recipient is the Bech32 encoding of a 1,216-byte
// public key.
var ageFormats = []ageFormat{classicAge, hybridAge}

var (
	classicAge = ageFormat{
		identityPrefix:  "AGE-SECRET-KEY-1",
		recipientPrefix: "age1", recipientBodyLen: 58,
		recipientOf: func(s string) (string, error) {
			id, err := age.ParseX25519Identity(s)
			if err != nil {
				return "", err
			}
			return id.Recipient().String(), nil
		},
		parseRecipient: func(s string) error { _, err := age.ParseX25519Recipient(s); return err },
	}
	hybridAge = ageFormat{
		identityPrefix:  "AGE-SECRET-KEY-PQ-1",
		recipientPrefix: "age1pq1", recipientBodyLen: 1952,
		note: "post-quantum",
		recipientOf: func(s string) (string, error) {
			id, err := age.ParseHybridIdentity(s)
			if err != nil {
				return "", err
			}
			return id.Recipient().String(), nil
		},
		parseRecipient: func(s string) error { _, err := age.ParseHybridRecipient(s); return err },
	}
)

const (
	ageBodyLen = 58 // Bech32 data and checksum characters after an identity's prefix
	// bech32Upper is the Bech32 alphabet as an identity is written: age
	// requires one case throughout, and the prefix fixes it to upper case.
	bech32Upper = "QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L"
)

// Find implements detect.Provider: one substring pass for each age
// identity prefix and one for the PGP armor header.
func (*Provider) Find(content []byte) []detect.Token {
	var found []detect.Token
	for _, f := range ageFormats {
		found = detect.ScanPrefix(found, content, f.identityPrefix, func(start int) (detect.Token, bool) { return f.identityAt(content, start) })
	}
	return findPGP(found, content)
}

// identityAt checks the exact shape of an identity at start and then the
// Bech32 checksum by parsing it. A string that fails the checksum is not
// an identity and is not reported, like a classic GitHub token with a
// wrong CRC. The recipient, which is not secret and is what a .sops.yaml
// lists, is the attribution, whole: the report shortens a long one.
func (f ageFormat) identityAt(content []byte, start int) (detect.Token, bool) {
	end := start + len(f.identityPrefix) + ageBodyLen
	if end > len(content) || (start > 0 && detect.IsAlnum(content[start-1])) || detect.AlnumAt(content, end) {
		return detect.Token{}, false
	}
	if !detect.All(content[start+len(f.identityPrefix):end], isBech32Upper) {
		return detect.Token{}, false
	}
	value := string(content[start:end])
	recipient, err := f.recipientOf(value)
	if err != nil {
		return detect.Token{}, false
	}
	attribution := "recipient " + recipient
	if f.note != "" {
		attribution += " (" + f.note + ")"
	}
	return detect.Token{Kind: KindAge, Value: value, Offset: start, ChecksumVerified: true, Attribution: attribution}, true
}

// Recipient derives the public key (age1… or age1pq1…) of an identity,
// which is what a .sops.yaml lists and is not secret. It reports false when
// the identity does not parse, which means its checksum failed.
func Recipient(identity string) (string, bool) {
	for _, f := range ageFormats {
		if strings.HasPrefix(identity, f.identityPrefix) {
			r, err := f.recipientOf(identity)
			return r, err == nil
		}
	}
	return "", false
}

func isBech32Upper(c byte) bool { return strings.IndexByte(bech32Upper, c) >= 0 }
