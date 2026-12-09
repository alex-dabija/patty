package sops

import (
	"strings"

	"filippo.io/age"

	"github.com/teemow/patty/internal/detect"
)

const (
	// KindAge is an age identity, classic X25519 (AGE-SECRET-KEY-1…) or
	// post-quantum hybrid (AGE-SECRET-KEY-PQ-1…).
	KindAge detect.Kind = "age-identity"
	// KindPGP is an armored PGP private key block, named by the fingerprint
	// of its primary key.
	KindPGP detect.Kind = "pgp-private-key"
)

// ageFormat describes how one type of age key is written and parsed.
type ageFormat struct {
	// identityPrefix is followed by ageBodyLen upper-case Bech32 characters.
	identityPrefix   string
	recipientPrefix  string
	recipientBodyLen int
	// note, if set, follows the recipient in the attribution.
	note           string
	recipientOf    func(identity string) (string, error)
	parseRecipient func(recipient string) error
}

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

// identityAt checks the shape of an identity at start, then its checksum
// by deriving the recipient. The attribution shows a post-quantum
// recipient, 1,959 characters, by its first 40 and last 24.
func (f ageFormat) identityAt(content []byte, start int) (detect.Token, bool) {
	value, ok := bech32At(content, start, f.identityPrefix, ageBodyLen, isBech32Upper)
	if !ok {
		return detect.Token{}, false
	}
	recipient, err := f.recipientOf(value)
	if err != nil {
		return detect.Token{}, false
	}
	attribution := "recipient " + detect.Elide(recipient, 40, 24)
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

// bech32At returns the prefix at start and the bodyLen characters after it
// when those are all of one Bech32 alphabet and the whole stands on its
// own, not inside a longer word.
func bech32At(content []byte, start int, prefix string, bodyLen int, inAlphabet func(byte) bool) (string, bool) {
	end := start + len(prefix) + bodyLen
	if end > len(content) || (start > 0 && detect.IsAlnum(content[start-1])) || detect.AlnumAt(content, end) {
		return "", false
	}
	if !detect.All(content[start+len(prefix):end], inAlphabet) {
		return "", false
	}
	return string(content[start:end]), true
}

func isBech32Upper(c byte) bool { return strings.IndexByte(bech32Upper, c) >= 0 }
