package sym

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
)

// Version 2 recipient data names the passphrase without revealing it:
//
//	0x02 || salt || check
//	check = SHA-256("age-plugin-sym:v2:check" || Argon2i(passphrase, salt))
//
// with a random 32-byte salt and version 1's Argon2i parameters (32-byte
// output). Wrapping checks the passphrase against it first, so a wrong
// passphrase fails at encryption instead of writing a stanza no one can
// open, and a new passphrase gives a new recipient string, which sops sees.
// Testing a guess against the check costs one Argon2i run, as against a
// stanza. The stanzas stay version 1's: only the recipient string changes.
const (
	recipientV2    = 2
	checkDomain    = "age-plugin-sym:v2:check"
	recipientV2Len = 1 + saltLen + sha256.Size
)

// ErrWrongPassphrase is returned when wrapping to a version 2 recipient made
// from another passphrase.
var ErrWrongPassphrase = errors.New("sym: the passphrase does not match the recipient (it was made from another passphrase)")

var errUnsupportedRecipient = errors.New("sym: unsupported recipient")

// recipientCheck is parsed recipient data: version 1 (v2 false) names no
// passphrase; version 2 holds the salt and check.
type recipientCheck struct {
	v2    bool
	salt  salt
	check [sha256.Size]byte
}

func parseRecipientData(data []byte) (recipientCheck, error) {
	var c recipientCheck
	switch {
	case string(data) == RecipientData:
		return c, nil
	case len(data) == recipientV2Len && data[0] == recipientV2:
		c.v2 = true
		copy(c.salt[:], data[1:1+saltLen])
		copy(c.check[:], data[1+saltLen:])
		return c, nil
	}
	return c, errUnsupportedRecipient
}

func passphraseCheck(secret []byte, s salt) [sha256.Size]byte {
	k := version1.kek(secret, s)
	defer clear(k)
	h := sha256.New()
	h.Write([]byte(checkDomain))
	h.Write(k)
	var out [sha256.Size]byte
	h.Sum(out[:0])
	return out
}

// verify returns ErrWrongPassphrase unless secret is the passphrase c was
// made from; version 1 data accepts any.
func (c recipientCheck) verify(secret []byte) error {
	if !c.v2 {
		return nil
	}
	got := passphraseCheck(secret, c.salt)
	if subtle.ConstantTimeCompare(got[:], c.check[:]) != 1 {
		return ErrWrongPassphrase
	}
	return nil
}

func recipientDataWithSalt(secret []byte, s salt) []byte {
	check := passphraseCheck(secret, s)
	data := make([]byte, 0, recipientV2Len)
	data = append(data, recipientV2)
	data = append(data, s[:]...)
	return append(data, check[:]...)
}

// NewRecipientData returns version 2 recipient data for p, with a fresh
// salt: the payload of an age1sym1... recipient string that only p wraps to
// (see NewRecipientFunc and CheckRecipientData). It holds no secret.
func NewRecipientData(p *Passphrase) ([]byte, error) {
	secret, err := p.secret()
	if err != nil {
		return nil, err
	}
	var s salt
	if _, err := rand.Read(s[:]); err != nil {
		return nil, err
	}
	return recipientDataWithSalt(secret, s), nil
}

// CheckRecipientData returns nil if data is version 2 recipient data made
// from p, or version 1 data (RecipientData), which names no passphrase. It
// returns ErrWrongPassphrase for version 2 data made from another
// passphrase, and an error for anything else.
func CheckRecipientData(data []byte, p *Passphrase) error {
	c, err := parseRecipientData(data)
	if err != nil || !c.v2 {
		return err
	}
	secret, err := p.secret()
	if err != nil {
		return err
	}
	return c.verify(secret)
}
