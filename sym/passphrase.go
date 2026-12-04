package sym

import (
	"bytes"
	"errors"
	"fmt"
)

const (
	// MinPassphraseLen rejects an empty or truncated passphrase; a generated
	// passphrase is 32 random bytes in base64 (44 characters).
	MinPassphraseLen = 32
	// MaxPassphraseLen bounds the passphrase, and so what a reader of a
	// passphrase file or keychain item needs to buffer.
	MaxPassphraseLen = 1024
)

var errNoPassphrase = errors.New("sym: no passphrase (zero value or wiped)")

// Passphrase is the secret the file key is wrapped under: one line of
// MinPassphraseLen to MaxPassphraseLen bytes, used as is. Clear it with Wipe
// when done.
type Passphrase struct{ b []byte }

// NewPassphrase validates raw, one line with at most a single trailing
// newline (stripped). The Passphrase keeps raw instead of copying it, so the
// secret has one copy and Wipe clears the caller's buffer; on error raw is
// cleared.
func NewPassphrase(raw []byte) (*Passphrase, error) {
	b := bytes.TrimSuffix(raw, []byte("\n"))
	if len(b) < MinPassphraseLen || len(b) > MaxPassphraseLen {
		clear(raw)
		return nil, fmt.Errorf("passphrase must be %d to %d bytes", MinPassphraseLen, MaxPassphraseLen)
	}
	if bytes.ContainsAny(b, "\r\n") {
		clear(raw)
		return nil, errors.New("passphrase must be a single line")
	}
	return &Passphrase{b: b}, nil
}

// Wipe clears the passphrase. Recipients and identities using it fail from
// then on instead of deriving a key from an empty secret.
func (p *Passphrase) Wipe() {
	if p == nil {
		return
	}
	clear(p.b)
	p.b = nil
}

func (p *Passphrase) secret() ([]byte, error) {
	if p == nil || len(p.b) == 0 {
		return nil, errNoPassphrase
	}
	return p.b, nil
}
