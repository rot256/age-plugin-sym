package sym

import "errors"

var errNoPassphrase = errors.New("sym: no passphrase (zero value or wiped)")

// Passphrase is the secret the file key is wrapped under: any bytes, of any
// length, the empty string included, used as is. Clear it with Wipe when
// done.
type Passphrase struct {
	b  []byte
	ok bool // false for the zero value and after Wipe
}

// NewPassphrase keeps raw instead of copying it, so the secret has one copy
// and Wipe clears the caller's buffer.
func NewPassphrase(raw []byte) *Passphrase {
	return &Passphrase{b: raw, ok: true}
}

// Wipe clears the passphrase. Recipients and identities using it fail from
// then on, rather than deriving a key from the empty string.
func (p *Passphrase) Wipe() {
	if p == nil {
		return
	}
	clear(p.b)
	p.b, p.ok = nil, false
}

func (p *Passphrase) secret() ([]byte, error) {
	if p == nil || !p.ok {
		return nil, errNoPassphrase
	}
	return p.b, nil
}
