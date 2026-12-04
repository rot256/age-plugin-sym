// Package sym is a symmetric age recipient: Argon2i and ChaCha20-Poly1305
// wrap the age file key under a passphrase, so a sops key group can depend on
// a passphrase alone (a post-quantum hedge: no public-key assumption, ML-KEM
// included).
//
// The age-plugin-sym binary is this package behind age's plugin protocol;
// the stanzas are the same, so a file written by either opens with the other.
package sym

import (
	"crypto/rand"
	"errors"
	"fmt"

	"filippo.io/age"
	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	// PluginName is the age plugin name: recipients are age1sym1...,
	// identities AGE-PLUGIN-SYM-1..., the binary age-plugin-sym.
	PluginName = "sym"
	// StanzaType names sym stanzas in an age header.
	StanzaType = "sym"
	// IdentityData is the payload of the identity string: the version byte
	// alone, no secret. Recipients come from NewRecipientData.
	IdentityData = "\x01"
)

const (
	// fileKeyLen is age's file key size; anything else is not an age file key.
	fileKeyLen = 16
	// saltLen: a fresh random salt per stanza makes every key-encryption key
	// single-use, which is what allows the fixed zero nonce below.
	saltLen = 32
	// postQuantumLabel: a symmetric stanza is post-quantum, so age may mix it
	// with other post-quantum recipients (sops wraps each key separately).
	postQuantumLabel = "postquantum"
)

// version1 is the only version: Argon2i (the data-independent variant, RFC
// 9106) derives a 32-byte key-encryption key from the passphrase and a fresh
// random salt; ChaCha20-Poly1305 encrypts the file key under it. The stanza
// body is version || salt || ciphertext.
var version1 = version{
	id:      1,
	kdfTime: 4,
	// 64 MiB, as RFC 9106's second recommended option, with one pass more
	// than its t=3, as Argon2i resists time-memory tradeoffs less than
	// Argon2id; with a random 256-bit passphrase this is margin, with a
	// weaker one it is what slows down guessing
	kdfMemoryKiB: 64 * 1024,
	kdfThreads:   4,
	// the AEAD's associated data: binds the version and purpose
	wrapDomain: "age-plugin-sym:v1:wrap",
}

// version fixes every parameter of the construction; a stanza names its
// version (its body's first byte) and nothing else, so parameters cannot be
// chosen by a stanza.
type version struct {
	id           byte
	kdfTime      uint32
	kdfMemoryKiB uint32
	kdfThreads   uint8
	wrapDomain   string
}

var errMalformedStanza = errors.New("malformed sym stanza")

// salt is a stanza's random salt.
type salt [saltLen]byte

// sealedKey is the encrypted file key with its tag.
type sealedKey [fileKeyLen + chacha20poly1305.Overhead]byte

// versionLen: the body's first byte is the version.
const versionLen = 1

// bodyLen: the stanza body is version || salt || sealed file key.
const bodyLen = versionLen + saltLen + len(sealedKey{})

// wrappedKey is a parsed stanza: version and length checked, nothing
// derived yet (the KDF is the expensive part, so malformed input is rejected
// before it).
type wrappedKey struct {
	v      version
	salt   salt
	sealed sealedKey
}

func parseStanza(s *age.Stanza) (wrappedKey, error) {
	var w wrappedKey
	if len(s.Args) != 0 || len(s.Body) != bodyLen || s.Body[0] != version1.id {
		return w, errMalformedStanza
	}
	w.v = version1
	copy(w.salt[:], s.Body[versionLen:versionLen+saltLen])
	copy(w.sealed[:], s.Body[versionLen+saltLen:])
	return w, nil
}

// maxSymStanzas bounds the Argon2i runs one header can cost. The header is
// unauthenticated until a stanza opens, so every sym stanza in it is tried;
// sops writes one per file.
const maxSymStanzas = 8

var errTooManyStanzas = fmt.Errorf("more than %d sym stanzas", maxSymStanzas)

// symStanzas parses the sym stanzas among stanzas; one malformed sym stanza,
// or more than maxSymStanzas, fails the whole header.
func symStanzas(stanzas []*age.Stanza) ([]wrappedKey, error) {
	var ours []wrappedKey
	for _, s := range stanzas {
		if s.Type != StanzaType {
			continue
		}
		if len(ours) == maxSymStanzas {
			return nil, errTooManyStanzas
		}
		w, err := parseStanza(s)
		if err != nil {
			return nil, err
		}
		ours = append(ours, w)
	}
	return ours, nil
}

func (w wrappedKey) stanza() *age.Stanza {
	body := make([]byte, 0, bodyLen)
	body = append(body, w.v.id)
	body = append(body, w.salt[:]...)
	body = append(body, w.sealed[:]...)
	return &age.Stanza{Type: StanzaType, Args: []string{}, Body: body}
}

// kek derives the single-use key-encryption key: Argon2i(passphrase, salt).
func (v version) kek(secret []byte, s salt) []byte {
	return argon2.Key(secret, s[:], v.kdfTime, v.kdfMemoryKiB, v.kdfThreads, chacha20poly1305.KeySize)
}

// associatedData binds the version's purpose to the ciphertext (the salt is
// bound through the key).
func (v version) associatedData() []byte { return []byte(v.wrapDomain) }

// zeroNonce is safe: every key-encryption key encrypts exactly one message,
// since each stanza draws a fresh salt.
var zeroNonce [chacha20poly1305.NonceSize]byte

func wrap(v version, secret, fileKey []byte) (*age.Stanza, error) {
	var s salt
	if _, err := rand.Read(s[:]); err != nil {
		return nil, err
	}
	return wrapWithSalt(v, secret, fileKey, s)
}

// wrapWithSalt is wrap with the salt given; only wrap (fresh random salt)
// and the known-answer test call it.
func wrapWithSalt(v version, secret, fileKey []byte, s salt) (*age.Stanza, error) {
	if len(fileKey) != fileKeyLen {
		return nil, fmt.Errorf("file key must be %d bytes", fileKeyLen)
	}
	w := wrappedKey{v: v, salt: s}
	kek := v.kek(secret, w.salt)
	defer clear(kek)
	aead, err := chacha20poly1305.New(kek)
	if err != nil {
		return nil, err
	}
	aead.Seal(w.sealed[:0], zeroNonce[:], fileKey, v.associatedData())
	return w.stanza(), nil
}

// unwrap returns the file key, or an error wrapping age.ErrIncorrectIdentity
// when the passphrase does not open the stanza (one error for every
// authentication failure).
func unwrap(secret []byte, w wrappedKey) ([]byte, error) {
	kek := w.v.kek(secret, w.salt)
	defer clear(kek)
	aead, err := chacha20poly1305.New(kek)
	if err != nil {
		return nil, err
	}
	fileKey, err := aead.Open(nil, zeroNonce[:], w.sealed[:], w.v.associatedData())
	if err != nil {
		return nil, fmt.Errorf("%w: sym stanza does not open with this passphrase", age.ErrIncorrectIdentity)
	}
	return fileKey, nil
}

// Recipient wraps file keys under a passphrase. Its stanzas carry the
// "postquantum" label (see age.RecipientWithLabels), so age lets it share a
// file only with other post-quantum recipients. A file can hold at most 8
// sym stanzas: identities refuse a header with more, so encrypting one file
// to more than 8 sym recipients makes it unreadable.
type Recipient struct {
	p     *Passphrase
	get   func() (*Passphrase, error)
	check *recipientCheck // nil for NewRecipient
}

var _ age.RecipientWithLabels = (*Recipient)(nil)

// NewRecipient returns a recipient that wraps under p. The caller keeps p
// and wipes it once done with the recipient.
func NewRecipient(p *Passphrase) *Recipient { return &Recipient{p: p} }

// NewRecipientFunc returns a recipient for recipient data (from
// NewRecipientData) that calls get for every wrap. A passphrase other than
// the one the data was made from is refused with ErrWrongPassphrase before
// anything is wrapped. Malformed data is an error here, before get is
// called.
//
// The recipient owns what get returns and wipes it after the wrap, which
// clears the buffer it was made from: get must return a new Passphrase over
// a buffer of its own every time, never a held one.
func NewRecipientFunc(data []byte, get func() (*Passphrase, error)) (*Recipient, error) {
	c, err := parseRecipientData(data)
	if err != nil {
		return nil, err
	}
	return &Recipient{get: get, check: c}, nil
}

func (r *Recipient) Wrap(fileKey []byte) ([]*age.Stanza, error) {
	s, _, err := r.WrapWithLabels(fileKey)
	return s, err
}

func (r *Recipient) WrapWithLabels(fileKey []byte) ([]*age.Stanza, []string, error) {
	if len(fileKey) != fileKeyLen {
		return nil, nil, fmt.Errorf("file key must be %d bytes", fileKeyLen)
	}
	p := r.p
	if r.get != nil {
		var err error
		if p, err = r.get(); err != nil {
			return nil, nil, err
		}
		defer p.Wipe()
	}
	secret, err := p.secret()
	if err != nil {
		return nil, nil, err
	}
	if r.check != nil {
		if err := r.check.verify(secret); err != nil {
			return nil, nil, err
		}
	}
	s, err := wrap(version1, secret, fileKey)
	if err != nil {
		return nil, nil, err
	}
	return []*age.Stanza{s}, []string{postQuantumLabel}, nil
}

// Identity unwraps sym stanzas with a passphrase.
type Identity struct {
	p   *Passphrase
	get func() (*Passphrase, error)
}

var _ age.Identity = (*Identity)(nil)

// NewIdentity returns an identity that unwraps with p. The caller keeps p
// and wipes it once done with the identity.
func NewIdentity(p *Passphrase) *Identity { return &Identity{p: p} }

// NewIdentityFunc returns an identity that calls get only when a header has
// sym stanzas, all well-formed, and no more than 8 of them. A header
// without sym stanzas, or with a malformed one, never reaches the
// passphrase source (a keychain prompt, say). As with NewRecipientFunc, the
// identity owns what get returns and wipes it after the unwrap.
func NewIdentityFunc(get func() (*Passphrase, error)) *Identity {
	return &Identity{get: get}
}

func (i *Identity) Unwrap(stanzas []*age.Stanza) ([]byte, error) {
	ours, err := symStanzas(stanzas)
	if err != nil {
		return nil, err
	}
	if len(ours) == 0 {
		return nil, age.ErrIncorrectIdentity
	}
	p := i.p
	if i.get != nil {
		if p, err = i.get(); err != nil {
			return nil, err
		}
		defer p.Wipe()
	}
	secret, err := p.secret()
	if err != nil {
		return nil, err
	}
	for _, w := range ours {
		if fileKey, err := unwrap(secret, w); err == nil {
			return fileKey, nil
		}
	}
	return nil, fmt.Errorf("%w: no sym stanza opens with this passphrase", age.ErrIncorrectIdentity)
}
