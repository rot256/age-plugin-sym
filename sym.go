// Package main is age-plugin-sym: a symmetric age recipient, so a sops key
// group can depend on a passphrase alone (a post-quantum hedge: no public-key
// assumption, ML-KEM included). README.md describes the construction.
package main

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"

	"filippo.io/age"
	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	// pluginName is the age plugin name: recipients are age1sym1...,
	// identities AGE-PLUGIN-SYM-1..., the binary age-plugin-sym.
	pluginName = "sym"
	// stanzaType names this plugin's recipient stanzas in an age header.
	stanzaType = "sym"
	// passphraseFileEnv names the file holding the passphrase (one line).
	passphraseFileEnv = "AGE_PLUGIN_SYM_PASSPHRASE_FILE"
	// keychainServiceEnv names the macOS keychain item (its service) holding
	// the passphrase instead; exactly one of the two must be set.
	keychainServiceEnv = "AGE_PLUGIN_SYM_KEYCHAIN_SERVICE"
	// minPassphraseLen rejects an empty or truncated passphrase file; the
	// generated passphrase is 32 random bytes, base64 (44 characters).
	minPassphraseLen = 32
	// maxPassphraseLen bounds what is read from the passphrase file.
	maxPassphraseLen = 1024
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
	// Argon2id; the passphrase is 256 random bits, so this is margin, not
	// what security rests on (decided 2026-12-03)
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

// recipientData is the payload of the recipient and identity strings: the
// version byte. They carry no secret; the passphrase comes from the file.
var recipientData = []byte{1}

var errMalformedStanza = errors.New("malformed sym stanza")

// passphrase is the secret; clear it with wipe when done.
type passphrase struct{ b []byte }

func (p passphrase) wipe() { clear(p.b) }

// readPassphrase reads the passphrase from the keychain item named by
// keychainServiceEnv or the file named by passphraseFileEnv, whichever is set.
func readPassphrase() (passphrase, error) {
	service, path := os.Getenv(keychainServiceEnv), os.Getenv(passphraseFileEnv)
	switch {
	case service != "" && path != "":
		return passphrase{}, fmt.Errorf("set one of %s and %s, not both", keychainServiceEnv, passphraseFileEnv)
	case service != "":
		raw, err := keychainRead(service)
		if err != nil {
			return passphrase{}, err
		}
		return newPassphrase(raw)
	case path != "":
		return readPassphraseFile(path)
	}
	return passphrase{}, fmt.Errorf("set %s or %s", keychainServiceEnv, passphraseFileEnv)
}

// readPassphraseFile reads a passphrase file: one line, a single trailing
// newline stripped.
func readPassphraseFile(path string) (passphrase, error) {
	f, err := os.Open(path)
	if err != nil {
		return passphrase{}, fmt.Errorf("passphrase file: %w", err)
	}
	defer f.Close()
	// fixed buffer, no growth (a reallocation would leave copies behind):
	// room for the longest passphrase, its newline and one byte more, so an
	// oversized file is seen as such; ReadFull keeps reading short reads
	// (pipes, FUSE) instead of taking the first chunk as the whole line
	buf := make([]byte, maxPassphraseLen+2)
	n, err := io.ReadFull(f, buf)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		clear(buf)
		return passphrase{}, fmt.Errorf("passphrase file: %w", err)
	}
	return newPassphrase(buf[:n])
}

// newPassphrase validates raw passphrase file contents.
func newPassphrase(raw []byte) (passphrase, error) {
	b := bytes.TrimSuffix(raw, []byte("\n"))
	if len(b) < minPassphraseLen || len(b) > maxPassphraseLen {
		clear(raw)
		return passphrase{}, fmt.Errorf("passphrase must be %d to %d bytes", minPassphraseLen, maxPassphraseLen)
	}
	if bytes.ContainsAny(b, "\r\n") {
		clear(raw)
		return passphrase{}, errors.New("passphrase must be a single line")
	}
	return passphrase{b: b}, nil
}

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

func (w wrappedKey) stanza() *age.Stanza {
	body := make([]byte, 0, bodyLen)
	body = append(body, w.v.id)
	body = append(body, w.salt[:]...)
	body = append(body, w.sealed[:]...)
	return &age.Stanza{Type: stanzaType, Args: []string{}, Body: body}
}

// kek derives the single-use key-encryption key: Argon2i(passphrase, salt).
func (v version) kek(p passphrase, s salt) []byte {
	return argon2.Key(p.b, s[:], v.kdfTime, v.kdfMemoryKiB, v.kdfThreads, chacha20poly1305.KeySize)
}

// associatedData binds the version's purpose to the ciphertext (the salt is
// bound through the key).
func (v version) associatedData() []byte { return []byte(v.wrapDomain) }

// zeroNonce is safe: every key-encryption key encrypts exactly one message,
// since each stanza draws a fresh salt.
var zeroNonce [chacha20poly1305.NonceSize]byte

func wrap(v version, p passphrase, fileKey []byte) (*age.Stanza, error) {
	var s salt
	if _, err := rand.Read(s[:]); err != nil {
		return nil, err
	}
	return wrapWithSalt(v, p, fileKey, s)
}

// wrapWithSalt is wrap with the salt given; only wrap (fresh random salt)
// and the known-answer test call it.
func wrapWithSalt(v version, p passphrase, fileKey []byte, s salt) (*age.Stanza, error) {
	if len(fileKey) != fileKeyLen {
		return nil, fmt.Errorf("file key must be %d bytes", fileKeyLen)
	}
	w := wrappedKey{v: v, salt: s}
	kek := v.kek(p, w.salt)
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
func unwrap(p passphrase, w wrappedKey) ([]byte, error) {
	kek := w.v.kek(p, w.salt)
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

// Recipient wraps file keys under the passphrase.
type Recipient struct{}

func newRecipient(data []byte) (*Recipient, error) {
	if !bytes.Equal(data, recipientData) {
		return nil, errors.New("unsupported sym recipient")
	}
	return &Recipient{}, nil
}

func (r *Recipient) Wrap(fileKey []byte) ([]*age.Stanza, error) {
	s, _, err := r.WrapWithLabels(fileKey)
	return s, err
}

func (r *Recipient) WrapWithLabels(fileKey []byte) ([]*age.Stanza, []string, error) {
	p, err := readPassphrase()
	if err != nil {
		return nil, nil, err
	}
	defer p.wipe()
	s, err := wrap(version1, p, fileKey)
	if err != nil {
		return nil, nil, err
	}
	return []*age.Stanza{s}, []string{postQuantumLabel}, nil
}

// Identity unwraps sym stanzas with the passphrase.
type Identity struct{}

func newIdentity(data []byte) (*Identity, error) {
	if !bytes.Equal(data, recipientData) {
		return nil, errors.New("unsupported sym identity")
	}
	return &Identity{}, nil
}

func (i *Identity) Unwrap(stanzas []*age.Stanza) ([]byte, error) {
	var ours []wrappedKey
	for _, s := range stanzas {
		if s.Type != stanzaType {
			continue
		}
		w, err := parseStanza(s)
		if err != nil {
			return nil, err
		}
		ours = append(ours, w)
	}
	if len(ours) == 0 {
		return nil, age.ErrIncorrectIdentity
	}
	p, err := readPassphrase()
	if err != nil {
		return nil, err
	}
	defer p.wipe()
	for _, w := range ours {
		if fileKey, err := unwrap(p, w); err == nil {
			return fileKey, nil
		}
	}
	return nil, fmt.Errorf("%w: no sym stanza opens with this passphrase", age.ErrIncorrectIdentity)
}
