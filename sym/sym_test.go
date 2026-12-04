package sym

import (
	"bytes"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"filippo.io/age"
)

const (
	testPassphrase  = "0123456789abcdef0123456789abcdef-test-passphrase"
	otherPassphrase = "0123456789abcdef0123456789abcdef-other-passphrase"
)

var testFileKey = []byte("YELLOW SUBMARINE")

func mustPassphrase(t *testing.T, s string) *Passphrase {
	t.Helper()
	return NewPassphrase([]byte(s))
}

func mustWrap(t *testing.T, passphrase string) *age.Stanza {
	t.Helper()
	stanzas, labels, err := NewRecipient(mustPassphrase(t, passphrase)).WrapWithLabels(testFileKey)
	if err != nil {
		t.Fatal(err)
	}
	if len(stanzas) != 1 || len(labels) != 1 || labels[0] != postQuantumLabel {
		t.Fatalf("got %d stanzas, labels %q", len(stanzas), labels)
	}
	return stanzas[0]
}

func unwrapWith(t *testing.T, passphrase string, stanzas ...*age.Stanza) ([]byte, error) {
	t.Helper()
	return NewIdentity(mustPassphrase(t, passphrase)).Unwrap(stanzas)
}

// noPassphrase is an identity whose passphrase source fails the test: what
// it unwraps must be decided before the passphrase is needed.
func noPassphrase(t *testing.T) *Identity {
	return NewIdentityFunc(func() (*Passphrase, error) {
		t.Error("passphrase read")
		return nil, errors.New("passphrase read")
	})
}

func TestRoundTrip(t *testing.T) {
	s := mustWrap(t, testPassphrase)
	if s.Type != StanzaType || len(s.Args) != 0 || len(s.Body) != bodyLen || s.Body[0] != version1.id {
		t.Fatalf("unexpected stanza: type %q args %q body %d bytes", s.Type, s.Args, len(s.Body))
	}
	got, err := unwrapWith(t, testPassphrase, s)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, testFileKey) {
		t.Fatal("file key differs after the round trip")
	}
}

// The passphrase source is called once per unwrap, and its passphrase is
// wiped afterwards.
func TestIdentityFunc(t *testing.T) {
	s := mustWrap(t, testPassphrase)
	var got []*Passphrase
	id := NewIdentityFunc(func() (*Passphrase, error) {
		p := mustPassphrase(t, testPassphrase)
		got = append(got, p)
		return p, nil
	})
	for range 2 {
		if fileKey, err := id.Unwrap([]*age.Stanza{s}); err != nil || !bytes.Equal(fileKey, testFileKey) {
			t.Fatalf("unwrap: %v", err)
		}
	}
	if len(got) != 2 {
		t.Fatalf("passphrase source called %d times, want 2", len(got))
	}
	for _, p := range got {
		if _, err := p.secret(); err == nil {
			t.Fatal("passphrase not wiped after the unwrap")
		}
	}
}

func TestFreshSaltPerStanza(t *testing.T) {
	a, b := mustWrap(t, testPassphrase), mustWrap(t, testPassphrase)
	if bytes.Equal(a.Body[versionLen:versionLen+saltLen], b.Body[versionLen:versionLen+saltLen]) {
		t.Fatal("two stanzas share a salt")
	}
}

func TestWrongPassphrase(t *testing.T) {
	s := mustWrap(t, testPassphrase)
	if _, err := unwrapWith(t, otherPassphrase, s); !errors.Is(err, age.ErrIncorrectIdentity) {
		t.Fatalf("wrong passphrase: got %v, want ErrIncorrectIdentity", err)
	}
}

// A changed salt or ciphertext byte (first, middle, last) fails as a wrong
// passphrase does: one error for every authentication failure.
func TestTamperedBody(t *testing.T) {
	s := mustWrap(t, testPassphrase)
	saltStart, sealedStart := versionLen, versionLen+saltLen
	for _, i := range []int{saltStart, saltStart + saltLen/2, sealedStart - 1, sealedStart, sealedStart + 8, bodyLen - 1} {
		tampered := &age.Stanza{Type: s.Type, Args: s.Args, Body: bytes.Clone(s.Body)}
		tampered.Body[i] ^= 1
		if _, err := unwrapWith(t, testPassphrase, tampered); !errors.Is(err, age.ErrIncorrectIdentity) {
			t.Fatalf("byte %d flipped: got %v, want ErrIncorrectIdentity", i, err)
		}
	}
}

// Malformed stanzas are rejected before the KDF runs.
func TestMalformedStanza(t *testing.T) {
	good := make([]byte, bodyLen)
	good[0] = version1.id
	withVersion := func(v byte) []byte { b := bytes.Clone(good); b[0] = v; return b }
	cases := map[string]*age.Stanza{
		"unknown version 0": {Type: StanzaType, Body: withVersion(0)},
		"unknown version 2": {Type: StanzaType, Body: withVersion(2)},
		"short body":        {Type: StanzaType, Body: good[:bodyLen-1]},
		"long body":         {Type: StanzaType, Body: append(bytes.Clone(good), 0)},
		"empty body":        {Type: StanzaType, Body: nil},
		"has args":          {Type: StanzaType, Args: []string{"v1"}, Body: good},
	}
	for name, s := range cases {
		if _, err := parseStanza(s); !errors.Is(err, errMalformedStanza) {
			t.Errorf("%s: got %v, want errMalformedStanza", name, err)
		}
	}
}

func TestOtherStanzaTypes(t *testing.T) {
	other := &age.Stanza{Type: "X25519", Args: []string{"x"}, Body: make([]byte, 32)}
	if _, err := noPassphrase(t).Unwrap([]*age.Stanza{other}); !errors.Is(err, age.ErrIncorrectIdentity) {
		t.Fatalf("no sym stanza: got %v, want ErrIncorrectIdentity", err)
	}
	s := mustWrap(t, testPassphrase)
	got, err := unwrapWith(t, testPassphrase, other, s)
	if err != nil || !bytes.Equal(got, testFileKey) {
		t.Fatalf("sym stanza after another type: %v", err)
	}
}

// knownAnswerSealedV1 is the sealed file key of TestKnownAnswerV1, checked
// against an independent implementation (Python cryptography 50: Argon2i
// from OpenSSL, then ChaCha20Poly1305): KEK
// 66d9bc8cce11b22eb6690d9360e0f3069718291c0b1226148ca2090ebd551808.
const knownAnswerSealedV1 = "0a1caec40f630024e06b480a46269497b0a42d3d3bffcb9390261de4709b082d"

// The v1 encoding is fixed: this vector must never change. A change in
// parameters, domain string or layout is a new version.
func TestKnownAnswerV1(t *testing.T) {
	var s salt
	for i := range s {
		s[i] = byte(i)
	}
	stanza, err := wrapWithSalt(version1, []byte(testPassphrase), testFileKey, s)
	if err != nil {
		t.Fatal(err)
	}
	const want = "01" +
		"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f" +
		knownAnswerSealedV1
	if got := hex.EncodeToString(stanza.Body); got != want {
		t.Fatalf("v1 body changed:\n got %s\nwant %s", got, want)
	}
	if fileKey, err := unwrapWith(t, testPassphrase, stanza); err != nil || !bytes.Equal(fileKey, testFileKey) {
		t.Fatalf("known answer does not unwrap: %v", err)
	}
}

// Any passphrase works, the empty one and a long one with newlines
// included, and a different passphrase does not open the stanza.
func TestAnyPassphrase(t *testing.T) {
	for name, pass := range map[string]string{
		"empty":    "",
		"short":    "x",
		"newlines": "two\nlines\r\n",
		"long":     strings.Repeat("a", 1<<16),
	} {
		s := mustWrap(t, pass)
		if _, err := unwrapWith(t, pass, s); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := unwrapWith(t, pass+"!", s); err == nil {
			t.Errorf("%s: opens with another passphrase", name)
		}
	}
}

// Wipe clears the caller's buffer, and a wiped (or zero) passphrase is an
// error rather than an empty secret.
func TestWipe(t *testing.T) {
	raw := []byte(testPassphrase)
	p := NewPassphrase(raw)
	s := mustWrap(t, testPassphrase)
	p.Wipe()
	if !bytes.Equal(raw[:len(testPassphrase)], make([]byte, len(testPassphrase))) {
		t.Error("Wipe left the passphrase in the caller's buffer")
	}
	if _, err := NewRecipient(p).Wrap(testFileKey); !errors.Is(err, errNoPassphrase) {
		t.Errorf("wrap with a wiped passphrase: got %v", err)
	}
	if _, err := NewIdentity(p).Unwrap([]*age.Stanza{s}); !errors.Is(err, errNoPassphrase) {
		t.Errorf("unwrap with a wiped passphrase: got %v", err)
	}
	if _, err := (&Recipient{}).Wrap(testFileKey); !errors.Is(err, errNoPassphrase) {
		t.Errorf("zero Recipient: got %v", err)
	}
	if _, err := (&Identity{}).Unwrap([]*age.Stanza{s}); !errors.Is(err, errNoPassphrase) {
		t.Errorf("zero Identity: got %v", err)
	}
	var nilPassphrase *Passphrase
	nilPassphrase.Wipe()
}

func TestWrongFileKeyLength(t *testing.T) {
	if _, err := NewRecipient(mustPassphrase(t, testPassphrase)).Wrap(testFileKey[1:]); err == nil {
		t.Fatal("15-byte file key accepted")
	}
}

// With two sym stanzas, the one this passphrase opens wins, whatever the order.
func TestTwoSymStanzasWrongFirst(t *testing.T) {
	wrong := mustWrap(t, otherPassphrase)
	right := mustWrap(t, testPassphrase)
	got, err := unwrapWith(t, testPassphrase, wrong, right)
	if err != nil || !bytes.Equal(got, testFileKey) {
		t.Fatalf("wrong stanza first: %v", err)
	}
}

// A malformed sym stanza is a hard error even next to a valid one, and it
// is rejected before the passphrase is read (so before the KDF runs).
func TestMalformedNextToValid(t *testing.T) {
	right := mustWrap(t, testPassphrase)
	malformed := &age.Stanza{Type: StanzaType, Body: []byte{version1.id}}
	id := noPassphrase(t)
	for _, order := range [][]*age.Stanza{{malformed, right}, {right, malformed}} {
		if _, err := id.Unwrap(order); !errors.Is(err, errMalformedStanza) {
			t.Fatalf("got %v, want errMalformedStanza", err)
		}
	}
}

// More than maxSymStanzas sym stanzas are refused before the passphrase is
// read (so before any Argon2i run); maxSymStanzas are tried.
func TestTooManySymStanzas(t *testing.T) {
	right := mustWrap(t, testPassphrase)
	other := &age.Stanza{Type: "X25519", Args: []string{"x"}, Body: make([]byte, 32)}
	stanzas := []*age.Stanza{other}
	for range maxSymStanzas {
		stanzas = append(stanzas, right)
	}
	// the first stanza opens, so this is one Argon2i run
	if got, err := unwrapWith(t, testPassphrase, stanzas...); err != nil || !bytes.Equal(got, testFileKey) {
		t.Fatalf("%d sym stanzas: %v", maxSymStanzas, err)
	}
	stanzas = append(stanzas, right, other)
	if _, err := noPassphrase(t).Unwrap(stanzas); !errors.Is(err, errTooManyStanzas) {
		t.Fatalf("%d sym stanzas: got %v, want errTooManyStanzas", maxSymStanzas+1, err)
	}
}
