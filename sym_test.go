package main

import (
	"bytes"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"filippo.io/age"
	"filippo.io/age/plugin"
)

const (
	testPassphrase  = "0123456789abcdef0123456789abcdef-test-passphrase"
	otherPassphrase = "0123456789abcdef0123456789abcdef-other-passphrase"
)

var testFileKey = []byte("YELLOW SUBMARINE")

// usePassphrase points passphraseFileEnv at a file holding contents.
func usePassphrase(t *testing.T, contents string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "passphrase")
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(passphraseFileEnv, path)
}

func mustPassphrase(t *testing.T, s string) passphrase {
	t.Helper()
	p, err := newPassphrase([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func mustWrap(t *testing.T, passphrase string) *age.Stanza {
	t.Helper()
	usePassphrase(t, passphrase+"\n")
	r, err := newRecipient(recipientData)
	if err != nil {
		t.Fatal(err)
	}
	stanzas, labels, err := r.WrapWithLabels(testFileKey)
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
	usePassphrase(t, passphrase)
	id, err := newIdentity(recipientData)
	if err != nil {
		t.Fatal(err)
	}
	return id.Unwrap(stanzas)
}

func TestRoundTrip(t *testing.T) {
	s := mustWrap(t, testPassphrase)
	if s.Type != stanzaType || len(s.Args) != 0 || len(s.Body) != bodyLen || s.Body[0] != version1.id {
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
		"unknown version 0": {Type: stanzaType, Body: withVersion(0)},
		"unknown version 2": {Type: stanzaType, Body: withVersion(2)},
		"short body":        {Type: stanzaType, Body: good[:bodyLen-1]},
		"long body":         {Type: stanzaType, Body: append(bytes.Clone(good), 0)},
		"empty body":        {Type: stanzaType, Body: nil},
		"has args":          {Type: stanzaType, Args: []string{"v1"}, Body: good},
	}
	for name, s := range cases {
		if _, err := parseStanza(s); !errors.Is(err, errMalformedStanza) {
			t.Errorf("%s: got %v, want errMalformedStanza", name, err)
		}
	}
}

func TestOtherStanzaTypes(t *testing.T) {
	other := &age.Stanza{Type: "X25519", Args: []string{"x"}, Body: make([]byte, 32)}
	if _, err := unwrapWith(t, testPassphrase, other); !errors.Is(err, age.ErrIncorrectIdentity) {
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

// The v1 encoding is frozen: this vector must never change. A change in
// parameters, domain string or layout is a new version.
func TestKnownAnswerV1(t *testing.T) {
	var s salt
	for i := range s {
		s[i] = byte(i)
	}
	stanza, err := wrapWithSalt(version1, mustPassphrase(t, testPassphrase), testFileKey, s)
	if err != nil {
		t.Fatal(err)
	}
	const want = "01" +
		"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f" +
		knownAnswerSealedV1
	if got := hex.EncodeToString(stanza.Body); got != want {
		t.Fatalf("v1 body changed:\n got %s\nwant %s", got, want)
	}
}

func TestPassphraseFile(t *testing.T) {
	long := strings.Repeat("a", minPassphraseLen)
	if _, err := newPassphrase([]byte(long + "\n")); err != nil {
		t.Errorf("one trailing newline: %v", err)
	}
	for name, raw := range map[string]string{
		"empty":         "",
		"too short":     long[1:],
		"too long":      strings.Repeat("a", maxPassphraseLen+1),
		"two lines":     long + "\n" + long,
		"carriage ret.": long + "\r",
		"two newlines":  long + "\n\n",
	} {
		if _, err := newPassphrase([]byte(raw)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	t.Setenv(passphraseFileEnv, "")
	if _, err := readPassphrase(); err == nil {
		t.Error("unset passphrase file accepted")
	}
}

func TestRecipientAndIdentityStrings(t *testing.T) {
	if r := plugin.EncodeRecipient(pluginName, recipientData); !strings.HasPrefix(r, "age1sym1") {
		t.Errorf("recipient %q", r)
	}
	if i := plugin.EncodeIdentity(pluginName, recipientData); !strings.HasPrefix(i, "AGE-PLUGIN-SYM-1") {
		t.Errorf("identity %q", i)
	}
	if _, err := newRecipient([]byte{2}); err == nil {
		t.Error("unknown recipient version accepted")
	}
	if _, err := newIdentity(nil); err == nil {
		t.Error("empty identity accepted")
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
	malformed := &age.Stanza{Type: stanzaType, Body: []byte{version1.id}}
	t.Setenv(passphraseFileEnv, "")
	id, err := newIdentity(recipientData)
	if err != nil {
		t.Fatal(err)
	}
	for _, order := range [][]*age.Stanza{{malformed, right}, {right, malformed}} {
		if _, err := id.Unwrap(order); !errors.Is(err, errMalformedStanza) {
			t.Fatalf("got %v, want errMalformedStanza (before any passphrase read)", err)
		}
	}
}

func TestReadPassphraseFile(t *testing.T) {
	long := strings.Repeat("a", minPassphraseLen)

	usePassphrase(t, long)
	if p, err := readPassphrase(); err != nil || string(p.b) != long {
		t.Errorf("no trailing newline: %v", err)
	}
	usePassphrase(t, strings.Repeat("a", maxPassphraseLen+1)+"\n")
	if _, err := readPassphrase(); err == nil {
		t.Error("oversized file accepted")
	}
	usePassphrase(t, strings.Repeat("a", 10*maxPassphraseLen))
	if _, err := readPassphrase(); err == nil {
		t.Error("much larger file accepted")
	}
	t.Setenv(passphraseFileEnv, filepath.Join(t.TempDir(), "missing"))
	if _, err := readPassphrase(); err == nil {
		t.Error("missing file accepted")
	}
}

// A pipe delivers the passphrase in pieces: all of it must be read, not the
// first piece (which is already long enough to pass the length check).
func TestReadPassphraseShortReads(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fifo")
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Skip("no fifo:", err)
	}
	t.Setenv(passphraseFileEnv, path)
	want := testPassphrase + "-and-a-longer-tail"
	done := make(chan error, 1)
	go func() {
		f, err := os.OpenFile(path, os.O_WRONLY, 0)
		if err != nil {
			done <- err
			return
		}
		defer f.Close()
		half := minPassphraseLen + 1
		if _, err := f.WriteString(want[:half]); err != nil {
			done <- err
			return
		}
		time.Sleep(50 * time.Millisecond)
		_, err = f.WriteString(want[half:] + "\n")
		done <- err
	}()
	p, err := readPassphrase()
	if werr := <-done; werr != nil {
		t.Fatal(werr)
	}
	if err != nil || string(p.b) != want {
		t.Fatalf("short reads: got %q, %v", p.b, err)
	}
}

func TestPassphraseSourceChoice(t *testing.T) {
	usePassphrase(t, testPassphrase)
	t.Setenv(keychainServiceEnv, "age-plugin-sym-test-both")
	if _, err := readPassphrase(); err == nil {
		t.Error("both sources set: accepted")
	}
	t.Setenv(keychainServiceEnv, "")
	t.Setenv(passphraseFileEnv, "")
	if _, err := readPassphrase(); err == nil {
		t.Error("no source set: accepted")
	}
}
