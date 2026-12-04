package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"
	"filippo.io/age/plugin"
	"github.com/rot256/age-plugin-sym/sym"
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

// mustWrap wraps testFileKey through the plugin's recipient, with the
// passphrase from a file.
func mustWrap(t *testing.T, passphrase string) *age.Stanza {
	t.Helper()
	usePassphrase(t, passphrase+"\n")
	r, err := newRecipient([]byte(sym.RecipientData))
	if err != nil {
		t.Fatal(err)
	}
	stanzas, labels, err := r.WrapWithLabels(testFileKey)
	if err != nil {
		t.Fatal(err)
	}
	if len(stanzas) != 1 || len(labels) != 1 || labels[0] != "postquantum" {
		t.Fatalf("got %d stanzas, labels %q", len(stanzas), labels)
	}
	return stanzas[0]
}

// opens reports whether p unwraps a stanza wrapped under want, which is how
// a test sees an opaque Passphrase.
func opens(t *testing.T, p *sym.Passphrase, want string) bool {
	t.Helper()
	w, err := sym.NewPassphrase([]byte(want))
	if err != nil {
		t.Fatal(err)
	}
	stanzas, err := sym.NewRecipient(w).Wrap(testFileKey)
	if err != nil {
		t.Fatal(err)
	}
	fileKey, err := sym.NewIdentity(p).Unwrap(stanzas)
	return err == nil && bytes.Equal(fileKey, testFileKey)
}

func TestPluginRoundTrip(t *testing.T) {
	s := mustWrap(t, testPassphrase)
	id, err := newIdentity([]byte(sym.RecipientData))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := id.Unwrap([]*age.Stanza{s}); err != nil || !bytes.Equal(got, testFileKey) {
		t.Fatalf("round trip: %v", err)
	}
	usePassphrase(t, otherPassphrase)
	if _, err := id.Unwrap([]*age.Stanza{s}); !errors.Is(err, age.ErrIncorrectIdentity) {
		t.Fatalf("wrong passphrase: got %v, want ErrIncorrectIdentity", err)
	}
}

// Without a sym stanza the identity does not look for the passphrase (no
// keychain prompt for files that are not ours).
func TestPluginIdentityWithoutSymStanza(t *testing.T) {
	t.Setenv(passphraseFileEnv, "")
	t.Setenv(keychainServiceEnv, "")
	id, err := newIdentity([]byte(sym.RecipientData))
	if err != nil {
		t.Fatal(err)
	}
	other := &age.Stanza{Type: "X25519", Args: []string{"x"}, Body: make([]byte, 32)}
	if _, err := id.Unwrap([]*age.Stanza{other}); !errors.Is(err, age.ErrIncorrectIdentity) {
		t.Fatalf("got %v, want ErrIncorrectIdentity", err)
	}
}

func TestRecipientAndIdentityStrings(t *testing.T) {
	data := []byte(sym.RecipientData)
	if r := plugin.EncodeRecipient(sym.PluginName, data); !strings.HasPrefix(r, "age1sym1") {
		t.Errorf("recipient %q", r)
	}
	if i := plugin.EncodeIdentity(sym.PluginName, data); !strings.HasPrefix(i, "AGE-PLUGIN-SYM-1") {
		t.Errorf("identity %q", i)
	}
	if _, err := newRecipient([]byte{2}); err == nil {
		t.Error("unknown recipient version accepted")
	}
	if _, err := newIdentity(nil); err == nil {
		t.Error("empty identity accepted")
	}
}
