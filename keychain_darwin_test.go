//go:build darwin

package main

import (
	"bytes"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/rot256/age-plugin-sym/sym"
)

// Writes to the user's login keychain, so only with AGE_PLUGIN_SYM_KEYCHAIN_TEST=1;
// the item is the test binary's own (no dialog) and deleted afterwards.
func TestKeychainRoundTrip(t *testing.T) {
	if os.Getenv("AGE_PLUGIN_SYM_KEYCHAIN_TEST") != "1" {
		t.Skip("set AGE_PLUGIN_SYM_KEYCHAIN_TEST=1 to touch the login keychain")
	}
	service := fmt.Sprintf("age-plugin-sym-test-%d", time.Now().UnixNano())
	t.Cleanup(func() { _ = keychainDelete(service) })

	if err := keychainStoreFrom(service, strings.NewReader(testPassphrase+"\n")); err != nil {
		t.Fatal(err)
	}
	if err := keychainStoreFrom(service, strings.NewReader(otherPassphrase)); err == nil {
		t.Fatal("replaced an existing item")
	}
	s := mustWrap(t, testPassphrase) // through the file source
	t.Setenv(passphraseFileEnv, "")
	t.Setenv(keychainServiceEnv, service)
	if back, err := keychainRead(service); err != nil || !bytes.Equal(back, []byte(testPassphrase)) {
		t.Fatalf("read back from the keychain: %v", err)
	}
	p, err := readPassphrase()
	if err != nil || !opens(t, p, testPassphrase) {
		t.Fatalf("passphrase from the keychain: %v", err)
	}
	id, _ := newIdentity([]byte(sym.RecipientData))
	if got, err := id.Unwrap([]*age.Stanza{s}); err != nil || !bytes.Equal(got, testFileKey) {
		t.Fatalf("unwrap with the keychain passphrase: %v", err)
	}
	if err := keychainDelete(service); err != nil {
		t.Fatal(err)
	}
	if _, err := keychainRead(service); err == nil {
		t.Fatal("item still there after delete")
	}
}

// The empty passphrase (empty input, or a single newline) is stored as an
// item with empty data and read back as such.
func TestKeychainEmptyPassphrase(t *testing.T) {
	if os.Getenv("AGE_PLUGIN_SYM_KEYCHAIN_TEST") != "1" {
		t.Skip("set AGE_PLUGIN_SYM_KEYCHAIN_TEST=1 to touch the login keychain")
	}
	for _, input := range []string{"", "\n"} {
		service := fmt.Sprintf("age-plugin-sym-test-empty-%d", time.Now().UnixNano())
		t.Cleanup(func() { _ = keychainDelete(service) })
		if err := keychainStoreFrom(service, strings.NewReader(input)); err != nil {
			t.Fatalf("%q: %v", input, err)
		}
		back, err := keychainRead(service)
		if err != nil || len(back) != 0 {
			t.Fatalf("%q: read back %d bytes: %v", input, len(back), err)
		}
		if err := keychainDelete(service); err != nil {
			t.Fatal(err)
		}
	}
}
