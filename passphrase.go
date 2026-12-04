package main

import (
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/rot256/age-plugin-sym/sym"
)

const (
	// passphraseFileEnv names the file holding the passphrase (one line).
	passphraseFileEnv = "AGE_PLUGIN_SYM_PASSPHRASE_FILE"
	// keychainServiceEnv names the macOS keychain item (its service) holding
	// the passphrase instead; exactly one of the two must be set.
	keychainServiceEnv = "AGE_PLUGIN_SYM_KEYCHAIN_SERVICE"
)

// readPassphrase reads the passphrase from the keychain item named by
// keychainServiceEnv or the file named by passphraseFileEnv, whichever is set.
func readPassphrase() (*sym.Passphrase, error) {
	service, path := os.Getenv(keychainServiceEnv), os.Getenv(passphraseFileEnv)
	switch {
	case service != "" && path != "":
		return nil, fmt.Errorf("set one of %s and %s, not both", keychainServiceEnv, passphraseFileEnv)
	case service != "":
		raw, err := keychainRead(service)
		if err != nil {
			return nil, err
		}
		return sym.NewPassphrase(raw)
	case path != "":
		return readPassphraseFile(path)
	}
	return nil, fmt.Errorf("set %s or %s", keychainServiceEnv, passphraseFileEnv)
}

// readPassphraseFile reads a passphrase file: one line, a single trailing
// newline stripped.
func readPassphraseFile(path string) (*sym.Passphrase, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("passphrase file: %w", err)
	}
	defer f.Close()
	raw, err := readSecret(f)
	if err != nil {
		return nil, fmt.Errorf("passphrase file: %w", err)
	}
	return sym.NewPassphrase(raw)
}

// readSecret reads a passphrase line into a fixed buffer, with no growth (a
// reallocation would leave copies behind): room for the longest passphrase,
// its newline and one byte more, so an oversized input is seen as such.
// ReadFull keeps reading short reads (pipes, FUSE) instead of taking the
// first chunk as the whole line.
func readSecret(r io.Reader) ([]byte, error) {
	buf := make([]byte, sym.MaxPassphraseLen+2)
	n, err := io.ReadFull(r, buf)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		clear(buf)
		return nil, err
	}
	return buf[:n], nil
}
