package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/rot256/age-plugin-sym/sym"
)

const (
	// passphraseFileEnv names the file holding the passphrase, by absolute
	// path.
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
		return sym.NewPassphrase(raw), nil
	case path != "":
		// age starts plugins in a temporary directory, so a relative path
		// would resolve there, never where the user meant
		if !filepath.IsAbs(path) {
			return nil, fmt.Errorf("%s must be an absolute path, not %q", passphraseFileEnv, path)
		}
		return readPassphraseFile(path)
	}
	return nil, fmt.Errorf("set %s or %s", keychainServiceEnv, passphraseFileEnv)
}

// readPassphraseFile reads a passphrase file: its whole content, any length,
// with a single trailing newline stripped.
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
	return sym.NewPassphrase(raw), nil
}

// readSecret reads all of r, of any length, and strips a single trailing
// newline. A growing buffer is cleared before it is replaced, so no stale
// copy of the secret is left behind. Short reads (pipes, FUSE) are read on to
// EOF instead of being taken as the whole secret.
func readSecret(r io.Reader) ([]byte, error) {
	buf := make([]byte, 0, 512)
	for {
		if len(buf) == cap(buf) {
			bigger := make([]byte, len(buf), 2*cap(buf))
			copy(bigger, buf)
			clear(buf)
			buf = bigger
		}
		n, err := r.Read(buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+n]
		if errors.Is(err, io.EOF) {
			return bytes.TrimSuffix(buf, []byte("\n")), nil
		}
		if err != nil {
			clear(buf)
			return nil, err
		}
	}
}
