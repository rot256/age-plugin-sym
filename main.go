// Command age-plugin-sym is the age plugin for the symmetric recipient of
// package sym: it reads the passphrase from a file or the macOS keychain and
// speaks age's plugin protocol. README.md describes the format.
package main

import (
	"bytes"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"strings"

	"filippo.io/age"
	"filippo.io/age/plugin"
	"github.com/rot256/age-plugin-sym/sym"
)

const usage = `age-plugin-sym: a symmetric age recipient (passphrase in the keychain item
named by $` + keychainServiceEnv + ` or the file named by $` + passphraseFileEnv + `)

  age-plugin-sym recipient                 print the recipient (for .sops.yaml)
  age-plugin-sym identity                  print the identity (for sops: SOPS_AGE_KEY)
  age-plugin-sym keychain-store SERVICE    store the passphrase read from stdin in the
                                           login keychain; only this binary may read it
`

func main() {
	args := os.Args[1:]
	// age starts plugins with --age-plugin=<state machine>; anything else is
	// a command for the user
	if len(args) == 0 || !strings.HasPrefix(args[0], "-") {
		if err := command(args); err != nil {
			fmt.Fprintln(os.Stderr, "age-plugin-sym:", err)
			os.Exit(1)
		}
		return
	}
	p, err := plugin.New(sym.PluginName)
	if err != nil {
		log.Fatal(err)
	}
	p.HandleRecipient(func(data []byte) (age.Recipient, error) { return newRecipient(data) })
	p.HandleIdentity(func(data []byte) (age.Identity, error) { return newIdentity(data) })
	os.Exit(p.Main())
}

var errUsage = errors.New("usage")

func command(args []string) error {
	switch {
	case len(args) == 1 && args[0] == "recipient":
		fmt.Println(plugin.EncodeRecipient(sym.PluginName, []byte(sym.RecipientData)))
	case len(args) == 1 && args[0] == "identity":
		fmt.Println(plugin.EncodeIdentity(sym.PluginName, []byte(sym.RecipientData)))
	case len(args) == 2 && args[0] == "keychain-store":
		return keychainStoreFrom(args[1], os.Stdin)
	default:
		fmt.Fprint(os.Stderr, usage)
		return errUsage
	}
	return nil
}

// recipient reads the passphrase for every wrap: the recipient string holds
// no secret, and the passphrase is in memory only while it is used.
type recipient struct{}

func newRecipient(data []byte) (*recipient, error) {
	if string(data) != sym.RecipientData {
		return nil, errors.New("unsupported sym recipient")
	}
	return &recipient{}, nil
}

func (r *recipient) Wrap(fileKey []byte) ([]*age.Stanza, error) {
	s, _, err := r.WrapWithLabels(fileKey)
	return s, err
}

func (r *recipient) WrapWithLabels(fileKey []byte) ([]*age.Stanza, []string, error) {
	p, err := readPassphrase()
	if err != nil {
		return nil, nil, err
	}
	defer p.Wipe()
	return sym.NewRecipient(p).WrapWithLabels(fileKey)
}

func newIdentity(data []byte) (*sym.Identity, error) {
	if string(data) != sym.RecipientData {
		return nil, errors.New("unsupported sym identity")
	}
	return sym.NewIdentityFunc(readPassphrase), nil
}

// keychainStoreFrom validates the passphrase on r, creates the keychain item
// (this binary becomes its only trusted application) and reads it back.
func keychainStoreFrom(service string, r io.Reader) error {
	raw, err := readSecret(r)
	if err != nil {
		return err
	}
	p, err := sym.NewPassphrase(raw)
	if err != nil {
		return err
	}
	defer p.Wipe()
	// the passphrase as validated: p keeps this very line of raw
	line := bytes.TrimSuffix(raw, []byte("\n"))
	if err := keychainStore(service, line); err != nil {
		return err
	}
	back, err := keychainRead(service)
	if err != nil {
		return fmt.Errorf("stored, but reading it back failed: %w", err)
	}
	defer clear(back)
	if subtle.ConstantTimeCompare(back, line) != 1 {
		return errors.New("stored, but it reads back different")
	}
	fmt.Fprintf(os.Stderr, "stored in the login keychain as %q (only this binary may read it)\n", service)
	return nil
}
