// Command age-plugin-sym is the age plugin for the symmetric recipient of
// package sym: it reads the passphrase from a file or the macOS keychain and
// speaks age's plugin protocol. Package sym documents the construction.
package main

import (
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

  age-plugin-sym recipient                 print a recipient for the passphrase (for
                                           .sops.yaml); only that passphrase wraps to it
  age-plugin-sym identity                  print the identity (for sops: SOPS_AGE_KEY)
  age-plugin-sym keychain-store SERVICE    store the passphrase read from stdin in the
                                           login keychain; other programs get a prompt to
                                           read it, but can still run this plugin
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
	// with AGEDEBUG=plugin, age's plugin client copies the protocol, file
	// keys included, to stderr
	if os.Getenv("AGEDEBUG") == "plugin" {
		fmt.Fprintln(os.Stderr, "age-plugin-sym: refusing to run with AGEDEBUG=plugin, which prints file keys")
		os.Exit(1)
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
		return printRecipient()
	case len(args) == 1 && args[0] == "identity":
		fmt.Println(plugin.EncodeIdentity(sym.PluginName, []byte(sym.IdentityData)))
	case len(args) == 2 && args[0] == "keychain-store":
		return keychainStoreFrom(args[1], os.Stdin)
	default:
		fmt.Fprint(os.Stderr, usage)
		return errUsage
	}
	return nil
}

// printRecipient prints a version 2 recipient for the configured passphrase:
// wrapping to it with another passphrase fails, and a new passphrase gives a
// new recipient.
func printRecipient() error {
	p, err := readPassphrase()
	if err != nil {
		return err
	}
	defer p.Wipe()
	data, err := sym.NewRecipientData(p)
	if err != nil {
		return err
	}
	fmt.Println(plugin.EncodeRecipient(sym.PluginName, data))
	return nil
}

// newRecipient reads the passphrase for every wrap, and checks it against
// the recipient: the passphrase is in memory only while it is used.
func newRecipient(data []byte) (*sym.Recipient, error) {
	return sym.NewRecipientFunc(data, readPassphrase)
}

func newIdentity(data []byte) (*sym.Identity, error) {
	if string(data) != sym.IdentityData {
		return nil, errors.New("unsupported sym identity")
	}
	return sym.NewIdentityFunc(readPassphrase), nil
}

// keychainStoreFrom reads the passphrase from r, creates the keychain item
// (this binary becomes its only trusted application, so other programs get
// a prompt to read it) and reads it back.
func keychainStoreFrom(service string, r io.Reader) error {
	line, err := readSecret(r)
	if err != nil {
		return err
	}
	defer clear(line)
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
	fmt.Fprintf(os.Stderr, "stored in the login keychain as %q (other programs get a prompt to read it)\n", service)
	return nil
}
