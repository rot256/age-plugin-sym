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
	p, err := plugin.New(pluginName)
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
		fmt.Println(plugin.EncodeRecipient(pluginName, recipientData))
	case len(args) == 1 && args[0] == "identity":
		fmt.Println(plugin.EncodeIdentity(pluginName, recipientData))
	case len(args) == 2 && args[0] == "keychain-store":
		return keychainStoreFrom(args[1], os.Stdin)
	default:
		fmt.Fprint(os.Stderr, usage)
		return errUsage
	}
	return nil
}

// keychainStoreFrom validates the passphrase on r, creates the keychain item
// (this binary becomes its only trusted application) and reads it back.
func keychainStoreFrom(service string, r io.Reader) error {
	buf := make([]byte, maxPassphraseLen+2)
	defer clear(buf)
	n, err := io.ReadFull(r, buf)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		return err
	}
	p, err := newPassphrase(buf[:n])
	if err != nil {
		return err
	}
	if err := keychainStore(service, p.b); err != nil {
		return err
	}
	back, err := keychainRead(service)
	if err != nil {
		return fmt.Errorf("stored, but reading it back failed: %w", err)
	}
	defer clear(back)
	if subtle.ConstantTimeCompare(back, p.b) != 1 {
		return errors.New("stored, but it reads back different")
	}
	fmt.Fprintf(os.Stderr, "stored in the login keychain as %q (only this binary may read it)\n", service)
	return nil
}
