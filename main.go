package main

import (
	"fmt"
	"log"
	"os"
	"strings"

	"filippo.io/age"
	"filippo.io/age/plugin"
)

const usage = `age-plugin-sym: a symmetric age recipient (passphrase in $` + passphraseFileEnv + `)

  age-plugin-sym recipient   print the recipient (for .sops.yaml)
  age-plugin-sym identity    print the identity (for sops: SOPS_AGE_KEY)
`

func main() {
	if len(os.Args) == 2 && !strings.HasPrefix(os.Args[1], "-") {
		switch os.Args[1] {
		case "recipient":
			fmt.Println(plugin.EncodeRecipient(pluginName, recipientData))
			return
		case "identity":
			fmt.Println(plugin.EncodeIdentity(pluginName, recipientData))
			return
		}
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	p, err := plugin.New(pluginName)
	if err != nil {
		log.Fatal(err)
	}
	p.HandleRecipient(func(data []byte) (age.Recipient, error) { return newRecipient(data) })
	p.HandleIdentity(func(data []byte) (age.Identity, error) { return newIdentity(data) })
	os.Exit(p.Main())
}
