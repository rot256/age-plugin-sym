package sym_test

import (
	"bytes"
	"fmt"
	"io"
	"log"

	"filippo.io/age"
	"github.com/rot256/age-plugin-sym/sym"
)

func Example() {
	p, err := sym.NewPassphrase([]byte("example only: use 32 random bytes in base64"))
	if err != nil {
		log.Fatal(err)
	}
	defer p.Wipe()

	var file bytes.Buffer
	w, err := age.Encrypt(&file, sym.NewRecipient(p))
	if err != nil {
		log.Fatal(err)
	}
	if _, err := io.WriteString(w, "a sops data key"); err != nil {
		log.Fatal(err)
	}
	if err := w.Close(); err != nil {
		log.Fatal(err)
	}

	r, err := age.Decrypt(&file, sym.NewIdentity(p))
	if err != nil {
		log.Fatal(err)
	}
	out, err := io.ReadAll(r)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(string(out))
	// Output: a sops data key
}
