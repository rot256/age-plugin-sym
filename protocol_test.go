package main

import (
	"bytes"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"filippo.io/age"
	"filippo.io/age/plugin"
	"github.com/rot256/age-plugin-sym/sym"
)

// The built binary, driven by age's own plugin client: recipient-v1 and
// identity-v1 state machines, labels and error mapping end to end.
func TestPluginProtocol(t *testing.T) {
	bin := t.TempDir()
	build := exec.Command("go", "build", "-o", filepath.Join(bin, "age-plugin-"+sym.PluginName), ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	ui := &plugin.ClientUI{
		DisplayMessage: func(name, message string) error { t.Log(name, message); return nil },
	}
	r, err := plugin.NewRecipient(plugin.EncodeRecipient(sym.PluginName, []byte(sym.RecipientData)), ui)
	if err != nil {
		t.Fatal(err)
	}
	id, err := plugin.NewIdentity(plugin.EncodeIdentity(sym.PluginName, []byte(sym.RecipientData)), ui)
	if err != nil {
		t.Fatal(err)
	}
	plaintext := []byte("a sops data key share")

	usePassphrase(t, testPassphrase+"\n")
	var ct bytes.Buffer
	w, err := age.Encrypt(&ct, r)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(plaintext); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	dec, err := age.Decrypt(bytes.NewReader(ct.Bytes()), id)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := io.ReadAll(dec); err != nil || !bytes.Equal(got, plaintext) {
		t.Fatalf("round trip through the plugin: %v", err)
	}

	usePassphrase(t, otherPassphrase+"\n")
	if _, err := age.Decrypt(bytes.NewReader(ct.Bytes()), id); err == nil {
		t.Fatal("decrypted with the wrong passphrase")
	}

	// the postquantum label: age refuses to mix it with a classical recipient
	x, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	usePassphrase(t, testPassphrase+"\n")
	if _, err := age.Encrypt(io.Discard, r, x.Recipient()); err == nil {
		t.Fatal("mixed with an X25519 recipient")
	}
}
