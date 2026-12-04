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

// The plugin binary opens the golden files in sym/testdata/v1, which pin what
// earlier releases wrote.
func TestPluginGoldenFiles(t *testing.T) {
	bin := t.TempDir()
	build := exec.Command("go", "build", "-o", filepath.Join(bin, "age-plugin-"+sym.PluginName), ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	ui := &plugin.ClientUI{
		DisplayMessage: func(name, message string) error { t.Log(name, message); return nil },
	}
	id, err := plugin.NewIdentity(plugin.EncodeIdentity(sym.PluginName, []byte(sym.RecipientData)), ui)
	if err != nil {
		t.Fatal(err)
	}
	files, err := filepath.Glob(filepath.Join("sym", "testdata", "v1", "*.age"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no golden files: %v", err)
	}
	for _, path := range files {
		base := path[:len(path)-len(".age")]
		passphrase, err := os.ReadFile(base + ".passphrase")
		if err != nil {
			t.Fatal(err)
		}
		want, err := os.ReadFile(base + ".txt")
		if err != nil {
			t.Fatal(err)
		}
		file, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		// the plugin strips one trailing newline from the passphrase file
		usePassphrase(t, string(passphrase)+"\n")
		dec, err := age.Decrypt(bytes.NewReader(file), id)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		if got, err := io.ReadAll(dec); err != nil || !bytes.Equal(got, want) {
			t.Fatalf("%s: does not decrypt to its .txt: %v", path, err)
		}
	}
}
