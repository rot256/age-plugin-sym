package main

import (
	"bytes"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"
	"filippo.io/age/plugin"
	"github.com/rot256/age-plugin-sym/sym"
)

// buildPlugin builds the binary into a temporary directory on PATH, where
// age's plugin client looks for it, and returns its path.
func buildPlugin(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	bin := filepath.Join(dir, "age-plugin-"+sym.PluginName)
	build := exec.Command("go", "build", "-o", bin, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return bin
}

// The built binary, driven by age's own plugin client: recipient-v1 and
// identity-v1 state machines, labels and error mapping end to end.
func TestPluginProtocol(t *testing.T) {
	buildPlugin(t)
	ui := &plugin.ClientUI{
		DisplayMessage: func(name, message string) error { t.Log(name, message); return nil },
	}
	data, err := sym.NewRecipientData(sym.NewPassphrase([]byte(testPassphrase)))
	if err != nil {
		t.Fatal(err)
	}
	r, err := plugin.NewRecipient(plugin.EncodeRecipient(sym.PluginName, data), ui)
	if err != nil {
		t.Fatal(err)
	}
	id, err := plugin.NewIdentity(plugin.EncodeIdentity(sym.PluginName, []byte(sym.IdentityData)), ui)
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
	buildPlugin(t)
	ui := &plugin.ClientUI{
		DisplayMessage: func(name, message string) error { t.Log(name, message); return nil },
	}
	id, err := plugin.NewIdentity(plugin.EncodeIdentity(sym.PluginName, []byte(sym.IdentityData)), ui)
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

// The recipient command prints a version 2 recipient for the configured
// passphrase; through age's plugin client, only that passphrase wraps to it.
func TestPluginRecipientV2Protocol(t *testing.T) {
	bin := buildPlugin(t)
	printRecipient := func() string {
		t.Helper()
		out, err := exec.Command(bin, "recipient").Output()
		if err != nil {
			t.Fatalf("age-plugin-sym recipient: %v", err)
		}
		return strings.TrimSuffix(string(out), "\n")
	}
	ui := &plugin.ClientUI{
		DisplayMessage: func(name, message string) error { t.Log(name, message); return nil },
	}
	encrypt := func(recipient string) ([]byte, error) {
		t.Helper()
		r, err := plugin.NewRecipient(recipient, ui)
		if err != nil {
			t.Fatal(err)
		}
		var ct bytes.Buffer
		w, err := age.Encrypt(&ct, r)
		if err != nil {
			return nil, err
		}
		if _, err := io.WriteString(w, "a sops data key share"); err != nil {
			return nil, err
		}
		return ct.Bytes(), w.Close()
	}

	usePassphrase(t, testPassphrase+"\n")
	recipient := printRecipient()
	if !strings.HasPrefix(recipient, "age1sym1") || recipient == plugin.EncodeRecipient(sym.PluginName, []byte(sym.IdentityData)) {
		t.Fatalf("recipient %q", recipient)
	}
	if again := printRecipient(); again == recipient {
		t.Fatal("two recipients for one passphrase are the same: no fresh salt")
	}
	ct, err := encrypt(recipient)
	if err != nil {
		t.Fatalf("right passphrase: %v", err)
	}
	id, err := plugin.NewIdentity(plugin.EncodeIdentity(sym.PluginName, []byte(sym.IdentityData)), ui)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := age.Decrypt(bytes.NewReader(ct), id); err != nil {
		t.Fatalf("decrypt: %v", err)
	}

	usePassphrase(t, otherPassphrase+"\n")
	if _, err := encrypt(recipient); err == nil || !strings.Contains(err.Error(), "does not match the recipient") {
		t.Fatalf("wrong passphrase: got %v, want a mismatch error", err)
	}

	t.Setenv(passphraseFileEnv, "")
	if out, err := exec.Command(bin, "recipient").Output(); err == nil {
		t.Fatalf("recipient without a passphrase source: %q", out)
	}
}

// With AGEDEBUG=plugin, age's client prints the protocol, so the plugin
// refuses to run rather than send a file key.
func TestPluginRefusesAgeDebug(t *testing.T) {
	bin := buildPlugin(t)
	usePassphrase(t, testPassphrase+"\n")
	cmd := exec.Command(bin, "--age-plugin=identity-v1")
	cmd.Env = append(os.Environ(), "AGEDEBUG=plugin")
	cmd.Stdin = strings.NewReader("")
	out, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "AGEDEBUG=plugin") {
		t.Fatalf("got %v, %q; want a refusal", err, out)
	}
}
