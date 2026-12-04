package main

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/rot256/age-plugin-sym/sym"
)

func TestReadPassphraseFile(t *testing.T) {
	long := strings.Repeat("a", sym.MinPassphraseLen)

	usePassphrase(t, long)
	if p, err := readPassphrase(); err != nil || !opens(t, p, long) {
		t.Errorf("no trailing newline: %v", err)
	}
	usePassphrase(t, long+"\n")
	if p, err := readPassphrase(); err != nil || !opens(t, p, long) {
		t.Errorf("one trailing newline: %v", err)
	}
	usePassphrase(t, strings.Repeat("a", sym.MaxPassphraseLen+1)+"\n")
	if _, err := readPassphrase(); err == nil {
		t.Error("oversized file accepted")
	}
	usePassphrase(t, strings.Repeat("a", 10*sym.MaxPassphraseLen))
	if _, err := readPassphrase(); err == nil {
		t.Error("much larger file accepted")
	}
	usePassphrase(t, long+"\n"+long)
	if _, err := readPassphrase(); err == nil {
		t.Error("two lines accepted")
	}
	t.Setenv(passphraseFileEnv, filepath.Join(t.TempDir(), "missing"))
	if _, err := readPassphrase(); err == nil {
		t.Error("missing file accepted")
	}
}

// A pipe delivers the passphrase in pieces: all of it must be read, not the
// first piece (which is already long enough to pass the length check).
func TestReadPassphraseShortReads(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fifo")
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Skip("no fifo:", err)
	}
	t.Setenv(passphraseFileEnv, path)
	want := testPassphrase + "-and-a-longer-tail"
	done := make(chan error, 1)
	go func() {
		f, err := os.OpenFile(path, os.O_WRONLY, 0)
		if err != nil {
			done <- err
			return
		}
		defer f.Close()
		half := sym.MinPassphraseLen + 1
		if _, err := f.WriteString(want[:half]); err != nil {
			done <- err
			return
		}
		time.Sleep(50 * time.Millisecond)
		_, err = f.WriteString(want[half:] + "\n")
		done <- err
	}()
	p, err := readPassphrase()
	if werr := <-done; werr != nil {
		t.Fatal(werr)
	}
	if err != nil || !opens(t, p, want) {
		t.Fatalf("short reads: %v", err)
	}
}

func TestPassphraseSourceChoice(t *testing.T) {
	usePassphrase(t, testPassphrase)
	t.Setenv(keychainServiceEnv, "age-plugin-sym-test-both")
	if _, err := readPassphrase(); err == nil {
		t.Error("both sources set: accepted")
	}
	t.Setenv(keychainServiceEnv, "")
	t.Setenv(passphraseFileEnv, "")
	if _, err := readPassphrase(); err == nil {
		t.Error("no source set: accepted")
	}
}
