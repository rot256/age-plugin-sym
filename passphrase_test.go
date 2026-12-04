package main

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestReadPassphraseFile(t *testing.T) {
	for name, tc := range map[string]struct{ file, want string }{
		"no newline":       {"secret", "secret"},
		"one newline":      {"secret\n", "secret"},
		"two newlines":     {"secret\n\n", "secret\n"},
		"inner newline":    {"two\nlines\n", "two\nlines"},
		"empty":            {"", ""},
		"just a newline":   {"\n", ""},
		"larger than 64KB": {strings.Repeat("a", 1<<17) + "\n", strings.Repeat("a", 1<<17)},
	} {
		usePassphrase(t, tc.file)
		if p, err := readPassphrase(); err != nil || !opens(t, p, tc.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	usePassphraseFile(t, filepath.Join(t.TempDir(), "missing"))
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
	usePassphraseFile(t, path)
	want := testPassphrase + "-and-a-longer-tail"
	done := make(chan error, 1)
	go func() {
		f, err := os.OpenFile(path, os.O_WRONLY, 0)
		if err != nil {
			done <- err
			return
		}
		defer f.Close()
		half := len(want) / 2
		if _, err := f.WriteString(want[:half]); err != nil {
			done <- err
			return
		}
		time.Sleep(50 * time.Millisecond)
		_, err = f.WriteString(want[half:] + "\n")
		done <- err
	}()
	p, err := readPassphrase()
	if err != nil {
		// before waiting for the writer, which blocks until the FIFO is
		// opened for reading (the test binary exits anyway)
		t.Fatalf("short reads: %v", err)
	}
	if werr := <-done; werr != nil {
		t.Fatal(werr)
	}
	if !opens(t, p, want) {
		t.Fatal("short reads: not the whole passphrase")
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

// A relative path is refused: age runs plugins in a temporary directory,
// where it would resolve to another file.
func TestPassphraseFileRelative(t *testing.T) {
	usePassphrase(t, testPassphrase)
	for _, rel := range []string{"passphrase", "./passphrase", "../passphrase", "dir/passphrase"} {
		t.Setenv(passphraseFileEnv, rel)
		if _, err := readPassphrase(); err == nil || !strings.Contains(err.Error(), "absolute path") {
			t.Errorf("%q: got %v, want an absolute path error", rel, err)
		}
	}
}
