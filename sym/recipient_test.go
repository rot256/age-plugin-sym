package sym

import (
	"bytes"
	"errors"
	"testing"
)

func mustRecipientData(t *testing.T, passphrase string) []byte {
	t.Helper()
	data, err := NewRecipientData(mustPassphrase(t, passphrase))
	if err != nil {
		t.Fatal(err)
	}
	if len(data) != recipientV2Len || data[0] != recipientV2 {
		t.Fatalf("recipient data %x", data)
	}
	return data
}

// passphraseSource returns a source for NewRecipientFunc that hands out
// passphrase and counts its calls.
func passphraseSource(t *testing.T, passphrase string, calls *int) func() (*Passphrase, error) {
	return func() (*Passphrase, error) {
		*calls++
		return mustPassphrase(t, passphrase), nil
	}
}

func TestRecipientDataCheck(t *testing.T) {
	for name, pass := range map[string]string{"test": testPassphrase, "empty": ""} {
		data := mustRecipientData(t, pass)
		if err := CheckRecipientData(data, mustPassphrase(t, pass)); err != nil {
			t.Errorf("%s: right passphrase: %v", name, err)
		}
		if err := CheckRecipientData(data, mustPassphrase(t, pass+"x")); !errors.Is(err, ErrWrongPassphrase) {
			t.Errorf("%s: wrong passphrase: got %v, want ErrWrongPassphrase", name, err)
		}
	}
	// version 1 names no passphrase
	if err := CheckRecipientData([]byte(RecipientData), mustPassphrase(t, otherPassphrase)); err != nil {
		t.Errorf("version 1: %v", err)
	}
	// a fresh salt every time: two recipients for one passphrase differ
	if a, b := mustRecipientData(t, testPassphrase), mustRecipientData(t, testPassphrase); bytes.Equal(a, b) {
		t.Error("two recipients share a salt")
	}
	if _, err := NewRecipientData(&Passphrase{}); !errors.Is(err, errNoPassphrase) {
		t.Errorf("zero passphrase: got %v", err)
	}
}

func TestRecipientDataMalformed(t *testing.T) {
	good := mustRecipientData(t, testPassphrase)
	withVersion := func(v byte) []byte { b := bytes.Clone(good); b[0] = v; return b }
	for name, data := range map[string][]byte{
		"empty":                 nil,
		"version 0":             {0},
		"version 2 alone":       {recipientV2},
		"version 1 with a tail": append([]byte(RecipientData), good[1:]...),
		"version 2 short":       good[:len(good)-1],
		"version 2 long":        append(bytes.Clone(good), 0),
		"version 3":             withVersion(3),
	} {
		if err := CheckRecipientData(data, mustPassphrase(t, testPassphrase)); !errors.Is(err, errUnsupportedRecipient) {
			t.Errorf("%s: CheckRecipientData: got %v", name, err)
		}
		calls := 0
		if _, err := NewRecipientFunc(data, passphraseSource(t, testPassphrase, &calls)); !errors.Is(err, errUnsupportedRecipient) {
			t.Errorf("%s: NewRecipientFunc: got %v", name, err)
		}
		if calls != 0 {
			t.Errorf("%s: passphrase read for malformed data", name)
		}
	}
}

// A version 2 recipient wraps under its own passphrase only; the stanza is
// an ordinary version 1 stanza.
func TestRecipientFuncV2(t *testing.T) {
	data := mustRecipientData(t, testPassphrase)
	calls := 0
	r, err := NewRecipientFunc(data, passphraseSource(t, testPassphrase, &calls))
	if err != nil {
		t.Fatal(err)
	}
	stanzas, labels, err := r.WrapWithLabels(testFileKey)
	if err != nil {
		t.Fatal(err)
	}
	if len(stanzas) != 1 || len(labels) != 1 || labels[0] != postQuantumLabel {
		t.Fatalf("got %d stanzas, labels %q", len(stanzas), labels)
	}
	if s := stanzas[0]; s.Type != StanzaType || len(s.Args) != 0 || len(s.Body) != bodyLen || s.Body[0] != version1.id {
		t.Fatalf("not a version 1 stanza: type %q args %q body %d bytes", s.Type, s.Args, len(s.Body))
	}
	if got, err := unwrapWith(t, testPassphrase, stanzas...); err != nil || !bytes.Equal(got, testFileKey) {
		t.Fatalf("unwrap: %v", err)
	}
	if calls != 1 {
		t.Fatalf("passphrase source called %d times, want 1", calls)
	}

	wrong, err := NewRecipientFunc(data, passphraseSource(t, otherPassphrase, &calls))
	if err != nil {
		t.Fatal(err)
	}
	if stanzas, err := wrong.Wrap(testFileKey); !errors.Is(err, ErrWrongPassphrase) || stanzas != nil {
		t.Fatalf("wrong passphrase: got %d stanzas, %v; want ErrWrongPassphrase", len(stanzas), err)
	}
}

// A version 1 recipient wraps under whatever passphrase the source gives.
func TestRecipientFuncV1(t *testing.T) {
	for _, pass := range []string{testPassphrase, otherPassphrase} {
		calls := 0
		r, err := NewRecipientFunc([]byte(RecipientData), passphraseSource(t, pass, &calls))
		if err != nil {
			t.Fatal(err)
		}
		stanzas, err := r.Wrap(testFileKey)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := unwrapWith(t, pass, stanzas...); err != nil || !bytes.Equal(got, testFileKey) {
			t.Fatalf("unwrap: %v", err)
		}
	}
}

// The passphrase from the source is wiped after the wrap, also when it is
// refused, and a bad file key is refused before the source is called.
func TestRecipientFuncWipes(t *testing.T) {
	data := mustRecipientData(t, testPassphrase)
	for _, pass := range []string{testPassphrase, otherPassphrase} {
		var got *Passphrase
		r, err := NewRecipientFunc(data, func() (*Passphrase, error) {
			got = mustPassphrase(t, pass)
			return got, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		_, _ = r.Wrap(testFileKey)
		if _, err := got.secret(); err == nil {
			t.Fatalf("%s: passphrase not wiped after the wrap", pass)
		}
	}
	r, err := NewRecipientFunc(data, func() (*Passphrase, error) {
		t.Error("passphrase read for a bad file key")
		return nil, errors.New("passphrase read")
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Wrap(testFileKey[1:]); err == nil {
		t.Fatal("15-byte file key accepted")
	}
}
