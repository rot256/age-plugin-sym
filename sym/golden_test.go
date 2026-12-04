package sym

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"
	"filippo.io/age/plugin"
)

// -golden-create writes golden files that do not exist yet. It never
// overwrites one: the files pin what earlier releases wrote, so changing an
// existing file would hide exactly the incompatibility they are there to
// catch.
var goldenCreate = flag.Bool("golden-create", false, "write missing golden files under testdata/")

const goldenDir = "testdata/v1"

// goldenCase is one age file encrypted to a sym recipient: name.age, its
// passphrase (name.passphrase, the exact bytes, no trailing newline) and
// its plaintext (name.txt).
type goldenCase struct {
	name       string
	passphrase string
	plaintext  string
}

var goldenCases = []goldenCase{
	{"basic", testPassphrase, "a sops data key share\n"},
	{"empty-passphrase", "", "the empty passphrase is a passphrase\n"},
	{"newline-passphrase", "two\nlines\r\n", "passphrases are bytes, not lines\n"},
	{"empty-plaintext", testPassphrase, ""},
}

// knownAnswer is testdata/v1/known-answer.json: one wrap with every input
// fixed, for other implementations to check against.
type knownAnswer struct {
	Passphrase string `json:"passphrase"`
	FileKey    string `json:"file_key_hex"`
	Salt       string `json:"salt_hex"`
	KEK        string `json:"kek_hex"`
	StanzaType string `json:"stanza_type"`
	Body       string `json:"body_hex"`
}

func TestGoldenFiles(t *testing.T) {
	for _, c := range goldenCases {
		t.Run(c.name, func(t *testing.T) {
			path := filepath.Join(goldenDir, c.name+".age")
			if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
				if !*goldenCreate {
					t.Fatalf("%s missing; run go test -run TestGoldenFiles -golden-create once", path)
				}
				writeGolden(t, c)
			}
			if got := readFile(t, filepath.Join(goldenDir, c.name+".passphrase")); got != c.passphrase {
				t.Fatalf("%s.passphrase is %q, the test expects %q", c.name, got, c.passphrase)
			}
			if got := readFile(t, filepath.Join(goldenDir, c.name+".txt")); got != c.plaintext {
				t.Fatalf("%s.txt is %q, the test expects %q", c.name, got, c.plaintext)
			}
			file := readFile(t, path)
			if got, err := decryptGolden(file, c.passphrase); err != nil || got != c.plaintext {
				t.Fatalf("does not decrypt to %s.txt: %v", c.name, err)
			}
			if _, err := decryptGolden(file, c.passphrase+"x"); !errors.Is(err, age.ErrIncorrectIdentity) {
				t.Fatalf("another passphrase: got %v, want age.ErrIncorrectIdentity", err)
			}
		})
	}
}

func TestGoldenKnownAnswer(t *testing.T) {
	path := filepath.Join(goldenDir, "known-answer.json")
	var s salt
	for i := range s {
		s[i] = byte(i)
	}
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		if !*goldenCreate {
			t.Fatalf("%s missing; run go test -run TestGoldenKnownAnswer -golden-create once", path)
		}
		stanza, err := wrapWithSalt(version1, []byte(testPassphrase), testFileKey, s)
		if err != nil {
			t.Fatal(err)
		}
		kek := version1.kek([]byte(testPassphrase), s)
		b, err := json.MarshalIndent(knownAnswer{
			Passphrase: testPassphrase,
			FileKey:    hex.EncodeToString(testFileKey),
			Salt:       hex.EncodeToString(s[:]),
			KEK:        hex.EncodeToString(kek),
			StanzaType: stanza.Type,
			Body:       hex.EncodeToString(stanza.Body),
		}, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		writeFile(t, path, string(b)+"\n")
	}

	var ka knownAnswer
	if err := json.Unmarshal([]byte(readFile(t, path)), &ka); err != nil {
		t.Fatal(err)
	}
	fileKey, salt, body := mustHex(t, ka.FileKey), mustHex(t, ka.Salt), mustHex(t, ka.Body)
	if len(salt) != len(s) {
		t.Fatalf("salt is %d bytes", len(salt))
	}
	copy(s[:], salt)
	if got := hex.EncodeToString(version1.kek([]byte(ka.Passphrase), s)); got != ka.KEK {
		t.Fatalf("kek changed:\n got %s\nwant %s", got, ka.KEK)
	}
	stanza, err := wrapWithSalt(version1, []byte(ka.Passphrase), fileKey, s)
	if err != nil {
		t.Fatal(err)
	}
	if stanza.Type != ka.StanzaType || !bytes.Equal(stanza.Body, body) {
		t.Fatalf("stanza changed:\n got %s %x\nwant %s %s", stanza.Type, stanza.Body, ka.StanzaType, ka.Body)
	}
	if !strings.HasSuffix(ka.Body, knownAnswerSealedV1) {
		t.Fatal("known-answer.json and TestKnownAnswerV1 disagree")
	}
}

// recipientV2Answer is testdata/recipient-v2.json: version 2 recipient data
// with every input fixed, for other implementations to check against.
type recipientV2Answer struct {
	Passphrase    string `json:"passphrase"`
	Salt          string `json:"salt_hex"`
	Argon2i       string `json:"argon2i_hex"`
	Check         string `json:"check_hex"`
	RecipientData string `json:"recipient_data_hex"`
	Recipient     string `json:"recipient"`
}

func TestGoldenRecipientV2(t *testing.T) {
	path := filepath.Join("testdata", "recipient-v2.json")
	var s salt
	for i := range s {
		s[i] = 0x80 + byte(i)
	}
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		if !*goldenCreate {
			t.Fatalf("%s missing; run go test -run TestGoldenRecipientV2 -golden-create once", path)
		}
		data := recipientDataWithSalt([]byte(testPassphrase), s)
		b, err := json.MarshalIndent(recipientV2Answer{
			Passphrase:    testPassphrase,
			Salt:          hex.EncodeToString(s[:]),
			Argon2i:       hex.EncodeToString(version1.kek([]byte(testPassphrase), s)),
			Check:         hex.EncodeToString(data[1+saltLen:]),
			RecipientData: hex.EncodeToString(data),
			Recipient:     plugin.EncodeRecipient(PluginName, data),
		}, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		writeFile(t, path, string(b)+"\n")
	}

	var ka recipientV2Answer
	if err := json.Unmarshal([]byte(readFile(t, path)), &ka); err != nil {
		t.Fatal(err)
	}
	salt, data := mustHex(t, ka.Salt), mustHex(t, ka.RecipientData)
	if len(salt) != len(s) {
		t.Fatalf("salt is %d bytes", len(salt))
	}
	copy(s[:], salt)
	if got := hex.EncodeToString(version1.kek([]byte(ka.Passphrase), s)); got != ka.Argon2i {
		t.Fatalf("Argon2i output changed:\n got %s\nwant %s", got, ka.Argon2i)
	}
	check := passphraseCheck([]byte(ka.Passphrase), s)
	if got := hex.EncodeToString(check[:]); got != ka.Check {
		t.Fatalf("check changed:\n got %s\nwant %s", got, ka.Check)
	}
	if got := recipientDataWithSalt([]byte(ka.Passphrase), s); !bytes.Equal(got, data) {
		t.Fatalf("recipient data changed:\n got %x\nwant %s", got, ka.RecipientData)
	}
	if got := plugin.EncodeRecipient(PluginName, data); got != ka.Recipient {
		t.Fatalf("recipient string changed:\n got %s\nwant %s", got, ka.Recipient)
	}
	if err := CheckRecipientData(data, NewPassphrase([]byte(ka.Passphrase))); err != nil {
		t.Fatalf("right passphrase: %v", err)
	}
	if err := CheckRecipientData(data, NewPassphrase([]byte(ka.Passphrase+"x"))); !errors.Is(err, ErrWrongPassphrase) {
		t.Fatalf("wrong passphrase: got %v, want ErrWrongPassphrase", err)
	}
}

func writeGolden(t *testing.T, c goldenCase) {
	t.Helper()
	var buf bytes.Buffer
	w, err := age.Encrypt(&buf, NewRecipient(NewPassphrase([]byte(c.passphrase))))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(w, c.plaintext); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(goldenDir, c.name+".passphrase"), c.passphrase)
	writeFile(t, filepath.Join(goldenDir, c.name+".txt"), c.plaintext)
	writeFile(t, filepath.Join(goldenDir, c.name+".age"), buf.String())
}

func decryptGolden(file, passphrase string) (string, error) {
	r, err := age.Decrypt(strings.NewReader(file), NewIdentity(NewPassphrase([]byte(passphrase))))
	if err != nil {
		return "", err
	}
	out, err := io.ReadAll(r)
	return string(out), err
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func writeFile(t *testing.T, path, contents string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(contents), 0o644); err != nil {
		t.Fatal(err)
	}
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
