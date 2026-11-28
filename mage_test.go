package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"filippo.io/age"
	"filippo.io/age/armor"
)

const testPassphrase = "unit test passphrase"

func TestDoAllEncryptsFiles(t *testing.T) {
	for _, tt := range []struct {
		name string
		keep bool
	}{
		{name: "remove original"},
		{name: "keep original", keep: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "plain")
			plaintext := []byte("line one\nline two\x00\xff\n")
			writeTestFile(t, path, plaintext)

			if failed := doAll([]string{path}, false, false, tt.keep, testPrompt(t, false)); len(failed) != 0 {
				t.Fatalf("failed to encrypt %v", failed)
			}

			ciphertext := bytes.NewReader(readTestFile(t, path+".age"))
			identity, err := age.NewScryptIdentity(testPassphrase)
			if err != nil {
				t.Fatal(err)
			}

			reader, err := age.Decrypt(ciphertext, identity)
			if err != nil {
				t.Fatal(err)
			}

			decrypted, err := io.ReadAll(reader)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(decrypted, plaintext) {
				t.Errorf("decrypted contents = %q, want %q", decrypted, plaintext)
			}

			if tt.keep {
				if got := readTestFile(t, path); !bytes.Equal(got, plaintext) {
					t.Errorf("original file = %q, want %q", got, plaintext)
				}
			} else {
				assertFileAbsent(t, path)
			}
		})
	}
}

func TestDoAllDecryptsFiles(t *testing.T) {
	for _, tt := range []struct {
		name    string
		armored bool
		keep    bool
	}{
		{name: "binary, remove ciphertext"},
		{name: "armored, keep ciphertext", armored: true, keep: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "encrypted.age")
			plaintext := []byte("line one\nline two\x00\xff\n")
			ciphertext := encryptFixture(t, plaintext, tt.armored)
			writeTestFile(t, path, ciphertext)

			if failed := doAll([]string{path}, true, false, tt.keep, testPrompt(t, true)); len(failed) != 0 {
				t.Fatalf("failed to decrypt %v", failed)
			}

			if got := readTestFile(t, strings.TrimSuffix(path, ".age")); !bytes.Equal(got, plaintext) {
				t.Errorf("plaintext file = %q, want %q", got, plaintext)
			}

			if tt.keep {
				if got := readTestFile(t, path); !bytes.Equal(got, ciphertext) {
					t.Error("original ciphertext changed")
				}
			} else {
				assertFileAbsent(t, path)
			}
		})
	}
}

func TestDoAllTestModeReportsInvalidFiles(t *testing.T) {
	dir := t.TempDir()
	malformed := filepath.Join(dir, "malformed.age")
	valid := filepath.Join(dir, "valid.age")
	corrupt := filepath.Join(dir, "corrupt.age")

	ciphertext := encryptFixture(t, bytes.Repeat([]byte("plaintext"), 8192), false)
	writeTestFile(t, malformed, []byte("invalid age header"))
	writeTestFile(t, valid, ciphertext)

	ciphertext[len(ciphertext)-1] ^= 1
	writeTestFile(t, corrupt, ciphertext)

	files := []string{malformed, valid, corrupt}
	want := []string{malformed, corrupt}

	if got := doAll(files, true, true, false, testPrompt(t, true)); !reflect.DeepEqual(got, want) {
		t.Errorf("failed files = %v, want %v", got, want)
	}

	for _, path := range files {
		assertFileAbsent(t, strings.TrimSuffix(path, ".age"))

		if _, err := os.Stat(path); err != nil {
			t.Errorf("test mode removed input %s or made it inaccessible: %v", path, err)
		}
	}
}

func TestDoAllRejectsWrongPassphrase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "encrypted.age")
	ciphertext := encryptFixture(t, []byte("plaintext"), false)
	writeTestFile(t, path, ciphertext)

	files := []string{path}
	got := doAll(files, true, true, false, func(bool) (string, error) { return "wrong passphrase", nil })
	if !reflect.DeepEqual(got, files) {
		t.Errorf("failed files = %v, want %v", got, files)
	}

	assertFileAbsent(t, strings.TrimSuffix(path, ".age"))

	if got := readTestFile(t, path); !bytes.Equal(got, ciphertext) {
		t.Error("ciphertext changed after authentication failure")
	}
}

func TestDoAllPassphraseFailure(t *testing.T) {
	for _, tt := range []struct {
		name    string
		decrypt bool
		err     error
	}{
		{name: "prompt error", err: errors.New("terminal unavailable")},
		{name: "empty encryption passphrase"},
		{name: "empty decryption passphrase", decrypt: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "plain")
			input, output := path, path+".age"

			contents := []byte("plaintext")
			if tt.decrypt {
				input, output = output, input
				contents = encryptFixture(t, contents, false)
			}
			writeTestFile(t, input, contents)

			files := []string{input}
			got := doAll(files, tt.decrypt, false, false, func(bool) (string, error) { return "", tt.err })
			if !reflect.DeepEqual(got, files) {
				t.Errorf("failed files = %v, want %v", got, files)
			}

			assertFileAbsent(t, output)

			if got := readTestFile(t, input); !bytes.Equal(got, contents) {
				t.Error("input changed after passphrase failure")
			}
		})
	}
}

func testPrompt(t *testing.T, wantDecrypt bool) func(bool) (string, error) {
	t.Helper()

	return func(decrypt bool) (string, error) {
		t.Helper()

		if decrypt != wantDecrypt {
			t.Fatalf("prompt called with decrypt = %t, want %t", decrypt, wantDecrypt)
		}
		return testPassphrase, nil
	}
}

func encryptFixture(t *testing.T, plaintext []byte, armored bool) []byte {
	t.Helper()

	recipient, err := age.NewScryptRecipient(testPassphrase)
	if err != nil {
		t.Fatal(err)
	}
	recipient.SetWorkFactor(4)

	var ciphertext bytes.Buffer
	var out io.Writer = &ciphertext
	if armored {
		out = armor.NewWriter(out)
	}

	writer, err := age.Encrypt(out, recipient)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := writer.Write(plaintext); err != nil {
		t.Fatal(err)
	}

	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}

	if armored {
		if err := out.(io.Closer).Close(); err != nil {
			t.Fatal(err)
		}
	}

	return ciphertext.Bytes()
}

func writeTestFile(t *testing.T, path string, contents []byte) {
	t.Helper()

	if err := os.WriteFile(path, contents, 0600); err != nil {
		t.Fatal(err)
	}
}

func readTestFile(t *testing.T, path string) []byte {
	t.Helper()

	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return contents
}

func assertFileAbsent(t *testing.T, path string) {
	t.Helper()

	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("stat %s = %v, want file absent", path, err)
	}
}
