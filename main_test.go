package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	flag "github.com/spf13/pflag"
)

func TestRunValidatesArguments(t *testing.T) {
	for _, tt := range []struct {
		name   string
		args   []string
		status int
		stdout string
		stderr string
	}{
		{name: "version", args: []string{"--version"}, stdout: Version + "\n"},
		{name: "missing files", status: 1, stderr: "No file specified\n"},
		{name: "trailing slash", args: []string{"dir/"}, status: 1, stderr: "Invalid file: dir/\n"},
		{name: "empty encrypted filename", args: []string{"dir/.age"}, status: 1, stderr: "Invalid file: dir/.age\n"},
		{name: "encrypt then decrypt", args: []string{"plain", "encrypted.age"}, status: 1, stderr: "Cannot mix encryption and decryption\n"},
		{name: "decrypt then encrypt", args: []string{"encrypted.age", "plain"}, status: 1, stderr: "Cannot mix encryption and decryption\n"},
		{name: "test encryption", args: []string{"plain", "--test"}, status: 1, stderr: "Cannot test encryption\n"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			status, stdout, stderr := runCLI(t, tt.args, func(bool) (string, error) {
				t.Fatal("unexpected passphrase prompt")
				return "", nil
			})
			if status != tt.status || stdout != tt.stdout || stderr != tt.stderr {
				t.Errorf("got (%d, %q, %q), want (%d, %q, %q)", status, stdout, stderr, tt.status, tt.stdout, tt.stderr)
			}
		})
	}
}

func TestRunRetriesOnlyFailedFiles(t *testing.T) {
	dir := t.TempDir()
	first := filepath.Join(dir, "first.age")
	second := filepath.Join(dir, "second.age")
	ciphertext := encryptFixture(t, []byte("plaintext"), false)
	writeTestFile(t, first, ciphertext)
	writeTestFile(t, strings.TrimSuffix(first, ".age"), []byte("existing file"))

	prompts := 0
	status, stdout, stderr := runCLI(t, []string{"--test", first, second}, func(decrypt bool) (string, error) {
		if !decrypt {
			t.Fatal("expected a decryption prompt")
		}

		prompts++
		switch prompts {
		case 1:
		case 2:
			writeTestFile(t, second, ciphertext)
		default:
			t.Fatal("unexpected retry after both files became available")
		}

		return testPassphrase, nil
	})

	wantStderr := "Decrypted " + first + "\nFailed to process some files, retrying\n\nDecrypted " + second + "\n"
	if status != 0 || prompts != 2 || !strings.Contains(stdout, "Failed to open:") || stderr != wantStderr {
		t.Errorf("status = %d, prompts = %d, stdout = %q, stderr = %q, want status 0, two prompts, open failure and stderr %q", status, prompts, stdout, stderr, wantStderr)
	}

	for _, path := range []string{first, second} {
		if got := readTestFile(t, path); !bytes.Equal(got, ciphertext) {
			t.Errorf("test mode changed ciphertext in %s", path)
		}
	}

	if got := string(readTestFile(t, strings.TrimSuffix(first, ".age"))); got != "existing file" {
		t.Errorf("test mode changed existing file to %q", got)
	}

	assertFileAbsent(t, strings.TrimSuffix(second, ".age"))
}

func runCLI(t *testing.T, args []string, prompt func(bool) (string, error)) (int, string, string) {
	t.Helper()

	oldArgs, oldFlagSet := os.Args, flag.CommandLine
	oldStdout, oldStderr := os.Stdout, os.Stderr
	defer func() {
		os.Args, flag.CommandLine = oldArgs, oldFlagSet
		os.Stdout, os.Stderr = oldStdout, oldStderr
	}()

	dir := t.TempDir()
	stdout, err := os.Create(filepath.Join(dir, "stdout"))
	if err != nil {
		t.Fatal(err)
	}
	defer stdout.Close()

	stderr, err := os.Create(filepath.Join(dir, "stderr"))
	if err != nil {
		t.Fatal(err)
	}
	defer stderr.Close()

	os.Args = append([]string{"mage"}, args...)
	flag.CommandLine = flag.NewFlagSet("mage", flag.PanicOnError)
	os.Stdout, os.Stderr = stdout, stderr

	status := run(prompt)
	return status, string(readTestFile(t, stdout.Name())), string(readTestFile(t, stderr.Name()))
}
