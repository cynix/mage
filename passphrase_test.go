package main

import (
	"errors"
	"strings"
	"testing"
)

func TestPromptPassphrase(t *testing.T) {
	const (
		decryptPrompt = "Enter passphrase:"
		encryptPrompt = "Enter passphrase (leave empty to autogenerate a secure one):"
		confirmPrompt = "Confirm passphrase:"
		fixedWord     = "abandon"
	)
	generated := strings.Repeat(fixedWord+"-", 9) + fixedWord
	inputErr := errors.New("terminal read failed")
	outputErr := errors.New("terminal write failed")

	previousWord := testOnlyFixedRandomWord
	testOnlyFixedRandomWord = fixedWord
	t.Cleanup(func() { testOnlyFixedRandomWord = previousWord })

	type response struct {
		prompt string
		pass   string
		err    error
	}
	for _, tt := range []struct {
		name          string
		decrypt       bool
		responses     []response
		announce      bool
		announceErr   error
		wantPass      string
		wantErr       error
		wantErrString string
	}{
		{
			name:      "decrypt with one prompt",
			decrypt:   true,
			responses: []response{{prompt: decryptPrompt, pass: "a secret"}},
			wantPass:  "a secret",
		},
		{
			name:      "empty decryption passphrase",
			decrypt:   true,
			responses: []response{{prompt: decryptPrompt}},
		},
		{
			name:      "decryption read failure",
			decrypt:   true,
			responses: []response{{prompt: decryptPrompt, err: inputErr}},
			wantErr:   inputErr,
		},
		{
			name: "matching confirmation",
			responses: []response{
				{prompt: encryptPrompt, pass: "a secret"},
				{prompt: confirmPrompt, pass: "a secret"},
			},
			wantPass: "a secret",
		},
		{
			name: "mismatched confirmation",
			responses: []response{
				{prompt: encryptPrompt, pass: "a secret"},
				{prompt: confirmPrompt, pass: "different"},
			},
			wantErrString: "passphrase confirmation does not match",
		},
		{
			name:      "encryption read failure",
			responses: []response{{prompt: encryptPrompt, err: inputErr}},
			wantErr:   inputErr,
		},
		{
			name: "confirmation read failure",
			responses: []response{
				{prompt: encryptPrompt, pass: "a secret"},
				{prompt: confirmPrompt, err: inputErr},
			},
			wantErr: inputErr,
		},
		{
			name:      "generated passphrase",
			responses: []response{{prompt: encryptPrompt}},
			announce:  true,
			wantPass:  generated,
		},
		{
			name:        "announcement failure",
			responses:   []response{{prompt: encryptPrompt}},
			announce:    true,
			announceErr: outputErr,
			wantPass:    generated,
			wantErr:     outputErr,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			reads, announcements := 0, 0
			pass, err := promptPassphrase(tt.decrypt, func(prompt string) (string, error) {
				if reads >= len(tt.responses) {
					t.Fatalf("unexpected prompt %q", prompt)
				}
				want := tt.responses[reads]
				reads++
				if prompt != want.prompt {
					t.Errorf("prompt = %q, want %q", prompt, want.prompt)
				}
				return want.pass, want.err
			}, func(pass string) error {
				announcements++
				if !tt.announce || announcements != 1 || pass != generated {
					t.Fatalf("unexpected passphrase announcement %q", pass)
				}
				return tt.announceErr
			})

			if reads != len(tt.responses) {
				t.Errorf("got %d prompts, want %d", reads, len(tt.responses))
			}
			if tt.announce && announcements == 0 {
				t.Error("generated passphrase was never announced")
			}
			if pass != tt.wantPass {
				t.Errorf("passphrase = %q, want %q", pass, tt.wantPass)
			}
			if tt.wantErrString != "" {
				if err == nil || err.Error() != tt.wantErrString {
					t.Errorf("error = %v, want %q", err, tt.wantErrString)
				}
			} else if !errors.Is(err, tt.wantErr) {
				t.Errorf("error = %v, want %v", err, tt.wantErr)
			}
		})
	}
}
