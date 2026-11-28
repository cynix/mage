package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"

	"filippo.io/age"
	"filippo.io/age/armor"
)

func doAll(files []string, decrypt, test, keep bool, prompt func(bool) (string, error)) []string {
	var failed []string

	pass, err := prompt(decrypt)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to read passphrase: %v\n", err)
		return files
	}

	var id age.Identity
	var rp age.Recipient

	if decrypt {
		id, err = age.NewScryptIdentity(pass)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Could not create identity: %v\n", err)
			return files
		}
	} else {
		rp, err = age.NewScryptRecipient(pass)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Could not create recipient: %v\n", err)
			return files
		}
	}

	for _, f := range files {
		if !processFile(f, decrypt, test, keep, id, rp) {
			failed = append(failed, f)
			continue
		}
		if !test && !keep {
			if err := os.Remove(f); err != nil {
				fmt.Fprintf(os.Stderr, "Failed to delete %s: %v\n", f, err)
			}
		}
	}

	return failed
}

func processFile(f string, decrypt, test, keep bool, id age.Identity, rp age.Recipient) bool {
	var i *os.File
	var err error

	if decrypt {
		i, err = os.Open(f)
	} else {
		i, err = os.OpenFile(f, os.O_RDWR, 0)
	}
	if err != nil {
		fmt.Printf("Failed to open: %v\n", err)
		return false
	}
	defer i.Close()

	s, err := i.Stat()
	if err != nil {
		fmt.Printf("Failed to stat: %v\n", err)
		return false
	}

	var of string
	if decrypt {
		of = strings.TrimSuffix(f, ".age")
	} else {
		of = f + ".age"
	}

	var o *os.File
	if !test {
		o, err = os.OpenFile(of, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, s.Mode())
		if err != nil {
			fmt.Printf("Failed to open: %v\n", err)
			return false
		}
		defer o.Close()
	}

	if decrypt {
		var in io.Reader
		var out io.Writer

		rr := bufio.NewReader(i)
		if h, _ := rr.Peek(len(armor.Header)); string(h) == armor.Header {
			in = armor.NewReader(rr)
		} else {
			in = rr
		}

		r, err := age.Decrypt(in, id)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Failed to decrypt %s: %v\n", f, err)
			return false
		}

		if test {
			out = io.Discard
		} else {
			out = o
		}

		if _, err = io.Copy(out, r); err != nil {
			fmt.Fprintf(os.Stderr, "Failed to decrypt %s: %v\n", f, err)
			return false
		}

		fmt.Fprintf(os.Stderr, "Decrypted %s\n", f)
	} else {
		w, err := age.Encrypt(o, rp)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Failed to encrypt %s: %v\n", f, err)
			return false
		}

		if _, err = io.Copy(w, i); err != nil {
			fmt.Fprintf(os.Stderr, "Failed to encrypt %s: %v\n", f, err)
			return false
		}

		if err = w.Close(); err != nil {
			fmt.Fprintf(os.Stderr, "Failed to encrypt %s: %v\n", f, err)
			return false
		}

		fmt.Fprintf(os.Stderr, "Encrypted %s\n", f)

		if !keep {
			if _, err = i.Seek(0, 0); err != nil {
				fmt.Fprintf(os.Stderr, "Failed to erase %s: %v\n", f, err)
			} else if _, err = io.CopyN(i, ZeroReader, s.Size()); err != nil {
				fmt.Fprintf(os.Stderr, "Failed to erase %s: %v\n", f, err)
			}
		}
	}

	return true
}
