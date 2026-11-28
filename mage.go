package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"path/filepath"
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

	output, action, success := f+".age", "encrypt", "Encrypted"
	if decrypt {
		output, action, success = strings.TrimSuffix(f, ".age"), "decrypt", "Decrypted"
	}

	write := func(out io.Writer) error {
		if decrypt {
			return decryptFile(out, i, id)
		}
		return encryptFile(out, i, rp)
	}

	if test {
		err = write(io.Discard)
	} else {
		err = writeOutput(output, s.Mode().Perm(), write)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "Failed to %s %s: %v\n", action, f, err)
		return false
	}

	fmt.Fprintf(os.Stderr, "%s %s\n", success, f)

	if !decrypt && !test && !keep {
		if _, err = i.Seek(0, 0); err != nil {
			fmt.Fprintf(os.Stderr, "Failed to erase %s: %v\n", f, err)
		} else if _, err = io.CopyN(i, ZeroReader, s.Size()); err != nil {
			fmt.Fprintf(os.Stderr, "Failed to erase %s: %v\n", f, err)
		}
	}

	return true
}

func decryptFile(out io.Writer, in io.Reader, id age.Identity) error {
	b := bufio.NewReader(in)
	in = b
	if header, _ := b.Peek(len(armor.Header)); string(header) == armor.Header {
		in = armor.NewReader(b)
	}

	r, err := age.Decrypt(in, id)
	if err != nil {
		return err
	}

	_, err = io.Copy(out, r)
	return err
}

func encryptFile(out io.Writer, in io.Reader, rp age.Recipient) error {
	w, err := age.Encrypt(out, rp)
	if err != nil {
		return err
	}

	if _, err = io.Copy(w, in); err != nil {
		return err
	}

	return w.Close()
}

func writeOutput(path string, mode os.FileMode, write func(io.Writer) error) error {
	existing, err := os.Lstat(path)
	if err != nil && !os.IsNotExist(err) {
		return err
	}

	if existing != nil && !existing.Mode().IsRegular() {
		return fmt.Errorf("cannot replace %s: expected a regular file", path)
	}

	dir, err := os.MkdirTemp(filepath.Dir(path), ".mage-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)

	temp := filepath.Join(dir, "output")
	out, err := os.OpenFile(temp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}

	if existing != nil {
		err = out.Chmod(existing.Mode().Perm())
	}

	if err == nil {
		err = write(out)
	}

	if err == nil {
		err = out.Sync()
	}

	closeErr := out.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}

	return os.Rename(temp, path)
}
