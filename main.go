package main

import (
	"fmt"
	"os"
	"path"
	"strings"

	flag "github.com/spf13/pflag"
)

func main() {
	os.Exit(run(readPassphrase))
}

func run(prompt func(bool) (string, error)) int {
	version := flag.Bool("version", false, "show version")
	test := flag.Bool("test", false, "test decryption")
	keep := flag.Bool("keep", false, "keep original files")
	flag.Parse()

	if *version {
		fmt.Println(Version)
		return 0
	}

	files := flag.Args()
	if len(files) == 0 {
		fmt.Fprintln(os.Stderr, "No file specified")
		return 1
	}

	var decrypt bool

	for i, f := range files {
		_, n := path.Split(f)
		if len(n) == 0 || (len(n) == 4 && n == ".age") {
			fmt.Fprintf(os.Stderr, "Invalid file: %s\n", f)
			return 1
		}

		if i == 0 {
			decrypt = strings.HasSuffix(n, ".age")
		} else if decrypt != strings.HasSuffix(n, ".age") {
			fmt.Fprintln(os.Stderr, "Cannot mix encryption and decryption")
			return 1
		}
	}

	if *test && !decrypt {
		fmt.Fprintln(os.Stderr, "Cannot test encryption")
		return 1
	}

	for {
		files = doAll(files, decrypt, *test, *keep, prompt)

		if len(files) == 0 {
			return 0
		}

		fmt.Fprintf(os.Stderr, "Failed to process some files, retrying\n\n")
	}
}

var Version = "dev"
