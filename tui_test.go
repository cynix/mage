package main

import (
	"bytes"
	"testing"
)

func TestClearLine(t *testing.T) {
	var out bytes.Buffer
	clearLine(&out)

	if got, want := out.String(), "\r\n\x1b[F\x1b[K"; got != want {
		t.Errorf("clearLine wrote %q, want %q", got, want)
	}
}
