package main

import (
	"bytes"
	"testing"
)

func TestZeroReader(t *testing.T) {
	buf := []byte{1, 2, 3, 4, 5}
	n, err := ZeroReader.Read(buf[1:4])

	if n != 3 || err != nil {
		t.Errorf("Read returned (%d, %v), want (3, nil)", n, err)
	}
	if want := []byte{1, 0, 0, 0, 5}; !bytes.Equal(buf, want) {
		t.Errorf("buffer = %v, want %v", buf, want)
	}

	if n, err := ZeroReader.Read(nil); n != 0 || err != nil {
		t.Errorf("empty Read returned (%d, %v), want (0, nil)", n, err)
	}
}
