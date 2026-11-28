package main

import (
	"testing"
)

func TestRandomWord(t *testing.T) {
	if len(wordlist) != 2048 {
		t.Fatalf("word list has %d entries, want 2048", len(wordlist))
	}

	words := make(map[string]bool, len(wordlist))
	for _, word := range wordlist {
		if word == "" || words[word] {
			t.Fatalf("empty or duplicate word %q", word)
		}
		words[word] = true
	}

	for i := 0; i < 32; i++ {
		if got := randomWord(); !words[got] {
			t.Fatalf("randomWord returned %q, which is absent from the word list", got)
		}
	}
}
