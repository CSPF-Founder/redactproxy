package redact

import (
	_ "embed" // for commonwords.txt
	"strings"
	"sync"
)

// commonwords.txt has the words of four letters or more that ordinary
// files hold: English, and names used in code. Made from the documentation
// and sources on a Linux system.
//
//go:embed commonwords.txt
var commonWordsText string

var commonWords = sync.OnceValue(func() map[string]bool {
	words := make(map[string]bool, 1<<15)
	for w := range strings.Lines(commonWordsText) {
		words[strings.TrimSpace(w)] = true
	}
	return words
})
