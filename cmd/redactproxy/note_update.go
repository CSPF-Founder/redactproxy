package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// The note (claudeMemorySnippet) is appended to a folder's CLAUDE.md or
// AGENTS.md once. This file replaces an older one with the current text,
// touching nothing else in the file.

// oldNotes are the notes earlier versions wrote, by length and SHA-256: a
// section equal to one was not edited. Add the outgoing text here, and to
// testdata/old-notes, whenever claudeMemorySnippet changes.
var oldNotes = []struct {
	size int
	sum  string
}{
	{4492, "e2c5e960025132a384bde03ea7f4b2db26bc9a4e3be4ab5eb88959133fa6d882"}, // 268bd8f
	{4524, "417cf1f5fd6f07a825c49b31c042b4c0f2d3e1319a78f45f3fa446cc3c50c690"}, // 8be1af4
	{4652, "6eea8b42f0c617847fd24c9a37d34cfda37d353555b55a2d079ff623e05a0b57"}, // 1b5ece6
	{4678, "1b377fd1cd1b452f6f4fff38b8cb7c2e348051bcf56e8aba843fa51666db585d"}, // 0f0ba4a
	{2520, "361375c838b8e34fb739ec36ecabd6476ebf76437233d994e16584911668e1ee"}, // 7fbe456
	{2765, "3eb56d755693c1390a326825acbaebe60bac7d0062a41d53d8504341d2ead85e"}, // 5a47bfa
	{3348, "86becd9f68f93e3dfe7e3f4ced334275a6f18aec3ac55fbaba1346906bf89f75"}, // 273ee2a
	{3497, "fe48720d9b027e58c8a3b8933bb437a1b714251056d0a3efcc46163ecbde1b37"}, // 9ae1f15
	{3440, "6b4397561cb87d03286876e8811c0b2fa72389d1e33350ab64a590262f1bb836"}, // 2239dfc
}

type noteState int

const (
	noteAbsent  noteState = iota
	noteCurrent           // the text this version writes
	noteOld               // an earlier version's, unchanged
	noteEdited            // changed by hand, or by a version not listed here
)

// foundNote is the note in a file's text: text[start:end].
type foundNote struct {
	state      noteState
	text       string
	start, end int
}

func readNote(path string) (foundNote, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return foundNote{}, err
	}
	return findNote(string(data)), nil
}

func findNote(text string) foundNote {
	const heading = "## " + claudeMemoryMarker
	n := foundNote{text: text}
	start := -1
	for from := 0; ; {
		i := strings.Index(text[from:], heading)
		if i < 0 {
			break
		}
		if from += i; from == 0 || text[from-1] == '\n' {
			start = from
			break
		}
		from += len(heading)
	}
	if start < 0 {
		if strings.Contains(text, claudeMemoryMarker) { // the heading itself was changed
			n.state = noteEdited
			n.start, n.end = -1, -1
		}
		return n
	}
	n.start = start
	rest := text[start:]
	if strings.HasPrefix(rest, claudeMemorySnippet) {
		n.state, n.end = noteCurrent, start+len(claudeMemorySnippet)
		return n
	}
	for _, old := range oldNotes {
		if len(rest) < old.size {
			continue
		}
		if sum := sha256.Sum256([]byte(rest[:old.size])); hex.EncodeToString(sum[:]) == old.sum {
			n.state, n.end = noteOld, start+old.size
			return n
		}
	}
	// Edited: the section runs to the next heading of its level.
	n.state, n.end = noteEdited, len(text)
	for i := start + 1; i < len(text); i++ {
		if text[i-1] == '\n' && (strings.HasPrefix(text[i:], "# ") || strings.HasPrefix(text[i:], "## ")) {
			n.end = i
			break
		}
	}
	return n
}

// replaced returns the file's text with the current note in place of n.
func (n foundNote) replaced() string {
	note := claudeMemorySnippet
	if n.state == noteEdited {
		// Keep the blank lines before what follows.
		old := n.text[n.start:n.end]
		note = strings.TrimRight(note, "\n") + old[len(strings.TrimRight(old, "\r\n")):]
	}
	return n.text[:n.start] + note + n.text[n.end:]
}

// offerNoteUpdate asks to update the note already in path, unless it is
// current. It reports whether the file has a note, updated or not.
func offerNoteUpdate(r *bufio.Reader, path, file string, n foundNote) bool {
	switch n.state {
	case noteCurrent:
		fmt.Printf("%s already has this note, left unchanged\n", path)
		return true
	case noteEdited:
		if n.start < 0 {
			fmt.Printf("%s has a redaction note under a changed heading, left unchanged\n", path)
			return true
		}
		fmt.Printf("The redaction note in %s differs from the one this version writes, and seems\n", file)
		fmt.Println("edited by hand. Updating it makes these changes:")
		printNoteDiff(n.text[n.start:n.end], claudeMemorySnippet)
	}
	// An edited note is somebody's own text: only an explicit yes replaces it.
	if !promptYesNo(r, fmt.Sprintf("Update the redaction note in %s?", file), n.state == noteOld) {
		fmt.Printf("%s left unchanged\n", path)
		return true
	}
	if err := writeKeepingMode(path, n.replaced()); err != nil {
		fmt.Printf("could not update %s: %v\n", path, err)
		return true
	}
	fmt.Printf("updated the redaction note in %s\n", path)
	return true
}

// updateNoteFile is `redactproxy memory --update`.
func updateNoteFile(r *bufio.Reader, path string) error {
	n, err := readNote(path)
	if err != nil {
		return err
	}
	switch n.state {
	case noteAbsent:
		return fmt.Errorf("%s has no redaction note; add one with: redactproxy memory --write %s", path, path)
	case noteOld:
		if err := writeKeepingMode(path, n.replaced()); err != nil {
			return err
		}
		fmt.Printf("updated the redaction note in %s\n", path)
		return nil
	}
	if n.start < 0 {
		return errors.New("the redaction note in " + path + " has a changed heading, so where it starts is not certain; edit it by hand (redactproxy memory prints the current text)")
	}
	offerNoteUpdate(r, path, path, n)
	return nil
}

func writeKeepingMode(path, text string) error {
	path, err := filepath.EvalSymlinks(path) // an atomic write would replace the link
	if err != nil {
		return err
	}
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	return writeFileAtomic(path, []byte(text), info.Mode().Perm())
}

// printNoteDiff prints the lines that differ, "-" for the old text and "+"
// for the new.
func printNoteDiff(old, new string) {
	a, b := strings.Split(strings.TrimRight(old, "\r\n"), "\n"), strings.Split(strings.TrimRight(new, "\n"), "\n")
	// common[i][j] is the longest common subsequence of a[i:] and b[j:].
	common := make([][]int, len(a)+1)
	for i := range common {
		common[i] = make([]int, len(b)+1)
	}
	for i := len(a) - 1; i >= 0; i-- {
		for j := len(b) - 1; j >= 0; j-- {
			if a[i] == b[j] {
				common[i][j] = common[i+1][j+1] + 1
			} else {
				common[i][j] = max(common[i+1][j], common[i][j+1])
			}
		}
	}
	for i, j := 0, 0; i < len(a) || j < len(b); {
		switch {
		case i < len(a) && j < len(b) && a[i] == b[j]:
			i, j = i+1, j+1
		case j == len(b) || i < len(a) && common[i+1][j] >= common[i][j+1]:
			fmt.Println("  - " + a[i])
			i++
		default:
			fmt.Println("  + " + b[j])
			j++
		}
	}
}
