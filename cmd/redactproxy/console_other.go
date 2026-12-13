//go:build !unix

package main

// ignoreBackgroundTerminalRead does nothing where there is no job
// control that suspends a background reader.
func ignoreBackgroundTerminalRead() {}

// ignoreBackgroundTerminalWrite does nothing where there is no job
// control.
func ignoreBackgroundTerminalWrite() {}

// stdinIsForeground always reports true where there is no job control.
func stdinIsForeground() bool { return true }
