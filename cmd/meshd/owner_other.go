//go:build !unix

package main

// adoptOwner is a no-op where POSIX ownership does not apply; the Windows
// DACL of restored files is set by privfile.
func adoptOwner(string, string) error { return nil }
