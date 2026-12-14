package main

import (
	"os"
	"testing"
)

// BUG (low): `meshgate-hub passwd` reads the new password with readLine, which
// uses fmt.Scanln and therefore stops at the first space. A passphrase is
// silently cut down to its first word, so the password actually stored is not
// the one the owner believes they typed (and it is echoed to the terminal).
func TestReviewReadLineKeepsWholePassword(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdin
	os.Stdin = r
	defer func() { os.Stdin = old }()
	go func() {
		_, _ = w.WriteString("correct horse battery\n")
		_ = w.Close()
	}()

	got := readLine("New dashboard password: ")
	if got != "correct horse battery" {
		t.Fatalf("readLine returned %q: the password is truncated at the first space", got)
	}
}
