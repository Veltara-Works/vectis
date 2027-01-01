package maildir

import (
	"os"
	"path/filepath"
	"testing"
)

func TestStoredMail(t *testing.T) {
	root := t.TempDir()
	write := func(name string) {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("example.com/inbox/Maildir/new/1.mail")
	write("example.com/folder/Maildir/.Sent/cur/1.mail:2,S")
	write("example.com/rules/sieve/forward.sieve")
	write("example.com/index/Maildir/dovecot.index.log")
	write("other.example/keep/Maildir/cur/1.mail")
	if err := os.MkdirAll(filepath.Join(root, "example.com/empty/Maildir/cur"), 0o700); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]bool{"inbox": true, "folder": true, "rules": true, "index": false, "empty": false, "nobody": false, "..": false} {
		if got, err := HasStored(root, "example.com", name); err != nil || got != want {
			t.Errorf("HasStored(%s) = %v, %v; want %v", name, got, err, want)
		}
	}
	if got, err := HasStored(filepath.Join(root, "missing"), "example.com", "inbox"); got || err != nil {
		t.Errorf("without a mail folder: got %v, %v", got, err)
	}

	for _, name := range []string{"..", ".", "", "../other.example/keep"} {
		if got, err := Remove(root, "example.com", name); got || err != nil {
			t.Errorf("Remove(%q) = %v, %v; want nothing done", name, got, err)
		}
	}
	// A link must not lead the deletion elsewhere.
	if err := os.Symlink(filepath.Join(root, "other.example/keep"), filepath.Join(root, "example.com/link")); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]bool{"inbox": true, "link": true, "nobody": false} {
		if got, err := Remove(root, "example.com", name); err != nil || got != want {
			t.Errorf("Remove(%s) = %v, %v; want %v", name, got, err, want)
		}
	}
	for name, want := range map[string]bool{"example.com/inbox": false, "example.com/folder": true, "other.example/keep/Maildir/cur/1.mail": true} {
		if _, err := os.Stat(filepath.Join(root, name)); (err == nil) != want {
			t.Errorf("%s: there = %v, want %v", name, err == nil, want)
		}
	}
}
