package dsar

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Veltara-Works/vectis/internal/repository"
)

func TestMailRootFromLocation(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{"maildir:/var/vectis/mail/%d/%n/Maildir", "/var/vectis/mail"},
		{"/var/vectis/mail/%d/%n/Maildir", "/var/vectis/mail"},
		{"maildir:/srv/mail/%u/Maildir", "/srv/mail"},
		{"maildir:/var/vectis/mail/", "/var/vectis/mail"},
		{"", "/var/vectis/mail"},                       // empty → default
		{"sdbox:relative/path/%d", "/var/vectis/mail"}, // non-absolute → default
	}
	for _, c := range cases {
		if got := MailRootFromLocation(c.in); got != c.want {
			t.Errorf("MailRootFromLocation(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestExportFilename(t *testing.T) {
	at := time.Date(2026, 6, 10, 9, 30, 0, 0, time.UTC)
	got := ExportFilename("alice@example.com", at)
	want := "vectis-dsar-alice_example.com-20260610.zip"
	if got != want {
		t.Errorf("ExportFilename = %q, want %q", got, want)
	}
	// Path-separator and other unsafe characters must be neutralised so the
	// filename can never escape the download directory.
	if got := ExportFilename("a/../b@x.io", at); got != "vectis-dsar-a_.._b_x.io-20260610.zip" {
		t.Errorf("unsafe ExportFilename not sanitised: %q", got)
	}
}

func TestSplitSubject(t *testing.T) {
	cases := []struct {
		in            string
		local, domain string
		ok            bool
	}{
		{"alice@example.com", "alice", "example.com", true},
		{"Bob.Smith@Example.COM", "Bob.Smith", "example.com", true}, // domain lower-cased, local preserved
		{"a@b@c.com", "a@b", "c.com", true},                         // last @ wins
		{"noatsign", "", "", false},
		{"@nolocal.com", "", "", false},
		{"trailing@", "", "", false},
	}
	for _, c := range cases {
		l, d, ok := splitSubject(c.in)
		if ok != c.ok || l != c.local || d != c.domain {
			t.Errorf("splitSubject(%q) = (%q,%q,%v), want (%q,%q,%v)", c.in, l, d, ok, c.local, c.domain, c.ok)
		}
	}
}

func TestRemoveUserDir(t *testing.T) {
	base := t.TempDir()
	mail := filepath.Join(base, "mail")
	for _, f := range []string{"mail/a.test/sam/Maildir/cur/1", "mail/a.test/sam/sieve/rules.sieve",
		"mail/a.test/samuel/Maildir/cur/1", "elsewhere/sam/Maildir/cur/1"} {
		f = filepath.Join(base, f)
		if err := os.MkdirAll(filepath.Dir(f), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(base, "elsewhere"), filepath.Join(mail, "linked.test")); err != nil {
		t.Fatal(err)
	}

	for _, c := range []struct {
		name, root, domain, local string
		removed, fails            bool
	}{
		{"mail and filter rules", mail, "a.test", "sam", true, false},
		{"already gone", mail, "a.test", "sam", false, false},
		{"unknown domain", mail, "", "sam", false, false},
		{"no local part", mail, "a.test", "", false, false},
		{"the domain's folder", mail, "a.test", ".", false, false},
		{"out of the mail folder", mail, "a.test", "../../elsewhere/sam", false, false},
		{"a link out of the mail folder", mail, "linked.test", "sam", false, true},
		{"no mail folder yet", filepath.Join(base, "missing"), "a.test", "samuel", false, false},
	} {
		r := &resolved{localPart: c.local}
		if c.domain != "" {
			r.domain = &repository.Domain{Name: c.domain}
		}
		removed, err := (&Service{mailRoot: c.root}).removeUserDir(r)
		if removed != c.removed || (err != nil) != c.fails {
			t.Errorf("%s: %v, %v; want removed %v, an error %v", c.name, removed, err, c.removed, c.fails)
		}
	}
	for f, want := range map[string]bool{"mail/a.test/sam": false, "mail/a.test/samuel/Maildir/cur/1": true, "elsewhere/sam/Maildir/cur/1": true} {
		if _, err := os.Stat(filepath.Join(base, f)); (err == nil) != want {
			t.Errorf("%s: %v; want it there: %v", f, err, want)
		}
	}
}
