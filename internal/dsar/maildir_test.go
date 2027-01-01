package dsar

import (
	"archive/zip"
	"bytes"
	"io"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestAddMaildir(t *testing.T) {
	root := t.TempDir()
	put := func(name string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Join(root, filepath.Dir(name)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, name), []byte("mail"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{
		"cur/1.a:2,S", "new/2.a", ".Sent/cur/3.a:2,S", ".Archive.2026/new/4.a", ".../cur/5.a",
		".Sent/tmp/6.a", ".Sent/dovecot.index", "sieve/cur/7.a", "dovecot-uidlist",
		"new/8.a", "cur/8.a:2,S", // moved while the export runs: once only
		`.x\..\..\y/cur/9.a`,
	} {
		put(name)
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	files, size, err := (&Service{}).addMaildir(zw, root)
	if err != nil {
		t.Fatal(err)
	}
	zw.Close()
	zr, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range zr.File {
		got = append(got, f.Name)
	}
	slices.Sort(got)
	want := []string{
		"messages/Archive.2026/new/4.a.eml", "messages/Sent/cur/3.a:2,S.eml",
		"messages/cur/1.a:2,S.eml", "messages/new/2.a.eml", "messages/new/8.a.eml",
		"messages/x_.._.._y/cur/9.a.eml",
	}
	if !slices.Equal(got, want) || files != len(want) || size != int64(4*len(want)) {
		t.Errorf("got %d files, %d bytes: %q\nwant %q", files, size, got, want)
	}
}

// A message that is read or marked during the export gets another name.
func TestOpenMailRenamed(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "cur"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "cur", "1.a:2,RS"), []byte("mail"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, old := range [][2]string{{"new", "1.a"}, {"cur", "1.a:2,S"}} {
		f, err := openMail(dir, old[0], old[1])
		if err != nil {
			t.Errorf("%s/%s: %v", old[0], old[1], err)
			continue
		}
		if b, _ := io.ReadAll(f); string(b) != "mail" {
			t.Errorf("%s/%s: got %q", old[0], old[1], b)
		}
		f.Close()
	}
	if _, err := openMail(dir, "cur", "2.a:2,S"); !os.IsNotExist(err) {
		t.Errorf("deleted message: %v", err)
	}
}

// A message that moves to a folder that was read already, as a link with a new name like
// Dovecot makes it, is in the export once; a copy in two folders is in both.
func TestAddMaildirMovedMeanwhile(t *testing.T) {
	root := t.TempDir()
	mail := func(name string) string { return filepath.Join(root, name) }
	for _, d := range []string{"cur", ".A/cur", ".B/cur"} {
		if err := os.MkdirAll(mail(d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{"cur/1.a", ".A/cur/2.a"} {
		if err := os.WriteFile(mail(f), []byte(f), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	link := func(from, to string) {
		t.Helper()
		if err := os.Link(mail(from), mail(to)); err != nil {
			t.Fatal(err)
		}
	}
	link("cur/1.a", ".B/cur/3.a") // a copy
	x := &mailExport{zw: zip.NewWriter(io.Discard), names: map[string]bool{}, seen: map[mailFile]bool{}}
	if err := x.addFolder(root, "", false); err != nil {
		t.Fatal(err)
	}
	link(".A/cur/2.a", "cur/4.a") // moved to the inbox, which was read already
	os.Remove(mail(".A/cur/2.a"))
	for _, f := range []string{".A", ".B"} {
		if err := x.addFolder(root, f, false); err != nil {
			t.Fatal(err)
		}
	}
	if x.files != 2 {
		t.Fatalf("first round: got %d messages, want 2", x.files)
	}
	link(".B/cur/3.a", ".A/cur/5.a") // moved after it was read
	os.Remove(mail(".B/cur/3.a"))
	if err := x.addFolders(root, true); err != nil {
		t.Fatal(err)
	}
	if x.files != 3 || !x.names["/4.a"] {
		t.Errorf("second round: got %d messages, %v, want 3", x.files, x.names)
	}
}

func TestAddFilters(t *testing.T) {
	dir := t.TempDir()
	check := func(what string, want []string, wantActive string) {
		t.Helper()
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		n, active, err := addFilters(zw, dir)
		if err != nil {
			t.Fatal(err)
		}
		zw.Close()
		zr, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, f := range zr.File {
			names = append(names, f.Name)
		}
		if !slices.Equal(names, want) || n != len(want) || active != wantActive {
			t.Errorf("%s: got %q, %d, active %q", what, names, n, active)
		}
	}
	write := func(name string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Join(dir, filepath.Dir(name)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte("keep;"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	check("no rules", nil, "")
	for _, name := range []string{"sieve/a.sieve", "sieve/b.sieve", "sieve/a.svbin", "sieve/tmp/c.sieve"} {
		write(name)
	}
	link := filepath.Join(dir, ".dovecot.sieve")
	if err := os.Symlink("sieve/b.sieve", link); err != nil {
		t.Fatal(err)
	}
	check("two scripts", []string{"filters/a.sieve", "filters/b.sieve"}, "b.sieve")
	os.Remove(link)
	write(".dovecot.sieve")
	write("sieve/dovecot.sieve")
	all := []string{"filters/a.sieve", "filters/b.sieve", "filters/dovecot.sieve"}
	check("a file instead of the link", append(slices.Clone(all), "filters/in-use/dovecot.sieve"), "in-use/dovecot.sieve")
	for _, target := range []string{"/etc/other.sieve", "sieve/gone.sieve", "/other/a.sieve"} {
		os.Remove(link)
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		check("link to "+target, all, "")
	}
	os.Remove(link)
	if err := os.Symlink("/var/mail/example.com/bob/sieve/a.sieve", link); err != nil {
		t.Fatal(err)
	}
	check("link with the whole path", all, "a.sieve")
	os.Remove(link)
	if err := os.Mkdir(link, 0o755); err != nil {
		t.Fatal(err)
	}
	check("a folder instead of the link", all, "")
}
