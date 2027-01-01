package dkim

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestGenerateKey(t *testing.T) {
	dir := t.TempDir()

	kp, err := GenerateKey(dir, "example.com", "202603")
	if err != nil {
		t.Fatalf("generate: %v", err)
	}

	if kp.Domain != "example.com" {
		t.Errorf("domain: %s", kp.Domain)
	}
	if kp.Selector != "202603" {
		t.Errorf("selector: %s", kp.Selector)
	}

	// Key file should exist on disk.
	expectedPath := filepath.Join(dir, "example.com", "202603.key")
	if kp.KeyPath != expectedPath {
		t.Errorf("key path: %s", kp.KeyPath)
	}
	if _, err := os.Stat(expectedPath); os.IsNotExist(err) {
		t.Fatal("key file not found on disk")
	}

	// DNS record should be valid format.
	dns := kp.DNSRecord()
	if !strings.HasPrefix(dns, "v=DKIM1; k=rsa; p=") {
		t.Errorf("invalid DNS record: %s", dns[:40])
	}

	// DNS name should be correct.
	if kp.DNSName() != "202603._domainkey.example.com" {
		t.Errorf("DNS name: %s", kp.DNSName())
	}
}

func TestReadPublicKey(t *testing.T) {
	dir := t.TempDir()

	kp, err := GenerateKey(dir, "test.com", "sel")
	if err != nil {
		t.Fatalf("generate: %v", err)
	}

	pubDER, err := ReadPublicKey(kp.KeyPath)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if len(pubDER) == 0 {
		t.Fatal("empty public key")
	}
}

func TestDefaultSelector(t *testing.T) {
	sel := DefaultSelector()
	if len(sel) != 6 {
		t.Errorf("selector should be YYYYMM (6 chars), got: %s", sel)
	}
}

func TestSPFRecord(t *testing.T) {
	spf := SPFRecord("203.0.113.10")
	if !strings.Contains(spf, "ip4:203.0.113.10") {
		t.Errorf("SPF missing IP: %s", spf)
	}
	if !strings.Contains(spf, "v=spf1") {
		t.Errorf("SPF missing version: %s", spf)
	}
}

func TestDMARCRecord(t *testing.T) {
	dmarc := DMARCRecord("example.com")
	if !strings.Contains(dmarc, "v=DMARC1") {
		t.Errorf("DMARC missing version: %s", dmarc)
	}
	if !strings.Contains(dmarc, "dmarc@example.com") {
		t.Errorf("DMARC missing rua: %s", dmarc)
	}
}

// rspamd reaches the keys through its group; other accounts on the host stop at
// the base folder.
func TestRepairPerms(t *testing.T) {
	base := t.TempDir()
	kp, err := GenerateKey(base, "example.com", "sel")
	if err != nil {
		t.Fatal(err)
	}
	// An install from before v0.1.6: keys only root can read.
	os.Chmod(kp.KeyPath, 0600)
	os.Chmod(filepath.Dir(kp.KeyPath), 0700)

	defer func(gid int) { rspamdGID = gid }(rspamdGID)
	rspamdGID = os.Getgid()

	check := func(step string, wantBase os.FileMode) {
		t.Helper()
		for path, want := range map[string]os.FileMode{
			base: wantBase, filepath.Dir(kp.KeyPath): 0755, kp.KeyPath: 0644,
		} {
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode().Perm() != want {
				t.Errorf("%s: %s is %o, want %o", step, path, info.Mode().Perm(), want)
			}
		}
	}
	for _, step := range []string{"first run", "second run"} {
		if err := RepairPerms(base); err != nil {
			t.Fatalf("%s: %v", step, err)
		}
		check(step, 0750)
	}
	if info, _ := os.Stat(base); int(info.Sys().(*syscall.Stat_t).Gid) != rspamdGID {
		t.Error("the base folder doesn't belong to rspamd's group")
	}

	// The group can't be set: signing matters more, so the folder stays open.
	if os.Geteuid() != 0 {
		rspamdGID = 1
		if err := RepairPerms(base); err == nil {
			t.Error("no error although the group couldn't be set")
		}
		check("group refused", 0755)
	}

	if err := RepairPerms(filepath.Join(base, "missing")); err != nil {
		t.Errorf("missing folder: %v", err)
	}
}

// A selector is never given to two keys: the record of the first may still be published.
func TestNextSelector(t *testing.T) {
	base := t.TempDir()
	month := DefaultSelector()
	for _, want := range []string{month + "r", month + "r2", month + "r4"} {
		got, err := NextSelector(base, "example.com", month+"r3")
		if err != nil || got != want {
			t.Fatalf("got %q, %v; want %q", got, err, want)
		}
		if HasKeyFile(base, "example.com", got) {
			t.Errorf("%s has a key file already", got)
		}
		if _, err := GenerateKey(base, "example.com", got); err != nil {
			t.Fatal(err)
		}
		if !HasKeyFile(base, "example.com", got) || HasKeyFile(filepath.Join(base, "example.com"), "..", "example.com/"+got) {
			t.Errorf("%s: the key file isn't found, or found from outside", got)
		}
	}
}
