package backup

import (
	"context"
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// writeTree writes files with the given contents below dir. A name that ends in a
// slash is an empty folder.
func writeTree(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, content := range files {
		p := filepath.Join(dir, name)
		if strings.HasSuffix(name, "/") {
			if err := os.MkdirAll(p, 0o700); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// readTree returns the contents of all files below dir. A symlink reads "-> target".
func readTree(t *testing.T, dir string) map[string]string {
	t.Helper()
	files := map[string]string{}
	err := filepath.WalkDir(dir, func(p string, e fs.DirEntry, err error) error {
		if err != nil || e.IsDir() {
			return err
		}
		name, _ := filepath.Rel(dir, p)
		if e.Type() == fs.ModeSymlink {
			target, err := os.Readlink(p)
			files[name] = "-> " + target
			return err
		}
		b, err := os.ReadFile(p)
		files[name] = string(b)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

func TestAddMissing(t *testing.T) {
	const alice = "example.com/alice/Maildir/"
	for name, tc := range map[string]struct {
		there, backup, want map[string]string // want: what is new
	}{
		"onto a new server": {
			backup: map[string]string{alice + "cur/1.a:2,S": "one", alice + "new/2.a": "two", alice + ".Sent/cur/3.a:2,S": "three", alice + "dovecot-uidlist": "ids"},
			want:   map[string]string{alice + "cur/1.a:2,S": "one", alice + "new/2.a": "two", alice + ".Sent/cur/3.a:2,S": "three", alice + "dovecot-uidlist": "ids"},
		},
		"later mail and newer files stay": {
			there:  map[string]string{alice + "cur/9.a:2,S": "later", alice + "dovecot-uidlist": "newer", "example.com/alice/sieve/own.sieve": "newer rule", "example.org/bob/Maildir/new/8.a": "bob"},
			backup: map[string]string{alice + "cur/1.a:2,S": "one", alice + "dovecot-uidlist": "older", "example.com/alice/sieve/own.sieve": "older rule", "example.com/alice/sieve/away.sieve": "away"},
			want:   map[string]string{alice + "cur/1.a:2,S": "one", "example.com/alice/sieve/away.sieve": "away"},
		},
		"a message that was read or flagged since is the same message": {
			there:  map[string]string{alice + "cur/1.a,S=3:2,S": "one", alice + "cur/2.a:2,FS": "two", alice + "new/": ""},
			backup: map[string]string{alice + "new/1.a,S=3": "one", alice + "cur/2.a:2,": "two", alice + "cur/3.a:2,S": "three"},
			want:   map[string]string{alice + "cur/3.a:2,S": "three"},
		},
		"a deleted message and a deleted folder come back": {
			there:  map[string]string{alice + "cur/": "", alice + "new/": ""},
			backup: map[string]string{alice + "cur/1.a:2,S": "one", alice + ".Old/cur/2.a:2,S": "two"},
			want:   map[string]string{alice + "cur/1.a:2,S": "one", alice + ".Old/cur/2.a:2,S": "two"},
		},
		"mailboxes called new and cur": {
			there:  map[string]string{"example.com/cur/Maildir/cur/1.a:2,S": "cur's", "example.com/new/": ""},
			backup: map[string]string{"example.com/new/Maildir/cur/2.a:2,S": "new's", "example.com/cur/Maildir/cur/1.a:2,S": "cur's"},
			want:   map[string]string{"example.com/new/Maildir/cur/2.a:2,S": "new's"},
		},
		"a folder in the way of a file, and the other way round": {
			there:  map[string]string{"a/x/kept": "1", "b": "2"},
			backup: map[string]string{"a/x": "file", "b/y": "3", "c": "4"},
			want:   map[string]string{"c": "4"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			to, from := t.TempDir(), t.TempDir()
			writeTree(t, to, tc.there)
			before := readTree(t, to)
			writeTree(t, from, tc.backup)
			for range 2 { // a second restore of the same backup adds nothing
				if err := addMissing(from, to); err != nil {
					t.Fatal(err)
				}
				want := maps.Clone(before)
				maps.Copy(want, tc.want)
				if got := readTree(t, to); !maps.Equal(got, want) {
					t.Errorf("got  %v\nwant %v", got, want)
				}
				writeTree(t, from, tc.backup)
			}
		})
	}
}

func TestAddMissingLinks(t *testing.T) {
	to, from := t.TempDir(), t.TempDir()
	writeTree(t, to, map[string]string{"alice/sieve/new.sieve": "new"})
	writeTree(t, from, map[string]string{"alice/sieve/old.sieve": "old", "bob/sieve/bob.sieve": "bob"})
	for link, target := range map[string]string{
		filepath.Join(to, "alice/.dovecot.sieve"):   "sieve/new.sieve",
		filepath.Join(from, "alice/.dovecot.sieve"): "sieve/old.sieve",
		filepath.Join(from, "bob/.dovecot.sieve"):   "sieve/bob.sieve",
	} {
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
	}
	if err := addMissing(from, to); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"alice/sieve/new.sieve": "new", "alice/sieve/old.sieve": "old", "alice/.dovecot.sieve": "-> sieve/new.sieve",
		"bob/sieve/bob.sieve": "bob", "bob/.dovecot.sieve": "-> sieve/bob.sieve",
	}
	if got := readTree(t, to); !maps.Equal(got, want) {
		t.Errorf("got  %v\nwant %v", got, want)
	}
}

// A restore brings back the mail, and gets the services running again whatever fails.
func TestRestoreSteps(t *testing.T) {
	failure := errors.New("no luck")
	const later, old = "example.com/alice/Maildir/new/2.a", "example.com/alice/Maildir/cur/1.a:2,S"
	for name, tc := range map[string]struct {
		noMailFolder, badMail, emptyMail, skipMail bool
		badConfig                                  bool
		dbErr                                      error
		cancelled                                  bool
		steps                                      []string
		want                                       string // in the error
		mail                                       []string
	}{
		"everything is well":      {steps: []string{"stop", "db", "config", "start", "check"}, mail: []string{later, old}},
		"a backup without mail":   {emptyMail: true, steps: []string{"stop", "db", "config", "start", "check"}, mail: []string{later}},
		"without the mail":        {skipMail: true, noMailFolder: true, steps: []string{"stop", "db", "config", "start", "check"}, mail: []string{later}},
		"the mail folder is gone": {noMailFolder: true, want: "unpack the mail, nothing was changed: no luck", mail: []string{later}},
		"the archive is damaged":  {badMail: true, want: "unpack the mail, nothing was changed: tar", mail: []string{later}},
		"the database refuses":    {dbErr: failure, steps: []string{"stop", "db", "start"}, want: "restore database, nothing was changed: no luck", mail: []string{later}},
		"a part is damaged":       {badConfig: true, steps: []string{"stop", "db", "config", "start"}, want: "Restored so far: database, mail. To finish", mail: []string{later, old}},
		"interrupted afterwards":  {cancelled: true, steps: []string{"stop", "db", "config", "start", "check"}, mail: []string{later, old}},
		"the time runs out":       {dbErr: context.Canceled, cancelled: true, steps: []string{"stop", "db", "start"}, want: "nothing was changed", mail: []string{later}},
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			volume := filepath.Join(root, "volumes", "vectis_mail-data", "_data")
			writeTree(t, volume, map[string]string{later: "later"})
			cfg := DefaultConfig()
			cfg.DKIMDir, cfg.ConfigDir = filepath.Join(root, "dkim"), filepath.Join(root, "etc-vectis")
			cfg.SkipMail = tc.skipMail
			mgr := NewManager(nil, quietLogger(), cfg)

			writeTree(t, root, map[string]string{"mail/": "", "asm/database.sql": "-- a dump"})
			if !tc.emptyMail {
				writeTree(t, root, map[string]string{"mail/" + old: "old"})
			}
			// What a restore leaves if it gets killed doesn't come back with the next backup.
			writeTree(t, root, map[string]string{"mail/.vectis-restore-stage-1/mail/x": "left over"})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			mailArchive := filepath.Join(root, "asm", "mail-data.tar")
			if err := mgr.archiveDirectory(ctx, filepath.Join(root, "mail"), mailArchive); err != nil {
				t.Fatal(err)
			}
			if tc.badMail {
				if err := os.WriteFile(mailArchive, []byte("not a tar file"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			writeTree(t, cfg.ConfigDir, map[string]string{"config.yaml": "from the backup"})
			if err := mgr.archiveDirectory(ctx, cfg.ConfigDir, filepath.Join(root, "asm", "config.tar")); err != nil {
				t.Fatal(err)
			}
			writeTree(t, cfg.ConfigDir, map[string]string{"config.yaml": "newer"})
			if tc.badConfig {
				writeTree(t, root, map[string]string{"asm/config.tar": "not a tar file"})
			}
			archive := filepath.Join(root, "vectis-20261228-120000.tar.gz")
			if err := mgr.createFinalArchive(ctx, filepath.Join(root, "asm"), archive); err != nil {
				t.Fatal(err)
			}
			if tc.steps != nil && !tc.skipMail {
				writeTree(t, volume, map[string]string{".vectis-restore-stage-2/mail/x": "left over"})
			}

			var steps []string
			step := func(name string, err error) func(context.Context) error {
				return func(ctx context.Context) error { steps = append(steps, name); return errors.Join(err, ctx.Err()) }
			}
			mgr.mailDirFn = func(context.Context) (string, error) {
				if tc.noMailFolder {
					return "", failure
				}
				return volume, nil
			}
			mgr.stopServicesFn = step("stop", nil)
			mgr.ensureDBUpFn = func(context.Context) error { return nil }
			mgr.restoreDBFn = func(ctx context.Context, _ string) error {
				err := step("db", tc.dbErr)(ctx)
				if tc.cancelled {
					cancel()
				}
				return err
			}
			mgr.writeConfigFn = step("config", nil)
			mgr.startServicesFn = step("start", nil)
			mgr.healthCheckFn = step("check", nil)

			mailRestored, err := mgr.Restore(ctx, archive, nil)
			if want := err == nil && slices.Contains(tc.mail, old); mailRestored != want {
				t.Errorf("mailRestored %v, want %v", mailRestored, want)
			}
			if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Errorf("Restore: %v, want %q", err, tc.want)
			}
			if err != nil && strings.Contains(err.Error(), "start services") {
				t.Errorf("the services did not start: %v", err)
			}
			if !slices.Equal(steps, tc.steps) {
				t.Errorf("steps %v, want %v", steps, tc.steps)
			}
			wantConfig := "newer"
			if err == nil {
				wantConfig = "from the backup"
			}
			if got, _ := os.ReadFile(filepath.Join(cfg.ConfigDir, "config.yaml")); string(got) != wantConfig {
				t.Errorf("config.yaml is %q, want %q", got, wantConfig)
			}
			// Nothing else is left in the mail folder, such as the unpacked archive.
			if got := slices.Sorted(maps.Keys(readTree(t, volume))); !slices.Equal(got, slices.Sorted(slices.Values(tc.mail))) {
				t.Errorf("mail %v, want %v", got, tc.mail)
			}
			if left, _ := filepath.Glob(filepath.Join(volume, ".vectis-*")); left != nil {
				t.Errorf("left behind: %v", left)
			}
		})
	}
}
