package backup

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const dovecotContainer = "vectis-dovecot"

// stagedMail is the mail of a backup, unpacked inside the mail folder it is for.
type stagedMail struct {
	from, to string // to is empty if there is no mail to restore
}

func (s stagedMail) remove() {
	if s.to != "" {
		_ = os.RemoveAll(filepath.Dir(s.from))
	}
}

// stageMail unpacks the mail of a backup into a folder inside the mail folder, so
// on the same disk. Adding it to the mail later is then only moving files.
func (m *Manager) stageMail(ctx context.Context, archive string) (stagedMail, error) {
	if m.cfg.SkipMail {
		return stagedMail{}, nil
	}
	if _, err := os.Stat(archive); errors.Is(err, fs.ErrNotExist) {
		return stagedMail{}, nil
	}
	dir, err := m.mailDirFn(ctx)
	if err != nil {
		return stagedMail{}, err
	}
	left, _ := filepath.Glob(filepath.Join(dir, stagingPrefix+"*"))
	for _, folder := range left {
		if err := os.RemoveAll(folder); err != nil {
			return stagedMail{}, fmt.Errorf("remove what an interrupted restore left: %w", err)
		}
	}
	from, err := unpackInside(ctx, archive, dir, filepath.Base(m.cfg.MailDataDir))
	if err != nil {
		return stagedMail{}, err
	}
	mail := stagedMail{from: from, to: dir}
	// A backup that was made while the services were down has an empty folder.
	if entries, err := os.ReadDir(from); err == nil && len(entries) == 0 {
		mail.remove()
		return stagedMail{}, nil
	}
	return mail, nil
}

// findMailDir returns the folder on the server that holds Dovecot's mail. That is
// a Docker volume. MailDataDir is its place in the container; the folder of that
// name on the server itself is empty.
func (m *Manager) findMailDir(ctx context.Context) (string, error) {
	find := func() (string, error) {
		out, err := exec.CommandContext(ctx, "docker", "inspect", "--type", "container", "--format",
			`{{range .Mounts}}{{if eq .Destination "`+m.cfg.MailDataDir+`"}}{{.Source}}{{end}}{{end}}`, dovecotContainer).Output()
		return strings.TrimSpace(string(out)), err
	}
	dir, err := find()
	if err != nil {
		// No container, as after "docker compose down". The volume is still there.
		if err := m.compose(ctx, "up", "--no-start", "dovecot"); err != nil {
			return "", err
		}
		dir, err = find()
	}
	if err != nil {
		return "", fmt.Errorf("find Dovecot's mail folder: %w", err)
	}
	if dir == "" {
		return "", fmt.Errorf("%s has nothing mounted at %s", dovecotContainer, m.cfg.MailDataDir)
	}
	return dir, nil
}

// addMissing moves what is in the folder from, but not in the folder to. It never
// changes or removes anything in to: mail that has come in since the backup stays.
func addMissing(from, to string) error {
	entries, err := os.ReadDir(from)
	if err != nil {
		return err
	}
	messages := map[string]bool{}
	if in := filepath.Base(to); in == "cur" || in == "new" {
		// A message that has been read or flagged since the backup has another file
		// name now, and may have gone from new to cur.
		for _, folder := range []string{"cur", "new"} {
			there, err := os.ReadDir(filepath.Join(filepath.Dir(to), folder))
			if err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
			for _, e := range there {
				messages[messageID(e.Name())] = true
			}
		}
	}
	for _, e := range entries {
		source, target := filepath.Join(from, e.Name()), filepath.Join(to, e.Name())
		there, err := os.Lstat(target)
		switch {
		case err == nil:
			if e.IsDir() && there.IsDir() {
				if err := addMissing(source, target); err != nil {
					return err
				}
			}
		case !errors.Is(err, fs.ErrNotExist):
			return err
		case !e.IsDir() && messages[messageID(e.Name())]:
		default:
			if err := os.Rename(source, target); err != nil {
				return err
			}
		}
	}
	return nil
}

// messageID returns the part of a Maildir file name that stays the same. The flags
// come after the colon.
func messageID(name string) string {
	id, _, _ := strings.Cut(name, ":")
	return id
}
