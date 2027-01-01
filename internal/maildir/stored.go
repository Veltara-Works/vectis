package maildir

import (
	"errors"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// HasStored reports whether there is mail or a filter rule in the folder of
// localPart@domain. Without a mailbox of that name it was left by an earlier one.
// A folder with nothing but Dovecot's own files doesn't count.
func HasStored(root, domain, localPart string) (bool, error) {
	dir, ok := UserDir("", domain, localPart)
	if !ok {
		return false, nil
	}
	r, err := os.OpenRoot(root)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer r.Close()
	found := false
	err = fs.WalkDir(r.FS(), filepath.ToSlash(dir), func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		parent := path.Base(path.Dir(p))
		if parent == "cur" || parent == "new" || strings.HasSuffix(p, ".sieve") {
			found = true
			return fs.SkipAll
		}
		return nil
	})
	if errors.Is(err, fs.ErrNotExist) {
		err = nil
	}
	return found, err
}

// Remove deletes the folder of localPart@domain with its mail and filter rules, and
// reports whether there was one. Names that aren't a plain folder name are left
// alone, and nothing outside root can be deleted.
func Remove(root, domain, localPart string) (bool, error) {
	dir, ok := UserDir("", domain, localPart)
	if !ok {
		return false, nil
	}
	r, err := os.OpenRoot(root)
	if err == nil {
		defer r.Close()
		if _, err = r.Lstat(dir); err == nil {
			err = r.RemoveAll(dir)
		}
	}
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}
