// Package maildir builds on-disk mailbox paths from domain names and local parts.
package maildir

import (
	"path/filepath"
	"strings"
)

// SafeSegment reports whether s is a single, in-place path segment: not empty,
// not "." or "..", and free of path separators, so it can't leave the directory
// it is joined to. A ".." inside a longer name (e.g. "a..b") is harmless and
// allowed.
func SafeSegment(s string) bool {
	if s == "" || s == "." || s == ".." {
		return false
	}
	return !strings.ContainsAny(s, "/\\\x00")
}

// UserDir returns root/domain/localPart. ok is false, and the path empty, when
// either part could point outside its parent directory. Callers create, read and
// delete under this path, so they must not touch the disk when ok is false.
func UserDir(root, domain, localPart string) (dir string, ok bool) {
	if !SafeSegment(domain) || !SafeSegment(localPart) {
		return "", false
	}
	return filepath.Join(root, domain, localPart), true
}
