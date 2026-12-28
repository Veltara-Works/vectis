package cli

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCreatePrivate(t *testing.T) {
	dir := t.TempDir()
	existing := filepath.Join(dir, "existing")
	if err := os.WriteFile(existing, []byte("a longer old text"), 0644); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{filepath.Join(dir, "new"), existing} {
		f, err := createPrivate(path)
		if err != nil {
			t.Fatal(err)
		}
		f.WriteString("secret")
		f.Close()
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got, _ := os.ReadFile(path); info.Mode().Perm() != 0600 || string(got) != "secret" {
			t.Errorf("%s: mode %o, content %q", filepath.Base(path), info.Mode().Perm(), got)
		}
	}
}
