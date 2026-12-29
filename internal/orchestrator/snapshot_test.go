package orchestrator

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSnapshotSchema(t *testing.T) {
	const copyLine = "COPY public.schema_migrations (version, dirty) FROM stdin;\n"
	long := "COPY public.audit_log (id, details) FROM stdin;\n1\t" + strings.Repeat("x", 1<<20) + "\n\\.\n"
	for name, tc := range map[string]struct{ dump, want string }{
		"clean":                 {long + copyLine + "29\tf\n\\.\n\nALTER TABLE x;\n", "29\tf"},
		"interrupted migration": {copyLine + "30\tt\n\\.\n", "30\tt"},
		"no migration ever":     {copyLine + "\\.\n", ""},
		"ends in the row":       {copyLine + "2", ""},
		"ends before the row":   {copyLine, ""},
		"without the table":     {long, ""},
		"empty":                 {"", ""},
		"only the table's name": {"-- Data for Name: schema_migrations\n", ""},
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "s.sql")
			if err := os.WriteFile(path, []byte(tc.dump), 0o600); err != nil {
				t.Fatal(err)
			}
			got, err := snapshotSchema(path)
			if got != tc.want || (err == nil) != (tc.want != "") {
				t.Errorf("got %q, %v, want %q", got, err, tc.want)
			}
		})
	}
	if _, err := snapshotSchema(filepath.Join(t.TempDir(), "gone.sql")); err == nil {
		t.Error("no error for a snapshot that isn't there")
	}
}
