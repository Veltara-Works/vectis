package api

import (
	"strings"
	"testing"
)

func TestValidLocalPart(t *testing.T) {
	for _, s := range []string{"bob", "john.doe", "info+tag", "a..b", "o'brien", strings.Repeat("a", 64)} {
		if !validLocalPart(s) {
			t.Errorf("validLocalPart(%q) = false, want true", s)
		}
	}
	for _, s := range []string{"", ".", "..", "a/b", "../victim.example/bob", "../../backups", `a\b`, "a b", "a\nb", strings.Repeat("a", 65)} {
		if validLocalPart(s) {
			t.Errorf("validLocalPart(%q) = true, want false", s)
		}
	}
}

func TestProvisionMaildir_RefusesUnsafeName(t *testing.T) {
	s := &Server{logger: discardLogger()}
	if got := s.provisionMaildir("attacker.example", "../victim.example/bob"); got != "" {
		t.Errorf("provisionMaildir returned %q for an unsafe name, want nothing created", got)
	}
}
