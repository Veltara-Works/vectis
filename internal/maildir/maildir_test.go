package maildir

import "testing"

func TestUserDir(t *testing.T) {
	const root = "/var/vectis/mail"
	cases := []struct {
		domain, local, want string
	}{
		{"example.com", "bob", root + "/example.com/bob"},
		{"example.com", "a..b", root + "/example.com/a..b"},
		{"example.com", "..", ""},
		{"example.com", ".", ""},
		{"example.com", "", ""},
		{"example.com", "../victim.example/bob", ""},
		{"example.com", "a/b", ""},
		{"example.com", `a\b`, ""},
		{"example.com", "a\x00b", ""},
		{"..", "bob", ""},
		{"", "bob", ""},
	}
	for _, tc := range cases {
		got, ok := UserDir(root, tc.domain, tc.local)
		if got != tc.want || ok != (tc.want != "") {
			t.Errorf("UserDir(%q, %q) = %q, %v; want %q", tc.domain, tc.local, got, ok, tc.want)
		}
	}
}

func TestSafeSegment(t *testing.T) {
	// "a..b" / "..hidden" are single components with no separator — inert for
	// filepath.Join, so they stay allowed (rejecting them would skip erase).
	safe := []string{"example.com", "john.doe", "sales", "a-b_c", "info+tag", "a..b", "..hidden"}
	for _, s := range safe {
		if !SafeSegment(s) {
			t.Errorf("SafeSegment(%q) = false, want true", s)
		}
	}
	unsafe := []string{"", ".", "..", "../etc", "a/b", `a\b`, "foo/../bar"}
	for _, s := range unsafe {
		if SafeSegment(s) {
			t.Errorf("SafeSegment(%q) = true, want false", s)
		}
	}
}
