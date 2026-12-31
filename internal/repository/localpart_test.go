package repository

import "testing"

func TestDeliversTo(t *testing.T) {
	for _, tc := range []struct {
		destination string
		want        bool
	}{
		{"john@example.com", true},
		{"boss@example.com, John@Example.com", true},
		{"boss@example.com", false},
		{"xjohn@example.com", false},
		{"", false},
	} {
		if got := DeliversTo(tc.destination, "john@example.com"); got != tc.want {
			t.Errorf("DeliversTo(%q): got %v, want %v", tc.destination, got, tc.want)
		}
	}
}
