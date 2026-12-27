package api

import "testing"

func TestOverStarterLimits(t *testing.T) {
	for _, tc := range []struct {
		domains, crowded int
		want             bool
	}{
		{0, 0, false},
		{3, 0, false}, // exactly what Starter includes
		{4, 0, true},
		{1, 1, true},
		{4, 2, true},
	} {
		if got := overStarterLimits(tc.domains, tc.crowded); got != tc.want {
			t.Errorf("%d domains, %d with too many mailboxes: got %v, want %v", tc.domains, tc.crowded, got, tc.want)
		}
	}
}
