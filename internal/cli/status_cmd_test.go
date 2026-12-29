package cli

import "testing"

func TestIsUp(t *testing.T) {
	tests := []struct {
		name, status, health string // as docker reports them
		want                 bool
	}{
		{"healthy", "running", "healthy", true},
		{"unhealthy", "running", "unhealthy", false},
		{"starting", "running", "starting", false},
		{"no healthcheck, running (cert-extractor)", "running", "none", true},
		{"no healthcheck, stopped", "exited", "none", false},
		{"no healthcheck, restarting", "restarting", "", false},
	}
	for _, tt := range tests {
		if got := isUp(tt.status, healthOrNone(tt.health)); got != tt.want {
			t.Errorf("%s: %v, want %v", tt.name, got, tt.want)
		}
	}
}
