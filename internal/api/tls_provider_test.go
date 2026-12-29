package api

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Veltara-Works/vectis/internal/config"
)

// TestTLSProviderFollowsConfig pins that the api sees a certificate provider
// that `vectis config apply` changed, without a restart (#432).
func TestTLSProviderFollowsConfig(t *testing.T) {
	dir := t.TempDir()
	atStart := &config.VectisConfig{}
	atStart.TLS.Provider = "letsencrypt"
	s := &Server{cfg: atStart, configDir: dir}

	for _, tt := range []struct{ name, file, want string }{
		{"no file", "", "letsencrypt"},
		{"changed", "tls:\n  provider: custom\n", "custom"},
		{"switched off", "tls:\n  provider: \"\"\n", ""},
		{"being edited", "tls: [\n", "letsencrypt"},
	} {
		if tt.file != "" {
			if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte(tt.file), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if got := s.tlsProvider(); got != tt.want {
			t.Errorf("%s: provider = %q, want %q", tt.name, got, tt.want)
		}
	}
}
