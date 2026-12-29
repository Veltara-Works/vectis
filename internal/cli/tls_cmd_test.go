package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	vectistls "github.com/Veltara-Works/vectis/internal/tls"
	"github.com/spf13/cobra"
)

func TestCertStatusText(t *testing.T) {
	now := time.Now()
	day := 24 * time.Hour
	info := func(left time.Duration, change func(*vectistls.CertInfo)) *vectistls.CertInfo {
		c := &vectistls.CertInfo{Subject: "mail.example.com", Issuer: "R12", NotBefore: now.Add(left - 90*day), NotAfter: now.Add(left), IsExpired: left < 0, DaysLeft: int(left / day)}
		if change != nil {
			change(c)
		}
		return c
	}
	tests := []struct {
		name   string
		status certStatus
		want   []string
	}{
		{"valid", certStatus{Service: "web", Info: info(62*day, nil)}, []string{"web:       ✓  CN=mail.example.com  issuer=R12  expires=", "days_left=62\n"}},
		{"expiring", certStatus{Service: "smtp", Info: info(9*day, nil)}, []string{"smtp:      ! expiring soon  CN="}},
		{"expired and therefore untrusted", certStatus{Service: "imap", Info: info(-day, nil), Untrusted: "certificate has expired"}, []string{"✗ EXPIRED  CN="}},
		{"temporary", certStatus{Service: "imap", Info: info(6*day, func(c *vectistls.CertInfo) { c.Temporary = true })}, []string{"! temporary  CN=", "stands in until there is a real certificate"}},
		{"own certificate authority", certStatus{Service: "web", Info: info(62*day, nil), Untrusted: "certificate signed by unknown authority"},
			[]string{"! not trusted by this machine  CN=", "\n             certificate signed by unknown authority\n"}},
		{"no answer", certStatus{Service: "web", Error: "connection refused"}, []string{"web:       ✗ connection refused\n"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.status.text(now)
			for _, want := range tt.want {
				if !strings.Contains(got, want) {
					t.Errorf("got %q, want it to contain %q", got, want)
				}
			}
		})
	}
}

// In the cert-extractor container there is no config.yaml and nothing listens on
// localhost: there, `vectis tls status` shows the file the mail services read.
func TestTLSStatusReadsTheFileWithoutConfig(t *testing.T) {
	dir := t.TempDir()
	if err := vectistls.GenerateSelfSigned(dir, "mail.example.com"); err != nil {
		t.Fatal(err)
	}
	run := func(configDir string) (string, error) {
		cmd := &cobra.Command{}
		cmd.Flags().Bool("json", true, "")
		cmd.Flags().String("config-dir", configDir, "")
		cmd.Flags().StringVar(&tlsCertDir, "cert-dir", dir, "")
		cmd.SetContext(t.Context())
		statuses, err := publicCertStatuses(cmd)
		out, _ := json.Marshal(statuses)
		return string(out), err
	}
	got, err := run(t.TempDir())
	if err != nil || !strings.HasPrefix(got, `[{"service":"mail","info":{"path":"`+dir) || !strings.Contains(got, `"subject":"mail.example.com"`) {
		t.Errorf("without a config.yaml: %s, %v; want the file", got, err)
	}

	// With a config.yaml it asks the services instead.
	conf := t.TempDir()
	if err := os.WriteFile(filepath.Join(conf, "config.yaml"), []byte("hostname: mail.example.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err = run(conf)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"service":"web"`, `"service":"smtp"`, `"service":"imap"`} {
		if !strings.Contains(got, want) {
			t.Errorf("with a config.yaml: %s, want %s", got, want)
		}
	}

	// An unreadable config.yaml is an error, not a reason to look elsewhere.
	if err := os.WriteFile(filepath.Join(conf, "config.yaml"), []byte("hostname: [\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := run(conf); err == nil {
		t.Errorf("broken config.yaml: %s, want an error", got)
	}
}
