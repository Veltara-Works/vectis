package cli

import (
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/Veltara-Works/vectis/internal/config"
	"github.com/Veltara-Works/vectis/internal/engine"
	vectistls "github.com/Veltara-Works/vectis/internal/tls"
)

var tlsCustom vectistls.CustomOptions

// tlsCopyCustomCmd runs in the cert-extractor container.
var tlsCopyCustomCmd = &cobra.Command{
	Use:   "copy-custom",
	Short: "Keep the services on the certificate of tls.provider custom",
	Long: `Copy the certificate and key of tls.provider custom to where web, SMTP and
IMAP read them, now and whenever the files change, and make the services load
them. Runs until it is stopped. The cert-extractor container runs this; there is
no need to run it by hand.`,
	Hidden: true,
	RunE: func(cmd *cobra.Command, _ []string) error {
		tlsCustom.Logger = slog.New(slog.NewJSONHandler(cmd.OutOrStdout(), nil))
		ctx, cancel := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
		defer cancel()
		return vectistls.WatchCustom(ctx, tlsCustom)
	},
}

// checkOwnCert checks the files of tls.provider custom. It runs on the host, where
// they are, before the server relies on them; what the server would refuse or
// can't see is an error, what still works a warning.
func checkOwnCert(cfg *config.VectisConfig, now time.Time) (errs, warns []validateError) {
	if cfg.TLS.Provider != "custom" {
		return nil, nil
	}
	const certField, keyField = "tls.cert_path", "tls.key_path"
	for _, f := range []validateError{{certField, cfg.TLS.CertPath}, {keyField, cfg.TLS.KeyPath}} {
		if problem := ownCertPathProblem(cfg.TLS, f.Message); problem != "" {
			errs = append(errs, validateError{f.Field, problem})
		}
	}
	if len(errs) > 0 {
		return errs, nil
	}

	pair, err := vectistls.ReadPair(cfg.TLS.CertPath, cfg.TLS.KeyPath)
	if err != nil {
		field := certField
		if errors.As(err, &vectistls.KeyError{}) {
			field = keyField
		}
		return []validateError{{field, err.Error()}}, nil
	}
	if err := pair.CheckDates(now); err != nil {
		return []validateError{{certField, err.Error()}}, nil
	}

	if err := pair.Leaf.VerifyHostname(cfg.Hostname); err != nil {
		problem := "the certificate has no alternative names, so browsers and mail apps will warn about it"
		if names := strings.Join(pair.Leaf.DNSNames, ", "); names != "" {
			problem = fmt.Sprintf("the certificate is for %s, not for %s: web can't use it, and mail apps that connect to %[2]s will warn about it", names, cfg.Hostname)
		}
		warns = append(warns, validateError{certField, problem})
	}
	if info := pair.Info(now); info.ExpiresSoon(now, 14) {
		warns = append(warns, validateError{certField, fmt.Sprintf("the certificate expires on %s", info.NotAfter.UTC().Format("2 January 2006"))})
	}
	if pair.Certs == 1 && pair.Leaf.CheckSignatureFrom(pair.Leaf) != nil {
		warns = append(warns, validateError{certField, "the file holds only the server's own certificate. If you were given intermediate certificates, add them below it: many mail apps need them"})
	}
	return errs, warns
}

// blockingCertErrors returns the problems with the files of tls.provider custom that
// stop `config diff` and `config apply`. Once the server uses these files, none
// does: it keeps the certificate it has, and other changes needn't wait for a new
// one. The problems are printed as warnings then.
func blockingCertErrors(cmd *cobra.Command, cfg *config.VectisConfig) []validateError {
	errs, _ := checkOwnCert(cfg, time.Now())
	if len(errs) == 0 {
		return nil
	}
	configDir, _ := cmd.Flags().GetString("config-dir")
	live, err := os.ReadFile(filepath.Join(configDir, composeRelPath))
	if err != nil || !engine.ComposeUsesCert(live, cfg.TLS) {
		return errs
	}
	for _, e := range errs {
		fmt.Fprintf(cmd.ErrOrStderr(), "Warning: %s: %s. The server keeps the certificate it has.\n", e.Field, e.Message)
	}
	return nil
}

// ownCertPathProblem says why the cert-extractor container couldn't read a file,
// or "" if it could. It sees the file's folder only, and links just as os.Root
// does: they must be relative and stay inside.
func ownCertPathProblem(t config.TLSConfig, path string) string {
	if path == "" {
		return "required when tls.provider is custom"
	}
	if !filepath.IsAbs(path) {
		return fmt.Sprintf("must be a full path, not %q", path)
	}
	folder := ""
	for _, f := range t.CertFolders() {
		if rel, err := filepath.Rel(f, path); err == nil && !strings.HasPrefix(rel, "..") {
			folder = f
		}
	}
	if folder == "/" {
		return "must be in a folder, not directly in /"
	}
	if _, err := os.Stat(path); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return path + " doesn't exist"
		}
		return err.Error()
	}
	rel, _ := filepath.Rel(folder, path)
	file, err := os.OpenInRoot(folder, rel)
	if errors.Is(err, fs.ErrPermission) {
		return err.Error()
	}
	if err != nil {
		if target, linkErr := os.Readlink(path); linkErr == nil && filepath.IsAbs(target) {
			return fmt.Sprintf("is a link to %s, which the server can't follow: use that path instead", target)
		}
		return fmt.Sprintf("leads out of %s, the only folder the server sees: use the path of the file itself", folder)
	}
	defer file.Close()
	if info, err := file.Stat(); err == nil && info.IsDir() {
		return path + " is a folder, not a file"
	}
	return ""
}

func init() {
	f := tlsCopyCustomCmd.Flags()
	f.StringVar(&tlsCustom.CertFile, "cert", "", "Certificate file, as this container sees it")
	f.StringVar(&tlsCustom.KeyFile, "key", "", "Private key file, as this container sees it")
	f.StringVar(&tlsCustom.Hostname, "hostname", "", "Hostname for the temporary certificate")
	f.StringVar(&tlsCustom.MailDir, "mail-dir", "/etc/ssl/mail", "Where Postfix and Dovecot read the certificate")
	f.StringVar(&tlsCustom.WebDir, "web-dir", "/var/traefik/acme/custom", "Where Traefik reads the certificate")
	f.StringVar(&tlsCustom.Postfix, "reload-postfix", "vectis-postfix", "Postfix container to reload")
	f.StringVar(&tlsCustom.Dovecot, "reload-dovecot", "vectis-dovecot", "Dovecot container to reload")
	f.StringVar(&tlsCustom.Traefik, "restart-traefik", "vectis-traefik", "Traefik container to restart")
	tlsCmd.AddCommand(tlsCopyCustomCmd)
}
