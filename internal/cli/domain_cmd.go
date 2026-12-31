package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/spf13/cobra"
	"github.com/valkey-io/valkey-go"

	"github.com/Veltara-Works/vectis/internal/config"
	"github.com/Veltara-Works/vectis/internal/database"
	"github.com/Veltara-Works/vectis/internal/dkim"
	"github.com/Veltara-Works/vectis/internal/logging"
	"github.com/Veltara-Works/vectis/internal/repository"
)

var domainCmd = &cobra.Command{
	Use:   "domain",
	Short: "Domain management commands",
}

var domainAddCmd = &cobra.Command{
	Use:   "add",
	Short: "Add a new domain",
	RunE:  runDomainAdd,
}

var domainListCmd = &cobra.Command{
	Use:   "list",
	Short: "List all domains",
	RunE:  runDomainList,
}

var domainRemoveCmd = &cobra.Command{
	Use:   "remove",
	Short: "Remove a domain (must have no mailboxes or aliases)",
	Long: "Remove a domain. Refuses if the domain still has mailboxes or aliases " +
		"(remove those first), mirroring the API. Destructive — requires --confirm.",
	RunE: runDomainRemove,
}

var (
	domainName          string
	domainSpamThres     float64
	domainMaxMbox       int
	domainNoDKIM        bool
	domainActiveOnly    bool
	domainRemoveName    string
	domainRemoveConfirm bool
)

// domainDeleteBlockReason returns a human-readable reason a domain cannot be
// removed while dependent objects still exist, mirroring the API's Spec-A
// refusal (409 DOMAIN_HAS_MAILBOXES / DOMAIN_HAS_ALIASES). It returns "" when
// the domain is safe to delete.
func domainDeleteBlockReason(mailboxCount, aliasCount int) string {
	switch {
	case mailboxCount > 0 && aliasCount > 0:
		return fmt.Sprintf("it still has %d mailbox(es) and %d alias(es)", mailboxCount, aliasCount)
	case mailboxCount > 0:
		return fmt.Sprintf("it still has %d mailbox(es)", mailboxCount)
	case aliasCount > 0:
		return fmt.Sprintf("it still has %d alias(es)", aliasCount)
	default:
		return ""
	}
}

// spamThresholdFlagRemoved explains the retired --spam-threshold flag. Until
// v0.1.50 it stored a per-domain threshold that was never applied. It is now
// a working Pro override, set through the licence-checked API, which also
// rewrites the Rspamd config; the CLI writes to the database directly and
// would do neither.
const spamThresholdFlagRemoved = `Error: --spam-threshold is no longer accepted here.
New domains use the system-wide rspamd.spam_threshold in config.yaml.
A per-domain override is a Pro setting: set it in the admin UI (Domains, then
Edit spam) or with PATCH /api/v1/domains/{id} {"spam_threshold": 6.0}.`

func runDomainAdd(cmd *cobra.Command, args []string) error {
	if domainName == "" {
		fmt.Fprintln(cmd.ErrOrStderr(), "Error: --name is required")
		os.Exit(2)
	}
	if cmd.Flags().Changed("spam-threshold") {
		fmt.Fprintln(cmd.ErrOrStderr(), spamThresholdFlagRemoved)
		os.Exit(2)
	}
	if !repository.ValidDomainName(domainName) {
		fmt.Fprintf(cmd.ErrOrStderr(), "Error: %q is not a valid domain name\n", domainName)
		os.Exit(1)
	}

	domainName = strings.ToLower(domainName)

	pool, secrets, cleanup := connectDB(cmd)
	defer cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	jsonOutput, _ := cmd.Flags().GetBool("json")

	repo := repository.NewDomainRepo(pool)

	// Check uniqueness.
	existing, _ := repo.GetByName(ctx, domainName)
	if existing != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "Error: domain %s already exists\n", domainName)
		os.Exit(1)
	}
	before, err := readDomainData(ctx, pool)
	if err != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "Error: %s\n", err)
		os.Exit(1)
	}

	// Create domain.
	input := repository.DomainCreate{Name: domainName}
	if domainMaxMbox > 0 {
		input.MaxMailboxes = &domainMaxMbox
	}

	domain, err := repo.Create(ctx, input)
	if err != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "Error: %s\n", err)
		os.Exit(1)
	}

	// Generate DKIM keys unless --no-dkim.
	var kp *dkim.KeyPair
	if !domainNoDKIM && secrets.DKIM.KeyBasePath != "" {
		selector := dkim.DefaultSelector()
		kp, err = dkim.GenerateKey(secrets.DKIM.KeyBasePath, domainName, selector)
		if err != nil {
			fmt.Fprintf(cmd.ErrOrStderr(), "Warning: DKIM key generation failed: %s\n", err)
		} else {
			keyPath := kp.KeyPath
			repo.Update(ctx, domain.ID, repository.DomainUpdate{
				DKIMSelector: &selector,
				DKIMKeyPath:  &keyPath,
			})
			domain, _ = repo.GetByID(ctx, domain.ID)
		}
	}
	applyErr := applyDomainChange(ctx, cmd, pool, before)

	if jsonOutput {
		out, _ := json.MarshalIndent(domain, "", "  ")
		fmt.Fprintln(cmd.OutOrStdout(), string(out))
	} else {
		fmt.Fprintf(cmd.OutOrStdout(), "Domain %s created.\n", domainName)

		if kp != nil {
			fmt.Fprintln(cmd.OutOrStdout())
			fmt.Fprintln(cmd.OutOrStdout(), "Add this DNS TXT record for DKIM:")
			fmt.Fprintf(cmd.OutOrStdout(), "  Name:  %s\n", kp.DNSName())
			fmt.Fprintf(cmd.OutOrStdout(), "  Value: %s\n", kp.DNSRecord())
			fmt.Fprintln(cmd.OutOrStdout())
			fmt.Fprintln(cmd.OutOrStdout(), "Also ensure these DNS records exist:")
			fmt.Fprintf(cmd.OutOrStdout(), "  SPF:   %s\n", dkim.SPFRecord(""))
			fmt.Fprintf(cmd.OutOrStdout(), "  DMARC: %s\n", dkim.DMARCRecord(domainName))
		}
	}
	if applyErr != nil {
		effect := ""
		if kp != nil {
			effect = ", so mail from " + domainName + " is not DKIM-signed yet"
		}
		fmt.Fprintf(cmd.ErrOrStderr(), "\nWarning: the mail filter was not updated%s: %s\n", effect, applyErr)
	}
	return nil
}

func runDomainList(cmd *cobra.Command, args []string) error {
	pool, _, cleanup := connectDB(cmd)
	defer cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	jsonOutput, _ := cmd.Flags().GetBool("json")

	repo := repository.NewDomainRepo(pool)
	var activeFilter *bool
	if domainActiveOnly {
		t := true
		activeFilter = &t
	}

	domains, err := repo.List(ctx, activeFilter)
	if err != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "Error: %s\n", err)
		os.Exit(1)
	}

	if jsonOutput {
		out, _ := json.MarshalIndent(domains, "", "  ")
		fmt.Fprintln(cmd.OutOrStdout(), string(out))
		return nil
	}

	if len(domains) == 0 {
		fmt.Fprintln(cmd.OutOrStdout(), "No domains found.")
		return nil
	}

	fmt.Fprintf(cmd.OutOrStdout(), "%-30s %-8s %-8s %-14s %s\n",
		"Name", "Active", "DKIM", "Selector", "Created")
	fmt.Fprintln(cmd.OutOrStdout(), "────────────────────────────────────────────────────────────────────────")
	for _, d := range domains {
		dkimStatus := "no"
		if d.DKIMKeyPath != nil && *d.DKIMKeyPath != "" {
			dkimStatus = "yes"
		}
		active := "yes"
		if !d.Active {
			active = "no"
		}
		fmt.Fprintf(cmd.OutOrStdout(), "%-30s %-8s %-8s %-14s %s\n",
			d.Name, active, dkimStatus, d.DKIMSelector, d.CreatedAt.Format("2006-01-02"))
	}
	return nil
}

func runDomainRemove(cmd *cobra.Command, args []string) error {
	if domainRemoveName == "" {
		fmt.Fprintln(cmd.ErrOrStderr(), "Error: --name is required")
		os.Exit(2)
	}

	pool, _, cleanup := connectDB(cmd)
	defer cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	jsonOutput, _ := cmd.Flags().GetBool("json")

	repo := repository.NewDomainRepo(pool)

	domain, err := repo.GetByName(ctx, domainRemoveName)
	if err != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "Error: %s\n", err)
		os.Exit(1)
	}
	if domain == nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "Error: domain %s not found\n", domainRemoveName)
		os.Exit(1)
	}

	// Spec A: refuse to remove a domain that still owns mailboxes or aliases,
	// matching handleDeleteDomain (409). Prevents orphaned rows and surprise
	// cascades from the CLI.
	mailboxCount, err := repo.CountMailboxes(ctx, domain.ID)
	if err != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "Error: %s\n", err)
		os.Exit(1)
	}
	aliasCount, err := repo.CountAliases(ctx, domain.ID)
	if err != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "Error: %s\n", err)
		os.Exit(1)
	}
	if reason := domainDeleteBlockReason(mailboxCount, aliasCount); reason != "" {
		fmt.Fprintf(cmd.ErrOrStderr(), "Error: cannot remove domain %s: %s. Remove them first.\n",
			domainRemoveName, reason)
		os.Exit(1)
	}

	if !domainRemoveConfirm {
		fmt.Fprintln(cmd.ErrOrStderr(), "Error: removing a domain is destructive. Re-run with --confirm to proceed.")
		os.Exit(1)
	}

	before, err := readDomainData(ctx, pool)
	if err != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "Error: %s\n", err)
		os.Exit(1)
	}
	deleted, err := repo.Delete(ctx, domain.ID)
	if err != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "Error: %s\n", err)
		os.Exit(1)
	}
	if !deleted {
		fmt.Fprintf(cmd.ErrOrStderr(), "Error: domain %s not found\n", domainRemoveName)
		os.Exit(1)
	}
	applyErr := applyDomainChange(ctx, cmd, pool, before)

	if jsonOutput {
		out, _ := json.MarshalIndent(map[string]string{
			"message": "Domain removed",
			"domain":  domainRemoveName,
		}, "", "  ")
		fmt.Fprintln(cmd.OutOrStdout(), string(out))
	} else {
		fmt.Fprintf(cmd.OutOrStdout(), "Domain %s removed.\n", domainRemoveName)
	}
	if applyErr != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "Warning: the mail filter still lists %s: %s\n", domainRemoveName, applyErr)
	}
	return nil
}

// composePostgresHost is the compose service name secrets.yaml ships with.
const composePostgresHost = "postgres"

// cliDBHost returns the address the CLI dials for Postgres. The service name
// only resolves on the Docker data network, so on the host it fails to resolve
// (every fresh install) or follows a hand-added /etc/hosts pin that goes stale
// when containers are recreated. Ask Docker where the container is now. Inside
// a container there is no docker binary, so the service name is kept; a custom
// database host is never touched.
func cliDBHost(configured string) string {
	return cliServiceHost(configured, composePostgresHost)
}

// cliServiceHost is cliDBHost for any compose service; its container is named
// vectis-<service>.
func cliServiceHost(configured, service string) string {
	if configured != service {
		return configured
	}
	// Bounded: callers' database timeouts only start after this returns.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "docker", "inspect", "--format",
		"{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}", "vectis-"+service).Output()
	if err != nil {
		return configured
	}
	if ips := strings.Fields(string(out)); len(ips) > 0 {
		return ips[0]
	}
	return configured
}

// cliValkey connects to Valkey, which holds the admin sessions and the sending
// counts. The caller closes the client.
func cliValkey(secrets *config.VectisSecrets, logger *slog.Logger) (valkey.Client, error) {
	return database.NewValkeyClient(database.ValkeyConfig{
		Host: cliServiceHost(secrets.Valkey.Host, "valkey"), Port: secrets.Valkey.Port, Password: secrets.Valkey.Password,
	}, logger)
}

// connectDB creates a DB pool from secrets.yaml and returns it with a cleanup function.
// If the calling command defines a --db-host flag and the caller passes a non-empty
// value, that value overrides secrets.Database.Host for the connection (useful when
// running the CLI from the host but Postgres is reachable via a Docker bridge IP).
// Commands that don't define the flag get the no-op default.
// openPool builds a pgx pool from the database section of the loaded secrets.
// dbHost overrides secrets.Database.Host when non-empty (the CLI --db-host
// flag); pass "" to use the configured host. Centralises the ConfigFromSecrets
// field mapping that the CLI's DB entry points would otherwise each repeat.
func openPool(ctx context.Context, secrets *config.VectisSecrets, dbHost string, logger *slog.Logger) (*pgxpool.Pool, error) {
	if dbHost == "" {
		dbHost = cliDBHost(secrets.Database.Host)
	}
	dbCfg := database.ConfigFromSecrets(
		dbHost, secrets.Database.Port, secrets.Database.Name,
		secrets.Database.APIUser, secrets.Database.APIPassword,
	)
	return database.NewPool(ctx, dbCfg, logger)
}

func connectDB(cmd *cobra.Command) (*pgxpool.Pool, *config.VectisSecrets, func()) {
	secrets, err := loadSecrets(cmd)
	if err != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "Error: %s\n", err)
		os.Exit(1)
	}

	logger := logging.NewLogger("warn")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)

	dbHost, _ := cmd.Flags().GetString("db-host")
	pool, err := openPool(ctx, secrets, dbHost, logger)
	cancel()
	if err != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "Error: database connection failed: %s\n", err)
		os.Exit(1)
	}

	return pool, secrets, func() { pool.Close() }
}

func init() {
	domainAddCmd.Flags().StringVar(&domainName, "name", "", "Domain name (required)")
	domainAddCmd.Flags().Float64Var(&domainSpamThres, "spam-threshold", 0, "Removed in v0.1.50 (now a Pro API setting)")
	_ = domainAddCmd.Flags().MarkHidden("spam-threshold")
	domainAddCmd.Flags().IntVar(&domainMaxMbox, "max-mailboxes", 0, "Maximum number of mailboxes")
	domainAddCmd.Flags().BoolVar(&domainNoDKIM, "no-dkim", false, "Skip DKIM key generation")
	domainListCmd.Flags().BoolVar(&domainActiveOnly, "active-only", false, "Show only active domains")
	domainRemoveCmd.Flags().StringVar(&domainRemoveName, "name", "", "Domain name to remove (required)")
	domainRemoveCmd.Flags().BoolVar(&domainRemoveConfirm, "confirm", false, "Confirm destructive removal")

	domainCmd.AddCommand(domainAddCmd)
	domainCmd.AddCommand(domainListCmd)
	domainCmd.AddCommand(domainRemoveCmd)
	RootCmd.AddCommand(domainCmd)
}
