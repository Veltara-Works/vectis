package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/Veltara-Works/vectis/internal/auth"
	"github.com/Veltara-Works/vectis/internal/maildir"
	"github.com/Veltara-Works/vectis/internal/repository"
	"github.com/spf13/cobra"
)

var mailboxCmd = &cobra.Command{
	Use:   "mailbox",
	Short: "Mailbox management commands",
}

var mailboxAddCmd = &cobra.Command{
	Use:   "add",
	Short: "Add a new mailbox",
	RunE:  runMailboxAdd,
}

var mailboxListCmd = &cobra.Command{
	Use:   "list",
	Short: "List mailboxes (all domains, or a single domain with --domain)",
	RunE:  runMailboxList,
}

var mailboxRemoveCmd = &cobra.Command{
	Use:   "remove",
	Short: "Remove a mailbox by email address",
	Long: "Remove a mailbox by --email, with all its mail and filter rules. This can't be undone, so it needs\n" +
		"--confirm. With --keep-mail the mail stays on the disk: a new mailbox with the same address can take it over.",
	RunE: runMailboxRemove,
}

var (
	mailboxEmail         string
	mailboxPassword      string
	mailboxQuota         int
	mailboxDisplayName   string
	mailboxListDomain    string
	mailboxRemoveEmail   string
	mailboxRemoveConfirm bool
	mailboxKeepMail      bool
	mailboxExistingMail  string
)

// mailboxRow is the display/JSON projection of a mailbox for `mailbox list`.
// It composes the full address from local_part + domain name (the repository
// Mailbox row carries only local_part and a domain_id).
type mailboxRow struct {
	Email         string    `json:"email"`
	QuotaMB       int       `json:"quota_mb"`
	Active        bool      `json:"active"`
	SendSuspended bool      `json:"send_suspended"`
	CreatedAt     time.Time `json:"created_at"`
}

// mailboxRowsForDomain projects a domain's mailboxes into display rows,
// composing local_part@domain into the full address.
func mailboxRowsForDomain(domainName string, mboxes []repository.Mailbox) []mailboxRow {
	rows := make([]mailboxRow, 0, len(mboxes))
	for _, m := range mboxes {
		rows = append(rows, mailboxRow{
			Email:         m.LocalPart + "@" + domainName,
			QuotaMB:       m.QuotaMB,
			Active:        m.Active,
			SendSuspended: m.SendSuspended,
			CreatedAt:     m.CreatedAt,
		})
	}
	return rows
}

func runMailboxAdd(cmd *cobra.Command, args []string) error {
	if mailboxEmail == "" {
		fmt.Fprintln(cmd.ErrOrStderr(), "Error: --email is required")
		os.Exit(2)
	}
	if mailboxPassword == "" {
		fmt.Fprintln(cmd.ErrOrStderr(), "Error: --password is required")
		os.Exit(2)
	}
	if err := auth.ValidatePasswordStrength(mailboxPassword); err != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "Error: %s\n", err)
		os.Exit(2)
	}

	if mailboxExistingMail != "" && mailboxExistingMail != "keep" && mailboxExistingMail != "delete" {
		fmt.Fprintln(cmd.ErrOrStderr(), "Error: --existing-mail must be 'keep' or 'delete'")
		os.Exit(2)
	}

	localPart, domainNameStr, ok := splitEmailAddress(mailboxEmail)
	if !ok {
		fmt.Fprintln(cmd.ErrOrStderr(), "Error: --email must be in user@domain format")
		os.Exit(2)
	}

	pool, _, cleanup := connectDB(cmd)
	defer cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	jsonOutput, _ := cmd.Flags().GetBool("json")

	// Find domain.
	domainRepo := repository.NewDomainRepo(pool)
	domain, err := domainRepo.GetByName(ctx, domainNameStr)
	if err != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "Error: %s\n", err)
		os.Exit(1)
	}
	if domain == nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "Error: domain %s not found. Create it first: vectis domain add --name %s\n",
			domainNameStr, domainNameStr)
		os.Exit(1)
	}
	if !domain.Active {
		fmt.Fprintf(cmd.ErrOrStderr(), "Error: domain %s is not active\n", domainNameStr)
		os.Exit(1)
	}

	// Check uniqueness.
	mboxRepo := repository.NewMailboxRepo(pool)
	localPart = repository.NormalizeLocalPart(localPart)
	address := localPart + "@" + domain.Name
	existing, _ := mboxRepo.GetByEmail(ctx, domain.ID, localPart)
	if existing != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "Error: mailbox %s already exists\n", address)
		os.Exit(1)
	}
	alias, err := repository.NewAliasRepo(pool).TakingMailOf(ctx, domain, localPart)
	if err != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "Error: %s\n", err)
		os.Exit(1)
	}
	if alias != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "Error: %s is an alias, so this mailbox would get no mail.\nDelete the alias first, or add %s to the addresses it forwards to.\n", address, address)
		os.Exit(1)
	}

	// Mail of an earlier mailbox with this address must not turn up in the new one unasked.
	root, err := storedMailRoot()
	if err != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "Error: the mailbox isn't created: %s\n", err)
		os.Exit(1)
	}
	if mailboxExistingMail == "" {
		stored, err := maildir.HasStored(root, domain.Name, localPart)
		if err != nil {
			fmt.Fprintf(cmd.ErrOrStderr(), "Error: look for the mail of an earlier mailbox: %s\n", err)
			os.Exit(1)
		}
		if stored {
			fmt.Fprintf(cmd.ErrOrStderr(), "Error: there is still mail or a filter rule from an earlier mailbox %s.\n"+
				"Repeat the command with --existing-mail delete to delete it, or --existing-mail keep to give it to the new mailbox.\n", address)
			os.Exit(1)
		}
	}

	// Hash password.
	hash, err := auth.HashPassword(mailboxPassword)
	if err != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "Error hashing password: %s\n", err)
		os.Exit(1)
	}

	input := repository.MailboxCreate{
		DomainID:     domain.ID,
		LocalPart:    localPart,
		PasswordHash: hash,
	}
	if mailboxDisplayName != "" {
		input.DisplayName = &mailboxDisplayName
	}
	if mailboxQuota > 0 {
		input.QuotaMB = &mailboxQuota
	}

	if mailboxExistingMail == "delete" {
		if _, err := maildir.Remove(root, domain.Name, localPart); err != nil {
			fmt.Fprintf(cmd.ErrOrStderr(), "Error: delete the mail of the earlier mailbox: %s\n", err)
			os.Exit(1)
		}
	}
	mailbox, err := mboxRepo.Create(ctx, input)
	if err != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "Error: %s\n", err)
		os.Exit(1)
	}

	if jsonOutput {
		out, _ := json.MarshalIndent(mailbox, "", "  ")
		fmt.Fprintln(cmd.OutOrStdout(), string(out))
	} else {
		fmt.Fprintf(cmd.OutOrStdout(), "Mailbox %s created.\n", address)
		fmt.Fprintf(cmd.OutOrStdout(), "  Quota: %d MB\n", mailbox.QuotaMB)
		if mailbox.DisplayName != nil {
			fmt.Fprintf(cmd.OutOrStdout(), "  Name:  %s\n", *mailbox.DisplayName)
		}
	}
	return nil
}

func runMailboxList(cmd *cobra.Command, args []string) error {
	pool, _, cleanup := connectDB(cmd)
	defer cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	jsonOutput, _ := cmd.Flags().GetBool("json")

	domainRepo := repository.NewDomainRepo(pool)
	mboxRepo := repository.NewMailboxRepo(pool)

	// Resolve the set of domains to enumerate: one when --domain is given,
	// otherwise all of them (ordered by name, matching `domain list`).
	var domains []repository.Domain
	if mailboxListDomain != "" {
		d, err := domainRepo.GetByName(ctx, mailboxListDomain)
		if err != nil {
			fmt.Fprintf(cmd.ErrOrStderr(), "Error: %s\n", err)
			os.Exit(1)
		}
		if d == nil {
			fmt.Fprintf(cmd.ErrOrStderr(), "Error: domain %s not found\n", mailboxListDomain)
			os.Exit(1)
		}
		domains = []repository.Domain{*d}
	} else {
		list, err := domainRepo.List(ctx, nil)
		if err != nil {
			fmt.Fprintf(cmd.ErrOrStderr(), "Error: %s\n", err)
			os.Exit(1)
		}
		domains = list
	}

	rows := []mailboxRow{}
	for _, d := range domains {
		mboxes, err := mboxRepo.ListByDomain(ctx, d.ID)
		if err != nil {
			fmt.Fprintf(cmd.ErrOrStderr(), "Error: %s\n", err)
			os.Exit(1)
		}
		rows = append(rows, mailboxRowsForDomain(d.Name, mboxes)...)
	}

	if jsonOutput {
		out, _ := json.MarshalIndent(rows, "", "  ")
		fmt.Fprintln(cmd.OutOrStdout(), string(out))
		return nil
	}

	if len(rows) == 0 {
		fmt.Fprintln(cmd.OutOrStdout(), "No mailboxes found.")
		return nil
	}

	fmt.Fprintf(cmd.OutOrStdout(), "%-34s %-9s %-8s %-11s %s\n",
		"Email", "Quota", "Active", "Sending", "Created")
	fmt.Fprintln(cmd.OutOrStdout(), "──────────────────────────────────────────────────────────────────────────────")
	for _, r := range rows {
		active := "yes"
		if !r.Active {
			active = "no"
		}
		sending := "ok"
		if r.SendSuspended {
			sending = "suspended"
		}
		fmt.Fprintf(cmd.OutOrStdout(), "%-34s %-9s %-8s %-11s %s\n",
			r.Email, fmt.Sprintf("%d MB", r.QuotaMB), active, sending, r.CreatedAt.Format("2006-01-02"))
	}
	return nil
}

// storedMailRoot returns the folder with everybody's mail. Inside the api container
// that is /var/vectis/mail. On the host it is a Docker volume, and /var/vectis/mail
// is an empty folder: using that one would look as if nobody had any mail.
func storedMailRoot() (string, error) {
	if _, err := os.Stat("/.dockerenv"); err == nil {
		if _, err := exec.LookPath("docker"); err != nil {
			return "/var/vectis/mail", nil
		}
	}
	out, err := exec.Command("docker", "volume", "inspect", "-f", "{{.Mountpoint}}", "vectis_mail-data").Output()
	if err != nil {
		return "", fmt.Errorf("find the folder with the mail (docker volume inspect vectis_mail-data): %w", err)
	}
	p := strings.TrimSpace(string(out))
	if !filepath.IsAbs(p) {
		return "", fmt.Errorf("find the folder with the mail: docker answered %q", p)
	}
	return p, nil
}

// splitEmailAddress splits user@domain into its parts, reporting ok=false for
// anything that is not exactly one non-empty local part and one non-empty
// domain. A second '@' (e.g. "a@b@c") is rejected so the domain half can't
// silently carry one.
func splitEmailAddress(email string) (local, domain string, ok bool) {
	local, domain, found := strings.Cut(email, "@")
	if !found || local == "" || domain == "" || strings.Contains(domain, "@") {
		return "", "", false
	}
	return local, domain, true
}

func runMailboxRemove(cmd *cobra.Command, args []string) error {
	if mailboxRemoveEmail == "" {
		fmt.Fprintln(cmd.ErrOrStderr(), "Error: --email is required")
		os.Exit(2)
	}
	localPart, domainNameStr, ok := splitEmailAddress(mailboxRemoveEmail)
	if !ok {
		fmt.Fprintln(cmd.ErrOrStderr(), "Error: --email must be in user@domain format")
		os.Exit(2)
	}

	pool, _, cleanup := connectDB(cmd)
	defer cleanup()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	jsonOutput, _ := cmd.Flags().GetBool("json")

	domainRepo := repository.NewDomainRepo(pool)
	domain, err := domainRepo.GetByName(ctx, domainNameStr)
	if err != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "Error: %s\n", err)
		os.Exit(1)
	}
	if domain == nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "Error: domain %s not found\n", domainNameStr)
		os.Exit(1)
	}

	mboxRepo := repository.NewMailboxRepo(pool)
	mailbox, err := mboxRepo.GetByEmail(ctx, domain.ID, localPart)
	if err != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "Error: %s\n", err)
		os.Exit(1)
	}
	if mailbox == nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "Error: mailbox %s not found\n", mailboxRemoveEmail)
		os.Exit(1)
	}

	if !mailboxRemoveConfirm {
		fmt.Fprintln(cmd.ErrOrStderr(), "Error: removing a mailbox is destructive. Re-run with --confirm to proceed.")
		os.Exit(1)
	}

	// Before anything is deleted: a mailbox without its mail can't be undone either.
	var root string
	if !mailboxKeepMail {
		if root, err = storedMailRoot(); err != nil {
			fmt.Fprintf(cmd.ErrOrStderr(), "Error: nothing is removed: %s\n"+
				"With --keep-mail the mailbox is removed without its mail.\n", err)
			os.Exit(1)
		}
	}

	deleted, err := mboxRepo.Delete(ctx, mailbox.ID)
	if err != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "Error: %s\n", err)
		os.Exit(1)
	}
	if !deleted {
		fmt.Fprintf(cmd.ErrOrStderr(), "Error: mailbox %s not found\n", mailboxRemoveEmail)
		os.Exit(1)
	}

	// After the mailbox itself, so that no new mail arrives in between.
	mailDeleted := false
	if !mailboxKeepMail {
		if mailDeleted, err = maildir.Remove(root, domain.Name, mailbox.LocalPart); err != nil {
			fmt.Fprintf(cmd.ErrOrStderr(), "Error: the mailbox %s is removed, but not its mail in %s: %s\n",
				mailboxRemoveEmail, filepath.Join(root, domain.Name, mailbox.LocalPart), err)
			os.Exit(1)
		}
	}

	if jsonOutput {
		out, _ := json.MarshalIndent(map[string]any{
			"message":      "Mailbox removed",
			"mailbox":      mailboxRemoveEmail,
			"mail_deleted": mailDeleted,
		}, "", "  ")
		fmt.Fprintln(cmd.OutOrStdout(), string(out))
		return nil
	}
	fmt.Fprintf(cmd.OutOrStdout(), "Mailbox %s removed.\n", mailboxRemoveEmail)
	switch {
	case mailboxKeepMail:
		fmt.Fprintln(cmd.OutOrStdout(), "Any mail and filter rules it had are still on the disk.")
	case mailDeleted:
		fmt.Fprintln(cmd.OutOrStdout(), "Its mail and filter rules are deleted.")
	default:
		fmt.Fprintf(cmd.OutOrStdout(), "It had no mail in %s.\n", root)
	}
	return nil
}

func init() {
	mailboxAddCmd.Flags().StringVar(&mailboxEmail, "email", "", "Email address (user@domain, required)")
	mailboxAddCmd.Flags().StringVar(&mailboxPassword, "password", "", "Mailbox password (required)")
	mailboxAddCmd.Flags().IntVar(&mailboxQuota, "quota", 0, "Quota in MB (default: 1024)")
	mailboxAddCmd.Flags().StringVar(&mailboxDisplayName, "display-name", "", "Display name")
	mailboxAddCmd.Flags().StringVar(&mailboxExistingMail, "existing-mail", "", "If an earlier mailbox left mail: 'delete' it, or 'keep' it for the new mailbox")
	mailboxListCmd.Flags().StringVar(&mailboxListDomain, "domain", "", "Only list mailboxes for this domain (default: all domains)")
	mailboxRemoveCmd.Flags().StringVar(&mailboxRemoveEmail, "email", "", "Email address to remove (user@domain, required)")
	mailboxRemoveCmd.Flags().BoolVar(&mailboxRemoveConfirm, "confirm", false, "Confirm destructive removal")
	mailboxRemoveCmd.Flags().BoolVar(&mailboxKeepMail, "keep-mail", false, "Leave the mail and filter rules on the disk")

	mailboxCmd.AddCommand(mailboxAddCmd)
	mailboxCmd.AddCommand(mailboxListCmd)
	mailboxCmd.AddCommand(mailboxRemoveCmd)
	RootCmd.AddCommand(mailboxCmd)
}
