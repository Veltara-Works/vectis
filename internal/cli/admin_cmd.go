package cli

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/Veltara-Works/vectis/internal/auth"
	"github.com/Veltara-Works/vectis/internal/config"
	"github.com/Veltara-Works/vectis/internal/database"
	"github.com/Veltara-Works/vectis/internal/logging"
	"github.com/Veltara-Works/vectis/internal/repository"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/spf13/cobra"
)

var adminCmd = &cobra.Command{
	Use:   "admin",
	Short: "Administrator account commands",
}

var adminInitCmd = &cobra.Command{
	Use:   "init",
	Short: "Create the initial admin account from secrets.yaml (idempotent)",
	Long: `Reads admin_email / admin_password from secrets.yaml and seeds the
initial admin account. If an account with that email already exists, does
nothing. If admin_password is still the default placeholder, generates a
random 16-character password and prints it to stdout.

Intended to run inside a one-shot vectis-api container on the vectis-data
network (postgres is not reachable from the host in normal installs).`,
	RunE: runAdminInit,
}

var adminResetPasswordCmd = &cobra.Command{
	Use:   "reset-password [email]",
	Short: "Reset an admin's password (generates a new one by default)",
	Long: `Generates a new random password for the given admin and overwrites
the stored hash. If [email] is omitted, uses secrets.yaml's admin_email.
The admin is signed out everywhere; their API keys keep working.

If the admin has lost their authenticator app too, add --disable-totp. It
turns two-factor sign-in (TOTP) off, so the new password is enough to sign
in. They can set it up again on the Admins page.

This is the recovery path for the case where a first install already
seeded an admin account and the generated password was lost — for
example when running the installer inside a VPS-provider web terminal
that truncates scrollback.

Run as a one-shot 'docker run' (NOT 'docker compose run' — see note below):
  docker run --rm \
    --network vectis_vectis-data \
    -v /etc/vectis:/etc/vectis:ro \
    --entrypoint vectis \
    ghcr.io/veltara-works/vectis-api:latest \
    admin reset-password <email>

Why not 'docker compose run --rm api ...'? Compose's transient run
container takes the service's network aliases, which forces compose to
temporarily detach the live vectis-api container from the service's
'internal: true' networks. If the transient container then fails to
attach (which happens whenever the same alias is already in use, among
other races), compose exits without re-attaching the live container —
leaving vectis-api stranded off vectis_vectis-data and unable to reach
postgres until 'docker network connect' runs by hand. Confirmed live
on prod 2026-04-27 (deferred-items.md §11). The 'docker run' form
above sidesteps the compose layer entirely and is safe to repeat.`,
	RunE: runAdminResetPassword,
}

func runAdminInit(cmd *cobra.Command, args []string) error {
	configDir, _ := cmd.Flags().GetString("config-dir")

	_, secrets, err := config.LoadAll(configDir)
	if err != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "Error: %s\n", err)
		os.Exit(1)
	}

	logger := logging.NewLogger("warn")
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	dbCfg := database.ConfigFromSecrets(
		cliDBHost(secrets.Database.Host), secrets.Database.Port, secrets.Database.Name,
		secrets.Database.APIUser, secrets.Database.APIPassword,
	)
	pool, err := database.NewPool(ctx, dbCfg, logger)
	if err != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "Error: cannot connect to database: %s\n", err)
		os.Exit(1)
	}
	defer pool.Close()

	adminRepo := repository.NewAdminRepo(pool)
	existing, _ := adminRepo.GetByEmail(ctx, secrets.API.AdminEmail)
	if existing != nil {
		fmt.Fprintf(cmd.OutOrStdout(), "admin account %s already exists — nothing to do\n", secrets.API.AdminEmail)
		return nil
	}

	password := secrets.API.AdminPassword
	generated := false
	if password == "" || password == "CHANGE_ME_admin_password" {
		var err error
		password, err = generateRandomPassword(16)
		if err != nil {
			fmt.Fprintf(cmd.ErrOrStderr(), "Error generating password: %s\n", err)
			os.Exit(1)
		}
		generated = true
	} else if err := auth.ValidatePasswordStrength(password); err != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "Error: admin_password in secrets.yaml: %s\n", err)
		os.Exit(1)
	}

	hash, err := auth.HashPassword(password)
	if err != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "Error hashing password: %s\n", err)
		os.Exit(1)
	}

	if _, err := adminRepo.Create(ctx, repository.AdminCreate{
		Email:        secrets.API.AdminEmail,
		PasswordHash: hash,
		Role:         auth.RoleSuperAdmin,
	}); err != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "Error creating admin: %s\n", err)
		os.Exit(1)
	}

	fmt.Fprintf(cmd.OutOrStdout(), "admin_email=%s\n", secrets.API.AdminEmail)
	if generated {
		fmt.Fprintf(cmd.OutOrStdout(), "admin_password=%s\n", password)
		fmt.Fprintln(cmd.OutOrStdout(), "# password was generated — store it securely and change after first login")
	}
	return nil
}

func runAdminResetPassword(cmd *cobra.Command, args []string) error {
	configDir, _ := cmd.Flags().GetString("config-dir")

	_, secrets, err := config.LoadAll(configDir)
	if err != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "Error: %s\n", err)
		os.Exit(1)
	}

	email := secrets.API.AdminEmail
	if len(args) > 0 {
		email = args[0]
	}

	logger := logging.NewLogger("warn")
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	dbCfg := database.ConfigFromSecrets(
		cliDBHost(secrets.Database.Host), secrets.Database.Port, secrets.Database.Name,
		secrets.Database.APIUser, secrets.Database.APIPassword,
	)
	pool, err := database.NewPool(ctx, dbCfg, logger)
	if err != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "Error: cannot connect to database: %s\n", err)
		os.Exit(1)
	}
	defer pool.Close()

	adminRepo := repository.NewAdminRepo(pool)
	existing, _ := adminRepo.GetByEmail(ctx, email)
	if existing == nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "Error: no admin with email %q\n", email)
		os.Exit(1)
	}

	password, err := generateRandomPassword(16)
	if err != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "Error generating password: %s\n", err)
		os.Exit(1)
	}
	hash, err := auth.HashPassword(password)
	if err != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "Error hashing password: %s\n", err)
		os.Exit(1)
	}

	update := repository.AdminUpdate{PasswordHash: &hash}
	disableTOTP, _ := cmd.Flags().GetBool("disable-totp")
	if disableTOTP {
		update.TOTPSecret, update.TOTPEnabled = new(string), new(bool)
	}
	if _, err := adminRepo.Update(ctx, existing.ID, update); err != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "Error updating admin: %s\n", err)
		os.Exit(1)
	}

	fmt.Fprintf(cmd.OutOrStdout(), "admin_email=%s\n", email)
	fmt.Fprintf(cmd.OutOrStdout(), "admin_password=%s\n", password)
	fmt.Fprintln(cmd.OutOrStdout(), "# new password — save this before closing your terminal")
	if disableTOTP {
		fmt.Fprintln(cmd.OutOrStdout(), "# two-factor sign-in (TOTP) is off — set it up again on the Admins page")
	} else if existing.TOTPEnabled {
		fmt.Fprintln(cmd.OutOrStdout(), "# signing in still needs a TOTP code — if the authenticator app is lost, repeat this with --disable-totp")
	}

	// After the change, unlike in the dashboard: this command is the way back
	// in, so it has to work even when Valkey doesn't.
	if err := endAdminSignIns(ctx, pool, secrets, logger, existing.ID); err != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "Warning: earlier sign-ins of this admin still work: %s\n", err)
		fmt.Fprintln(cmd.ErrOrStderr(), "To end them, sign in and choose Revoke All Sessions on the Sessions page.")
	}
	return nil
}

// endAdminSignIns ends an admin's sessions and unused password reset links.
func endAdminSignIns(ctx context.Context, pool *pgxpool.Pool, secrets *config.VectisSecrets, logger *slog.Logger, adminID string) error {
	if err := repository.NewPasswordResetRepo(pool).InvalidateForAdmin(ctx, adminID); err != nil {
		return err
	}
	vk, err := cliValkey(secrets, logger)
	if err != nil {
		return err
	}
	defer vk.Close()
	return auth.NewSessionManager(pool, vk, 0, "").DeleteAllSessions(ctx, adminID)
}

func init() {
	adminResetPasswordCmd.Flags().Bool("disable-totp", false, "also turn off two-factor sign-in (TOTP), for a lost authenticator app")
	adminCmd.AddCommand(adminInitCmd)
	adminCmd.AddCommand(adminResetPasswordCmd)
	RootCmd.AddCommand(adminCmd)
}
