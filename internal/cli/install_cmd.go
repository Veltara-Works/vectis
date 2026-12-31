package cli

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/Veltara-Works/vectis/internal/config"
	"github.com/Veltara-Works/vectis/internal/dkim"
	"github.com/Veltara-Works/vectis/internal/engine"
	vectistls "github.com/Veltara-Works/vectis/internal/tls"
	"github.com/Veltara-Works/vectis/internal/version"
	"github.com/spf13/cobra"
)

var installCmd = &cobra.Command{
	Use:   "install",
	Short: "Install Vectis on a fresh host",
	Long: `Installs Vectis end-to-end on a host that already has Docker.

Reads config.yaml and secrets.yaml from --config-dir (default /etc/vectis),
renders the service templates, brings Postgres up, runs database migrations,
seeds the initial admin account, then starts the rest of the stack.

This command is non-interactive. The bundled install.sh seeds both files
with sensible defaults and random secrets, and asks for the hostname and
admin email, so on a fresh server you run it straight after install.sh.

Docker and apt output is shown only when a step fails; --verbose streams it.`,
	RunE: runInstall,
}

func runInstall(cmd *cobra.Command, args []string) error {
	configDir, _ := cmd.Flags().GetString("config-dir")

	verbose, _ := cmd.Flags().GetBool("verbose")
	run := func(c *exec.Cmd) error { return runStep(c, verbose, cmd.ErrOrStderr()) }

	step := 0
	totalSteps := 13
	printStep := func(msg string) {
		step++
		fmt.Fprintf(cmd.OutOrStdout(), "[%d/%d] %s...", step, totalSteps, msg)
	}
	done := func() { fmt.Fprintln(cmd.OutOrStdout(), " done") }
	var res *orchReservation
	fail := func(format string, a ...any) {
		res.release()
		fmt.Fprintln(cmd.OutOrStdout())
		fmt.Fprintf(cmd.ErrOrStderr(), "\nError: "+format+"\n", a...)
		os.Exit(1)
	}

	// Step 1: Load and validate config
	printStep("Validating configuration")
	cfg, secrets, err := config.LoadAll(configDir)
	if err != nil {
		fail("%s", err)
	}

	// Refuse to install with the placeholder hostname. Otherwise the
	// generated traefik router binds to `mail.example.com`, Let's Encrypt
	// attempts a cert for a domain the user doesn't own, and the admin UI
	// is permanently unreachable because there is no matching DNS record.
	if cfg.Hostname == "" || strings.HasSuffix(cfg.Hostname, ".example.com") || cfg.Hostname == "example.com" {
		fail("config.yaml 'hostname' is still the placeholder (%q).\n\n"+
			"  Edit %s/config.yaml and set 'hostname' to the FQDN that points at this\n"+
			"  server (e.g. mail.yourdomain.com). Also set 'tls.email' to an address you\n"+
			"  control, for your Let's Encrypt account. Then re-run `vectis install`.",
			cfg.Hostname, configDir)
	}

	// Same guardrail for tls.email and admin_email — non-interactive
	// install.sh (cloud-init, airgapped) can't prompt the operator and
	// leaves the placeholders in place. If we install with those, the
	// Let's Encrypt ACME account is registered against a bogus address
	// and all future alert emails go to admin@example.com, which bounces.
	//
	// Placeholder checks catch shipped-default values (@example.com);
	// malformed checks catch whatever garbage a pre-rc26 install.sh
	// without FQDN validation might have produced (whitespace, no @,
	// non-FQDN domains). Two layers behind the install.sh-side fixes.
	if cfg.TLS.Provider == "letsencrypt" {
		if cfg.TLS.Email == "" || isPlaceholderEmail(cfg.TLS.Email) {
			fail("config.yaml 'tls.email' is still the placeholder (%q).\n\n"+
				"  Edit %s/config.yaml and set 'tls.email' to a real address you control:\n"+
				"  your Let's Encrypt account is registered with it. Then re-run `vectis install`.",
				cfg.TLS.Email, configDir)
		}
		if isMalformedEmail(cfg.TLS.Email) {
			fail("config.yaml 'tls.email' (%q) is not a valid email address.\n\n"+
				"  An email must have no whitespace, contain `@`, and use an FQDN for the\n"+
				"  domain (e.g. `admin@yourdomain.com`). Edit %s/config.yaml and re-run.",
				cfg.TLS.Email, configDir)
		}
	}
	certErrs, certWarns := checkOwnCert(cfg, time.Now())
	for _, w := range certWarns {
		fmt.Fprintf(cmd.ErrOrStderr(), "\nWarning: config.yaml '%s': %s\n", w.Field, w.Message)
	}
	if len(certErrs) > 0 {
		fail("config.yaml '%s': %s\n\n"+
			"  Your own certificate (tls.provider: custom) can't be used like this. Fix it\n"+
			"  and check it with `vectis config validate`, then re-run `vectis install`.",
			certErrs[0].Field, certErrs[0].Message)
	}
	if isPlaceholderEmail(secrets.API.AdminEmail) {
		fail("secrets.yaml 'api.admin_email' is still the placeholder (%q).\n\n"+
			"  Edit %s/secrets.yaml and set 'api.admin_email' to the address you'll use\n"+
			"  to log in to the admin UI. Then re-run `vectis install`.",
			secrets.API.AdminEmail, configDir)
	}
	if isMalformedEmail(secrets.API.AdminEmail) {
		fail("secrets.yaml 'api.admin_email' (%q) is not a valid email address.\n\n"+
			"  An email must have no whitespace, contain `@`, and use an FQDN for the\n"+
			"  domain (e.g. `admin@yourdomain.com`). Edit %s/secrets.yaml and re-run.",
			secrets.API.AdminEmail, configDir)
	}
	done()

	// Step 2: Reject default-value secrets
	printStep("Checking secrets")
	if secrets.API.Secret == "CHANGE_ME_at_least_32_characters_long_random_string" {
		fail("secrets.yaml contains default values. Generate real secrets before installing.\nTip: install.sh seeds these for you on first download; otherwise use 'openssl rand -hex 32'.")
	}
	if secrets.Database.SuperuserPassword == "" || secrets.Database.SuperuserPassword == "CHANGE_ME_superuser_password" {
		fail("database.superuser_password is unset. Re-run install.sh, or set a value before installing.")
	}
	done()

	// Step 3: Render service configurations + docker-compose
	printStep("Generating service configurations")
	genDir, _ := cmd.Flags().GetString("output")
	if genDir == "" {
		genDir = "/var/vectis/generated"
	}
	if err := os.MkdirAll(genDir, 0755); err != nil {
		fail("creating output directory: %s", err)
	}

	const composeDst = "/etc/vectis/docker-compose.yml"
	liveDir := filepath.Dir(composeDst)
	if err := os.MkdirAll(liveDir, 0755); err != nil {
		fail("creating %s: %s", liveDir, err)
	}
	live, err := os.ReadFile(composeDst)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		fail("reading %s: %s", composeDst, err)
	}
	reinstall := orchestratorEverStarted()
	if problem := otherVersionProblem(live, version.Version, reinstall); problem != "" {
		fail("%s", problem)
	}
	// On a server that runs, no update, config apply or restore may work on the same files.
	unlock, err := lockConfigApply(liveDir)
	if err != nil {
		fail("%s", err)
	}
	defer unlock()
	if reinstall {
		waiting := func() {
			fmt.Fprint(cmd.OutOrStdout(), " waiting for the orchestrator to answer (up to 3 minutes)...")
		}
		if res, err = reserveStarting(3*time.Minute, 2*time.Second, waiting,
			func() (*orchReservation, error) { return reserveOrchestrator(cmd) },
			func() bool {
				state, err := dockerInspect("vectis-orchestrator", "{{.State.Status}}")
				return err == nil && state == "running"
			}); err != nil {
			fail("%s", err)
		}
	}

	data := engine.NewTemplateData(cfg, secrets, nil)
	files, err := engine.Generate(data)
	if err != nil {
		fail("generating configs: %s", err)
	}
	if _, err := carryLiveImagePins(liveDir, files); err != nil {
		fail("%s", err)
	}
	// The spam filter's files need the domains, see "Writing the spam filter's files".
	_, files = splitFilterFiles(files)
	diffs, err := engine.DiffFiles(genDir, files)
	if err != nil {
		fail("comparing configs: %s", err)
	}
	if err := engine.WriteFiles(genDir, files); err != nil {
		fail("writing configs: %s", err)
	}
	if err := engine.WriteSecrets(filepath.Join(genDir, "secrets"), data); err != nil {
		fail("writing Docker secrets: %s", err)
	}
	done()

	// Step 4: Runtime directories + Docker IPv6
	printStep("Creating runtime directories")
	for _, dir := range []string{
		"/var/vectis/mail",
		"/var/vectis/dkim",
		"/var/vectis/backups",
		"/var/vectis/snapshots",
		"/var/vectis/certs",
		"/var/vectis/license", // offline license JWKS cache (bind-mounted into vectis-api)
	} {
		os.MkdirAll(dir, 0755)
	}

	// Configure the Docker daemon: log rotation, IPv6 (Spec G.7) and live-restore (#311).
	daemonJSON := "/etc/docker/daemon.json"
	switch change, err := ensureDockerDaemonConfig(daemonJSON); {
	case err != nil:
		fmt.Fprintf(cmd.ErrOrStderr(), "\nWarning: could not configure %s: %s\n", daemonJSON, err)
	case change == daemonConfigCreated:
		// IPv6 settings only take effect on a restart; no Vectis containers run yet.
		if out, err := exec.Command("systemctl", "restart", "docker").CombinedOutput(); err != nil {
			fmt.Fprintf(cmd.ErrOrStderr(), "\nWarning: docker restart failed: %s %s\n", err, out)
		}
	case change == daemonConfigUpdated:
		// live-restore is reloadable: running containers are not touched.
		if out, err := exec.Command("systemctl", "reload", "docker").CombinedOutput(); err != nil {
			fmt.Fprintf(cmd.ErrOrStderr(), "\nWarning: docker reload failed: %s %s\n", err, out)
		}
	}
	done()

	// Step 5: Move generated docker-compose.yml into place. Must happen before
	// any `docker compose -f` invocation below. Always writes to the canonical
	// /etc/vectis location so the orchestrator, backup flow, `vectis update`,
	// ops runbooks, and manual operators all share a single compose path.
	// (Pre-rc25 installs wrote to /opt/vectis/docker-compose.production.yml,
	// which the orchestrator never looked at — see deferred-items.md §9.)
	printStep("Writing docker-compose.yml")
	composeSrc := filepath.Join(genDir, "docker-compose.yml")
	composeContent, err := os.ReadFile(composeSrc)
	if err != nil {
		fail("reading generated compose file %s: %s", composeSrc, err)
	}
	// Private: it holds the database passwords.
	compose, err := createPrivate(composeDst)
	if err == nil {
		_, err = compose.Write(composeContent)
		err = errors.Join(err, compose.Close())
	}
	if err != nil {
		fail("writing %s: %s", composeDst, err)
	}
	done()

	// Step 6: Pull container images. Doing this before `up` keeps timing
	// failures separate from health-wait failures.
	printStep("Pulling container images")
	// A failed pull isn't fatal: the `up` steps below pull any image that is
	// still missing. Say so instead of printing "done".
	if err := run(exec.Command("docker", "compose", "-f", composeDst, "pull")); err != nil {
		fmt.Fprintln(cmd.OutOrStdout(), " failed, continuing")
		fmt.Fprintf(cmd.ErrOrStderr(), "\nWarning: failed to pull images: %s\n", err)
		fmt.Fprintln(cmd.ErrOrStderr(), "The next steps pull any image that is still missing. To retry by hand: docker compose -f "+composeDst+" pull")
	} else {
		done()
	}

	// Step 7: Bring up Postgres alone and block until it's healthy. Postgres
	// must be reachable before migrations can run, and the bootstrap script
	// (init-users.sh) creates the vectis_api role on the same first start.
	printStep("Starting Postgres and waiting for it to become healthy")
	if err := run(exec.Command("docker", "compose", "-f", composeDst, "up", "-d", "--wait", "postgres")); err != nil {
		fail("postgres did not become healthy: %s", err)
	}
	done()

	// Step 8: Run database migrations inside a one-shot api container on the
	// vectis-data network. The host cannot reach Postgres directly because
	// vectis-data is `internal: true` — Docker silently drops any port
	// publish from internal networks, so all DB-touching bootstrap work
	// runs in-container where `postgres` resolves over Docker DNS. We use
	// `docker run` (NOT `docker compose run`) so a re-run against a live
	// stack can never detach the running api container — see dockerRunAPI.
	printStep("Running database migrations")
	apiImage, err := apiImageFromComposeFile(composeDst)
	if err != nil {
		fail("could not determine api image from %s: %s", composeDst, err)
	}
	migrateArgs := dockerRunAPI(apiImage, "vectis", "migrate", "up")
	if err := run(exec.Command(migrateArgs[0], migrateArgs[1:]...)); err != nil {
		fail("migration failed: %s", err)
	}
	done()

	// Step 9: The spam filter's files. A second install on a server that has domains
	// must keep their signatures and lists.
	printStep("Writing the spam filter's files")
	filter, readErr := installFilterFiles(genDir, cfg, secrets, func() (domainData, error) { return readInstalledDomains(secrets) })
	if readErr != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "\nWarning: %s\nExisting files were left as they are. Once Vectis runs: sudo vectis config apply\n", readErr)
	}
	filterDiffs, err := engine.DiffFiles(genDir, filter)
	if err != nil {
		fail("comparing configs: %s", err)
	}
	if err := engine.WriteFiles(genDir, filter); err != nil {
		fail("writing configs: %s", err)
	}
	diffs = append(diffs, filterDiffs...)
	done()

	// Step 10: Seed the initial admin account via the same one-shot path.
	// `vectis admin init` is idempotent: no-op if the admin already exists,
	// otherwise creates it (and prints a generated password when the secrets
	// file still carries the placeholder). We capture the output, parse the
	// password out, and surface it in the final banner so operators using
	// scrollback-less web terminals don't lose it.
	printStep("Creating initial admin account")
	adminArgs := dockerRunAPI(apiImage, "vectis", "admin", "init")
	runAdmin := exec.Command(adminArgs[0], adminArgs[1:]...)
	// stdout carries the generated password, so it is always captured;
	// stderr (the container's JSON logs) follows the same rule as run().
	var adminOut, adminErr bytes.Buffer
	runAdmin.Stdout = &adminOut
	runAdmin.Stderr = &adminErr
	if verbose {
		runAdmin.Stderr = os.Stderr
	}
	if err := runAdmin.Run(); err != nil {
		fmt.Fprint(cmd.ErrOrStderr(), "\n"+lastLines(adminErr.String(), stepOutputTail))
		fail("admin init failed: %s", err)
	}
	generatedAdminPassword := parseAdminPassword(adminOut.String())
	done()

	// Step 11: Bring up the rest of the stack. Postgres is already healthy;
	// `up -d` against the same compose file is a no-op for it and starts
	// everything else.
	printStep("Starting remaining services")
	before, _ := composeStates(composeDst)() // none yet on a new server
	res.release()                            // `up` may recreate the orchestrator
	if err := run(exec.Command("docker", "compose", "-f", composeDst, "up", "-d")); err != nil {
		fmt.Fprintln(cmd.OutOrStdout(), " failed")
		fmt.Fprintf(cmd.ErrOrStderr(), "\nError: failed to start services: %s\n", err)
		fmt.Fprintln(cmd.OutOrStdout())
		fmt.Fprintln(cmd.OutOrStdout(), "═══════════════════════════════════════════")
		fmt.Fprintln(cmd.OutOrStdout(), red("  Vectis is NOT ready: Docker couldn't start all services."))
		fmt.Fprintln(cmd.OutOrStdout())
		fmt.Fprintln(cmd.OutOrStdout(), "  The reason is in the message above. `sudo vectis preflight` finds the")
		fmt.Fprintln(cmd.OutOrStdout(), "  usual ones, such as another web server on port 80. Fix it, then run")
		fmt.Fprintln(cmd.OutOrStdout(), "  `sudo vectis install` again: it goes on from here.")
		fmt.Fprintln(cmd.OutOrStdout())
		printAdminAccess(cmd, cfg.Hostname, secrets.API.AdminEmail, generatedAdminPassword, false)
		fmt.Fprintln(cmd.OutOrStdout(), "═══════════════════════════════════════════")
		os.Exit(1)
	}
	// Services that ran before haven't loaded the files that changed.
	for _, r := range engine.ExecuteActions(onlyRunning(engine.DetermineActions(modifiedOnly(diffs)), before)) {
		if !r.Success {
			fmt.Fprintf(cmd.ErrOrStderr(), "\nWarning: %s did not load its new settings: %s\nTo retry: sudo docker restart vectis-%s\n",
				r.Service, strings.TrimSpace(r.Error), r.Service)
		}
	}
	done()

	// Step 12: Fail2ban. After the stack is up: the mail jail reads the log
	// Postfix creates and bans in a firewall chain Docker creates.
	printStep("Configuring Fail2ban")
	if err := configureFail2ban(run, 30*time.Second); err != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "\nWarning: Fail2ban: %s\nTo retry: vectis fail2ban setup\n", err)
	}
	done()

	// Step 13: the certificate. Your own only has to be copied and loaded.
	ownCert := cfg.TLS.Provider == "custom"
	var servedCert *vectistls.ServedCert
	if ownCert {
		printStep("Loading your certificate")
		if servedCert = waitForTrustedCert(cfg.Hostname, 60*time.Second); servedCert != nil {
			done()
		} else {
			fmt.Fprintln(cmd.OutOrStdout(), " not yet")
		}
	}

	// With Let's Encrypt, Traefik tries to issue its cert ~3 seconds
	// into compose-up. If the operator hasn't published their A record
	// yet — or DNS hasn't propagated — that first ACME attempt fails and
	// traefik won't retry until the next router request hits, which can
	// leave the admin URL serving a self-signed cert + tripping HSTS for
	// hours. Poll DNS for up to 60s; if it's already live, restart
	// traefik to trigger a fresh cert immediately.
	dnsLive := false
	if !ownCert {
		printStep("Waiting for DNS to come up so TLS can issue")
		dnsLive = waitForHostnameDNS(cfg.Hostname, detectPublicIP(), 60*time.Second)
	}

	// servedCert drives the footer message below. Stays nil if DNS wasn't
	// live (we never even try), or if the verification poll times out
	// without seeing a trusted cert on :443.
	var leCertError string

	if dnsLive {
		_ = exec.Command("docker", "restart", "vectis-traefik").Run()
		fmt.Fprintln(cmd.OutOrStdout(), " DNS resolved — triggered cert issuance")

		// Verify the issuance actually landed. Before rc31 we just printed
		// "triggered cert issuance" and called the install done, which was
		// misleading when LE failed (rate-limited, :80 unreachable, wrong
		// tls.email, etc.) — the admin URL would serve Traefik's default
		// self-signed cert and users would blame DNS. Now we poll the local
		// :443 listener for up to 90s looking for a non-default cert; if
		// that times out, scrape traefik's logs for the actual ACME error
		// so operators see a real reason rather than a generic DNS hint.
		fmt.Fprint(cmd.OutOrStdout(), "  verifying Let's Encrypt issuance (up to 90s)...")
		servedCert = waitForTrustedCert(cfg.Hostname, 90*time.Second)
		if servedCert != nil {
			fmt.Fprintf(cmd.OutOrStdout(), " issued by %s\n", servedCert.Issuer)
		} else {
			fmt.Fprintln(cmd.OutOrStdout(), " not yet")
			leCertError = scrapeTraefikACMEError()
		}
	} else if !ownCert {
		fmt.Fprintln(cmd.OutOrStdout(), " DNS not live yet (see banner for retry command)")
	}

	// Docker has started the containers; that doesn't mean that they work.
	fmt.Fprint(cmd.OutOrStdout(), "Checking the services (up to 90s)...")
	starting, broken, stateErr := waitForServices(90*time.Second, 2*time.Second, composeStates(composeDst))
	fmt.Fprintln(cmd.OutOrStdout())
	ready := stateErr == nil && len(broken) == 0

	// The host-level DNS records are shown here so a first-time user can get the
	// admin UI reachable without hunting through docs. Per-mail-domain records
	// (MX / SPF / DKIM / DMARC) are emitted by `vectis domain add` because they
	// don't exist yet on a fresh install.
	fmt.Fprintln(cmd.OutOrStdout())
	fmt.Fprintln(cmd.OutOrStdout(), "═══════════════════════════════════════════")
	switch {
	case stateErr != nil:
		fmt.Fprintln(cmd.OutOrStdout(), red("  Vectis was started, but its state is unknown: "+stateErr.Error()))
		fmt.Fprintln(cmd.OutOrStdout(), "  To look: sudo docker compose -f "+composeDst+" ps -a")
	case !ready:
		fmt.Fprintln(cmd.OutOrStdout(), red("  Vectis is NOT ready. Not working: "+strings.Join(broken, ", ")))
		if name, state, _ := strings.Cut(broken[0], " "); state == "(missing)" {
			fmt.Fprintf(cmd.OutOrStdout(), "  %s has no container. To create it: sudo vectis install\n", name)
		} else {
			fmt.Fprintf(cmd.OutOrStdout(), "  To see why: sudo docker logs --tail 50 vectis-%s\n", name)
		}
	case len(starting) > 0:
		fmt.Fprintln(cmd.OutOrStdout(), "  Vectis is running. Still starting: "+strings.Join(starting, ", "))
		fmt.Fprintln(cmd.OutOrStdout(), "  To look again: sudo docker compose -f "+composeDst+" ps")
	default:
		fmt.Fprintln(cmd.OutOrStdout(), "  Vectis is ready!")
	}
	fmt.Fprintln(cmd.OutOrStdout())
	printAdminAccess(cmd, cfg.Hostname, secrets.API.AdminEmail, generatedAdminPassword, cfg.Webmail.Enabled)

	printHostnameDNS(cmd, cfg.Hostname)

	fmt.Fprintln(cmd.OutOrStdout())
	fmt.Fprintln(cmd.OutOrStdout(), "  Next steps:")
	fmt.Fprintln(cmd.OutOrStdout(), "  1. Publish the records above at your DNS provider")
	fmt.Fprintln(cmd.OutOrStdout(), "  2. Wait for DNS to propagate, then open the Admin URL")
	fmt.Fprintln(cmd.OutOrStdout(), "  3. Log in and follow the Setup Wizard: it adds your first mail")
	fmt.Fprintln(cmd.OutOrStdout(), "     domain and shows the MX / SPF / DKIM / DMARC records to")
	fmt.Fprintln(cmd.OutOrStdout(), "     publish for it. (From the CLI: 'vectis domain add'.)")
	fmt.Fprintln(cmd.OutOrStdout(), "  4. Turn on automatic backups: the last step of the wizard, or")
	fmt.Fprintln(cmd.OutOrStdout(), "     the Backups page")
	fmt.Fprintf(cmd.OutOrStdout(), "  5. Keep a copy of %s away from this\n", filepath.Join(configDir, "secrets.yaml"))
	fmt.Fprintln(cmd.OutOrStdout(), "     server, in a safe place: it holds passwords, and the key without")
	fmt.Fprintln(cmd.OutOrStdout(), "     which no backup can be restored on a new server.")
	fmt.Fprintln(cmd.OutOrStdout())
	// TLS footer varies based on what actually happened with cert issuance.
	// Happy path (servedCert): one-line confirmation, issuer name named.
	// Failed path (leCertError != ""): surface the actual ACME error so
	// the operator can act on it instead of guessing at DNS propagation.
	// Unknown path (!dnsLive or verification timed out without a log hit):
	// fall back to the old generic hint.
	switch {
	case ownCert && servedCert != nil:
		fmt.Fprintf(cmd.OutOrStdout(), "  TLS cert: your own, valid until %s. To renew it, put the new\n", servedCert.NotAfter.UTC().Format("2 January 2006"))
		fmt.Fprintln(cmd.OutOrStdout(), "  files in the place of the old ones: web and mail load them")
		fmt.Fprintln(cmd.OutOrStdout(), "  within a minute.")
	case ownCert:
		fmt.Fprintln(cmd.OutOrStdout(), red("  TLS cert: web doesn't present your certificate yet."))
		for _, w := range certWarns {
			fmt.Fprintf(cmd.OutOrStdout(), "  %s: %s\n", w.Field, w.Message)
		}
		fmt.Fprintln(cmd.OutOrStdout(), "  See also: docker logs vectis-cert-extractor")
	case servedCert != nil:
		fmt.Fprintf(cmd.OutOrStdout(), "  TLS cert: issued by %s — admin URL is trusted and ready.\n", servedCert.Issuer)
	case leCertError != "":
		fmt.Fprintln(cmd.OutOrStdout(), red("  TLS cert: Let's Encrypt did NOT issue a cert. Traefik says:"))
		fmt.Fprintf(cmd.OutOrStdout(), "    %s\n", leCertError)
		fmt.Fprintln(cmd.OutOrStdout(), "  Full log: docker logs vectis-traefik")
		fmt.Fprintln(cmd.OutOrStdout(), "  Common causes: LE rate-limited, port 80 unreachable from")
		fmt.Fprintln(cmd.OutOrStdout(), "  the internet, or tls.email in config.yaml invalid.")
		fmt.Fprintln(cmd.OutOrStdout(), "  Fix the underlying issue, then: docker restart vectis-traefik")
	default:
		fmt.Fprintln(cmd.OutOrStdout(), "  TLS cert: Let's Encrypt issuance happens automatically as soon")
		fmt.Fprintln(cmd.OutOrStdout(), "  as DNS is live. If the admin URL shows a cert warning, your DNS")
		fmt.Fprintln(cmd.OutOrStdout(), "  hadn't propagated when traefik first tried — force a retry with:")
		fmt.Fprintln(cmd.OutOrStdout(), "    docker restart vectis-traefik")
	}
	fmt.Fprintln(cmd.OutOrStdout(), "═══════════════════════════════════════════")

	if !ready {
		os.Exit(1)
	}
	return nil
}

// printAdminAccess shows how to sign in to the dashboard. The generated password goes
// green-bold on a terminal: it is shown only once, and whoever misses it is locked out.
func printAdminAccess(cmd *cobra.Command, hostname, email, generatedPassword string, webmail bool) {
	fmt.Fprintf(cmd.OutOrStdout(), "  Admin URL:      %s\n", green(fmt.Sprintf("https://%s/admin", hostname)))
	fmt.Fprintf(cmd.OutOrStdout(), "  Admin email:    %s\n", green(email))
	if generatedPassword != "" {
		fmt.Fprintf(cmd.OutOrStdout(), "  Admin password: %s\n", green(generatedPassword))
		fmt.Fprintln(cmd.OutOrStdout())
		fmt.Fprintln(cmd.OutOrStdout(), red("  !! SAVE THE PASSWORD ABOVE !!"))
		fmt.Fprintln(cmd.OutOrStdout(), "     It is shown only here — not written to disk, and not recoverable.")
		fmt.Fprintln(cmd.OutOrStdout(), "     Change it immediately after your first login.")
	} else {
		fmt.Fprintln(cmd.OutOrStdout(), "  Admin password: (admin already existed — this install left it unchanged)")
		fmt.Fprintln(cmd.OutOrStdout())
		fmt.Fprintln(cmd.OutOrStdout(), "  If you have lost it, generate a new one with:")
		fmt.Fprintf(cmd.OutOrStdout(), "    sudo vectis admin reset-password %s\n", email)
	}
	if webmail {
		fmt.Fprintln(cmd.OutOrStdout())
		fmt.Fprintf(cmd.OutOrStdout(), "  Webmail:        %s\n", green(fmt.Sprintf("https://%s/webmail/", hostname)))
		fmt.Fprintln(cmd.OutOrStdout(), "     For the people with a mailbox: they sign in with their email")
		fmt.Fprintln(cmd.OutOrStdout(), "     address and the password of the mailbox.")
	}
	fmt.Fprintln(cmd.OutOrStdout())
}

// printHostnameDNS emits the records a first-time installer needs at the
// registrar before the admin UI is reachable: the A record for the Vectis
// hostname and a reminder that PTR (reverse DNS) lives at the VPS provider,
// not the registrar. Public-IP lookup is best-effort — if it fails we print
// a placeholder so the user knows what shape to fill in.
func printHostnameDNS(cmd *cobra.Command, hostname string) {
	publicIP := detectPublicIP()
	ipField := publicIP
	if ipField == "" {
		ipField = "<this server's public IPv4>"
	}

	fmt.Fprintln(cmd.OutOrStdout(), "  DNS records you must publish now:")
	fmt.Fprintln(cmd.OutOrStdout())
	fmt.Fprintln(cmd.OutOrStdout(), "  At your domain registrar (GoDaddy, Namecheap, etc.)")
	fmt.Fprintln(cmd.OutOrStdout(), "  — or Cloudflare if your nameservers point there:")
	fmt.Fprintf(cmd.OutOrStdout(), "    A     %s.   →  %s\n", hostname, ipField)
	// System emails come from noreply@<hostname>; without this, receivers that
	// enforce DMARC can drop password resets and alerts (#377).
	fmt.Fprintf(cmd.OutOrStdout(), "    TXT   %s.   →  \"%s\"\n", hostname, dkim.HostnameSPFRecord)
	fmt.Fprintln(cmd.OutOrStdout(), "    (SPF for system emails such as password resets. If this name already")
	fmt.Fprintln(cmd.OutOrStdout(), "    has an SPF record, add \"a\" to that one instead of a second record.)")

	// IPv6 is only suggested when (a) we can reach the v6 internet AND
	// (b) reverse DNS for that v6 address already resolves back to this
	// hostname. Publishing AAAA without matching IPv6 PTR causes Gmail
	// and Outlook to reject mail outright — strictly worse than no AAAA.
	publicIPv6 := detectPublicIPv6()
	if publicIPv6 != "" {
		fmt.Fprintln(cmd.OutOrStdout())
		if reverseDNSMatches(publicIPv6, hostname) {
			fmt.Fprintln(cmd.OutOrStdout(), "  IPv6 detected with matching PTR — also publish AAAA:")
			fmt.Fprintf(cmd.OutOrStdout(), "    AAAA  %s.   →  %s\n", hostname, publicIPv6)
		} else {
			fmt.Fprintln(cmd.OutOrStdout(), "  IPv6 detected but reverse DNS doesn't match this hostname.")
			fmt.Fprintln(cmd.OutOrStdout(), "  DO NOT publish an AAAA record yet — Gmail/Outlook will")
			fmt.Fprintln(cmd.OutOrStdout(), "  reject mail when v6 PTR doesn't match the EHLO hostname.")
			fmt.Fprintf(cmd.OutOrStdout(), "    Detected v6: %s\n", publicIPv6)
			fmt.Fprintf(cmd.OutOrStdout(), "    Set v6 PTR to %s at your VPS provider, then add:\n", hostname)
			fmt.Fprintf(cmd.OutOrStdout(), "      AAAA  %s.   →  %s\n", hostname, publicIPv6)
		}
	}

	fmt.Fprintln(cmd.OutOrStdout())
	fmt.Fprintln(cmd.OutOrStdout(), "  At your VPS provider's control panel (NOT the registrar):")
	fmt.Fprintf(cmd.OutOrStdout(), "    PTR   %s   →  %s.\n", ipField, hostname)
	fmt.Fprintln(cmd.OutOrStdout(), "    (reverse DNS — required or outbound mail is rejected as spam)")

	if publicIP == "" {
		fmt.Fprintln(cmd.OutOrStdout())
		fmt.Fprintln(cmd.OutOrStdout(), "  Note: public IP auto-detection failed — substitute your VPS's")
		fmt.Fprintln(cmd.OutOrStdout(), "  public IPv4 for the placeholder above.")
	}
}

// waitForHostnameDNS polls public DNS until the given hostname resolves
// to expectedIP, or until timeout. Used after `docker compose up` so the
// installer can trigger a fresh ACME issuance the moment DNS comes up,
// rather than letting the operator hit a self-signed cert (which then
// gets HSTS-pinned in their browser for hours).
//
// Resolution goes through the public resolver (1.1.1.1) so /etc/hosts
// fictions can't pretend DNS is live. expectedIP empty → just check
// that ANY A record exists.
func waitForHostnameDNS(hostname, expectedIP string, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		out, err := exec.Command("dig", "+short", "+time=2", "+tries=1",
			"A", hostname, "@1.1.1.1").Output()
		if err == nil {
			for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
				ip := strings.TrimSpace(line)
				if net.ParseIP(ip) == nil {
					continue
				}
				if expectedIP == "" || ip == expectedIP {
					return true
				}
			}
		}
		time.Sleep(3 * time.Second)
	}
	return false
}

// isPlaceholderEmail returns true for addresses that are clearly
// default-values shipped with the config/secrets examples. Matches any
// address in the reserved example.com domain (RFC 2606) — both
// admin@example.com (shipped default) and my@example.com (historical).
func isPlaceholderEmail(email string) bool {
	e := strings.ToLower(strings.TrimSpace(email))
	if e == "" {
		return false // empty is handled separately so the error message is clearer
	}
	return strings.HasSuffix(e, "@example.com")
}

// isMalformedEmail returns true for addresses that cannot possibly work
// regardless of policy — whitespace, missing `@`, empty local or domain,
// or a domain part with no dot. Second layer of defence behind
// install.sh's hostname validation: even if install.sh somehow produced
// garbage (e.g. `admin@vectis preflight` from a fat-fingered hostname
// prompt in a pre-rc26 installer), this guardrail catches it before the
// ACME account registration or any config write happens. Returns false
// on empty input so the "missing value" case can produce a clearer
// error message upstream.
func isMalformedEmail(email string) bool {
	e := strings.TrimSpace(email)
	if e == "" {
		return false
	}
	if strings.ContainsAny(e, " \t\r\n") {
		return true
	}
	at := strings.LastIndex(e, "@")
	if at <= 0 || at == len(e)-1 {
		return true // missing @, empty local, or empty domain
	}
	domain := e[at+1:]
	if !strings.Contains(domain, ".") {
		return true // no dot in domain — not a FQDN
	}
	return false
}

// isStdoutTTY reports whether this process's stdout is connected to a
// terminal. Used to gate ANSI colour codes in the success banner —
// emitting them to a pipe or log file would pollute the output with
// unreadable escape sequences.
func isStdoutTTY() bool {
	stat, err := os.Stdout.Stat()
	if err != nil {
		return false
	}
	return (stat.Mode() & os.ModeCharDevice) != 0
}

// ANSI colour helpers — return `code` when stdout is a TTY, otherwise
// the empty string. Keeps the colour call-sites readable.
const (
	ansiReset    = "\033[0m"
	ansiGreenBld = "\033[1;32m"
	ansiRedBld   = "\033[1;31m"
)

func green(s string) string {
	if !isStdoutTTY() {
		return s
	}
	return ansiGreenBld + s + ansiReset
}

func red(s string) string {
	if !isStdoutTTY() {
		return s
	}
	return ansiRedBld + s + ansiReset
}

// parseAdminPassword pulls the `admin_password=...` line out of the
// key=value output emitted by `vectis admin init`. Returns "" if the
// line is absent (which means the admin already existed and no password
// was generated). Input is trusted — it comes from our own binary in a
// one-shot container — so no escaping gymnastics are needed.
func parseAdminPassword(output string) string {
	for _, line := range strings.Split(output, "\n") {
		if strings.HasPrefix(line, "admin_password=") {
			return strings.TrimSpace(strings.TrimPrefix(line, "admin_password="))
		}
	}
	return ""
}

// detectPublicIP asks a handful of well-known IP-echo endpoints for this
// server's public IPv4. Returns "" if all of them fail or give nonsense.
// Kept best-effort and tightly time-bounded — the banner has to print in a
// few seconds even on a flaky egress path.
func detectPublicIP() string {
	return detectPublicIPFamily("-4")
}

// detectPublicIPv6 mirrors detectPublicIP for IPv6. Many VPSes have IPv6
// addresses but no AAAA published — that's fine, mail still works over
// v4. Returns "" if no public v6 is reachable, in which case AAAA-related
// banner output is skipped entirely.
func detectPublicIPv6() string {
	return detectPublicIPFamily("-6")
}

func detectPublicIPFamily(curlFlag string) string {
	// Family-specific hostnames so curl -4 / -6 succeeds at DNS too.
	endpoints := map[string][]string{
		"-4": {"https://api.ipify.org", "https://ifconfig.me/ip", "https://icanhazip.com"},
		"-6": {"https://api6.ipify.org", "https://ifconfig.co", "https://ipv6.icanhazip.com"},
	}
	for _, url := range endpoints[curlFlag] {
		out, err := exec.Command("curl", "-fsS", "--max-time", "3", curlFlag, url).Output()
		if err != nil {
			continue
		}
		ip := strings.TrimSpace(string(out))
		parsed := net.ParseIP(ip)
		if parsed == nil {
			continue
		}
		isV6 := strings.Contains(ip, ":")
		if curlFlag == "-4" && !isV6 {
			return ip
		}
		if curlFlag == "-6" && isV6 {
			return ip
		}
	}
	return ""
}

// reverseDNSMatches returns true if the IP's PTR record exists and resolves
// to the given hostname (case-insensitive, trailing-dot tolerant). Used as
// a guardrail before recommending the operator publish AAAA — IPv6 mail
// without matching reverse DNS is silently rejected by Gmail/Outlook.
func reverseDNSMatches(ip, hostname string) bool {
	out, err := exec.Command("getent", "hosts", ip).Output()
	if err != nil {
		return false
	}
	fields := strings.Fields(strings.TrimSpace(string(out)))
	if len(fields) < 2 {
		return false
	}
	got := strings.TrimSuffix(strings.ToLower(fields[1]), ".")
	want := strings.TrimSuffix(strings.ToLower(hostname), ".")
	return got == want
}

// apiOneShotNetwork is the Docker network a one-shot api container must join
// to reach Postgres during bootstrap. It is `<compose project>_<network>` =
// `vectis_vectis-data` (the install always uses the `vectis` project name).
// Mirrors the manual-recovery command printed below and in admin_cmd.go.
const apiOneShotNetwork = "vectis_vectis-data"

// apiImageFromComposeFile reads the rendered compose file and returns the
// fully-qualified vectis-api image ref, including the version tag that was
// rendered into it. The compose file on disk is the single source of truth
// for the version being installed, so we never have to thread the version
// through here separately.
func apiImageFromComposeFile(composePath string) (string, error) {
	data, err := os.ReadFile(composePath)
	if err != nil {
		return "", err
	}
	img := pickAPIImage(string(data))
	if img == "" {
		return "", fmt.Errorf("no vectis-api image line found in %s", composePath)
	}
	return img, nil
}

// pickAPIImage scans rendered compose YAML for the api service's image ref.
// It is pure (no I/O) so it can be unit-tested. It matches the `image:` line
// whose value contains "/vectis-api:" — unique to the api service (the
// orchestrator is "/vectis-orchestrator:", postfix "/vectis-postfix:", etc).
func pickAPIImage(composeYAML string) string {
	for _, line := range strings.Split(composeYAML, "\n") {
		t := strings.TrimSpace(line)
		if !strings.HasPrefix(t, "image:") {
			continue
		}
		ref := strings.TrimSpace(strings.TrimPrefix(t, "image:"))
		if strings.Contains(ref, "/vectis-api:") {
			return ref
		}
	}
	return ""
}

// dockerRunAPI returns the `docker run` invocation that executes the given
// command inside a one-shot api container attached to the vectis-data network,
// with the host config dir mounted read-only. The api image's entrypoint is
// `vectis`, so args[0] must be "vectis" (or a sibling binary baked into the
// image) and args[1:] are its arguments.
//
// Why `docker run` and NOT `docker compose run`: compose's transient run
// container takes the api service's network aliases, which forces compose to
// temporarily DETACH the live vectis-api container from its `internal: true`
// networks. If the transient container then fails to re-attach (alias races,
// among others), compose exits WITHOUT restoring the live container, leaving
// vectis-api stranded off vectis_vectis-data and unable to reach Postgres
// until `docker network connect` is run by hand (confirmed live on prod
// 2026-04-27). `docker run` joins the named network directly and never touches
// the live container, so it is safe to run against a live stack and safe to
// repeat. See internal/cli/admin_cmd.go for the operator-facing equivalent.
func dockerRunAPI(image string, args ...string) []string {
	return append([]string{
		"docker", "run", "--rm",
		"--network", apiOneShotNetwork,
		"-v", "/etc/vectis:/etc/vectis:ro",
		"--entrypoint", args[0],
		image,
	}, args[1:]...)
}

// generateRandomPassword returns a hex-encoded random password carrying nbytes
// bytes (nbytes*8 bits) of entropy — a 2*nbytes-character string. It surfaces
// the crypto/rand error instead of silently emitting an all-zero or low-entropy
// password if the system RNG is unavailable, and no longer truncates the hex
// (which previously discarded half the generated entropy — audit #148/176).
func generateRandomPassword(nbytes int) (string, error) {
	b := make([]byte, nbytes)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("read random bytes: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// waitForTrustedCert polls the local Traefik listener on :443 for up to
// timeout looking for a cert whose issuer is NOT Traefik's built-in
// default. Returns it (its issuer is e.g. "R12" for Let's Encrypt), or nil on
// timeout.
//
// When Traefik hasn't yet obtained a cert (rate-limited, challenge failed, still
// retrying), it serves its self-signed default. Any other issuer counts, so
// operators using a non-Let's-Encrypt ACME CA don't false-fail here.
func waitForTrustedCert(hostname string, timeout time.Duration) *vectistls.ServedCert {
	web := vectistls.Listeners("127.0.0.1", "", "")[0]
	for deadline := time.Now().Add(timeout); time.Now().Before(deadline); time.Sleep(3 * time.Second) {
		cert, err := vectistls.FetchServedCert(context.Background(), web, hostname)
		if err == nil && !cert.Temporary {
			return cert
		}
	}
	return nil
}

// scrapeTraefikACMEError runs `docker logs --since=2m vectis-traefik`
// and passes the combined output to extractACMEErrorFromLogs. Split in
// two so the parser is unit-testable without shelling out to docker.
func scrapeTraefikACMEError() string {
	cmd := exec.Command("docker", "logs", "--since=2m", "vectis-traefik")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return ""
	}
	return extractACMEErrorFromLogs(string(out))
}

// extractACMEErrorFromLogs scans Traefik docker-logs output for the
// most recent ACME-related error line and returns a condensed excerpt.
// Returns "" if nothing matched.
//
// Traefik emits JSON log lines. The useful fields for us are `level`
// ("error"), the `error` field (the actual upstream cause), and
// `message` (Traefik's wrapper text). We prefer `error` when present
// (concrete reason like "acme: error: 429 :: rateLimited") and fall
// back to `message` when it's absent. Plain-text log lines (rare on
// traefik 3.x but possible) go through a keyword-match path.
func extractACMEErrorFromLogs(logs string) string {
	var last string
	for _, raw := range strings.Split(logs, "\n") {
		if raw == "" {
			continue
		}
		var rec map[string]any
		if jerr := json.Unmarshal([]byte(raw), &rec); jerr != nil {
			lower := strings.ToLower(raw)
			if strings.Contains(lower, "acme") &&
				(strings.Contains(lower, "error") || strings.Contains(lower, "unable") || strings.Contains(lower, "ratelimit")) {
				last = condenseLine(raw)
			}
			continue
		}
		level, _ := rec["level"].(string)
		if level != "error" {
			continue
		}
		msg, _ := rec["message"].(string)
		errField, _ := rec["error"].(string)
		combined := strings.TrimSpace(msg + " " + errField)
		lower := strings.ToLower(combined)
		if !strings.Contains(lower, "acme") && !strings.Contains(lower, "ratelimit") &&
			!strings.Contains(lower, "unable to obtain") {
			continue
		}
		chosen := errField
		if chosen == "" {
			chosen = msg
		}
		last = condenseLine(chosen)
	}
	return last
}

// condenseLine trims whitespace and collapses multi-line error bodies
// into a single line so the banner stays readable. Also caps length at
// 200 chars with an ellipsis so a novel-length upstream error message
// doesn't swallow the terminal.
func condenseLine(s string) string {
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	for strings.Contains(s, "  ") {
		s = strings.ReplaceAll(s, "  ", " ")
	}
	s = strings.TrimSpace(s)
	if len(s) > 200 {
		s = s[:197] + "..."
	}
	return s
}

// stepOutputTail is how many lines of a failed step's output are shown.
const stepOutputTail = 20

// runStep runs one docker/apt install step. On success its output (compose
// progress lines, the migrate container's JSON logs, apt chatter) is noise
// between the [n/12] lines, so it is buffered and dropped; on failure it is
// the operator's only clue, so its last lines go to errOut. verbose streams
// it live instead.
func runStep(c *exec.Cmd, verbose bool, errOut io.Writer) error {
	if verbose {
		c.Stdout, c.Stderr = os.Stdout, os.Stderr
		return c.Run()
	}
	var buf bytes.Buffer
	c.Stdout, c.Stderr = &buf, &buf
	err := c.Run()
	if err != nil {
		fmt.Fprint(errOut, "\n"+lastLines(buf.String(), stepOutputTail))
	}
	return err
}

// lastLines returns the last n non-empty lines of s, newline-terminated.
func lastLines(s string, n int) string {
	var lines []string
	for _, l := range strings.Split(strings.ReplaceAll(s, "\r", "\n"), "\n") {
		if strings.TrimSpace(l) != "" {
			lines = append(lines, l)
		}
	}
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	if len(lines) == 0 {
		return ""
	}
	return strings.Join(lines, "\n") + "\n"
}

func init() {
	installCmd.Flags().StringP("output", "o", "/var/vectis/generated", "Output directory for generated configs")
	installCmd.Flags().Bool("verbose", false, "Stream docker and apt output instead of showing it only when a step fails")
	RootCmd.AddCommand(installCmd)
}
