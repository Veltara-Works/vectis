# E. CLI Input/Output Contracts

**Status:** DRAFT — For review with Copilot before integration into Spec v1.1  
**Prepared by:** Claude (round 5)  
**Complements:** Vectis Architecture v1.3, Implementation Spec v1.0

---

## E.1 Overview

The Vectis CLI is a single Go binary that serves dual purposes:
- `vectis serve` → runs the Go API server
- All other subcommands → CLI operations

The CLI outputs human-readable text by default. All commands support a `--json` flag for structured JSON output (for scripting and CI/CD integration).

Exit codes are consistent across all commands:
- `0` = success
- `1` = failure (details in output)
- `2` = validation error or invalid input

---

## E.2 Installation Commands

### vectis preflight

Runs pre-flight checks without making any changes to the system.

| Property | Value |
|----------|-------|
| **Input** | None (reads system state). Optional: `--config path/to/config.yaml` to validate a pre-written config |
| **Output (success)** | "Ready to install Vectis" + system summary (OS, CPU, RAM, disk, ports, DNS) |
| **Output (failure)** | Per-check results: PASS/FAIL with actionable fix instructions for each failure |
| **Side effects** | None (read-only) |
| **Exit code 0** | All checks pass |
| **Exit code 1** | One or more checks failed |

**Example output (success):**

```
Vectis Pre-Flight Check
=======================
OS:          Ubuntu 24.04 LTS          ✓
CPU:         4 vCPU                    ✓
RAM:         8 GB                      ✓
Disk:        80 GB (72 GB free)        ✓
IPv4:        203.0.113.10              ✓
IPv6:        2001:db8::1               ✓
Hostname:    mail.example.com          ✓
DNS A:       203.0.113.10 → matches    ✓
DNS AAAA:    2001:db8::1 → matches     ✓
Port 25:     available                 ✓
Port 80:     available                 ✓
Port 443:    available                 ✓
Port 587:    available                 ✓
Port 993:    available                 ✓
SMTP out:    port 25 reachable         ✓
Docker:      not installed (will install) ✓

Ready to install Vectis.
Run: vectis install
```

**Example output (failure):**

```
Vectis Pre-Flight Check
=======================
OS:          Ubuntu 24.04 LTS          ✓
CPU:         1 vCPU                    ✗ Minimum 2 vCPU required
RAM:         2 GB                      ✗ Minimum 4 GB recommended (2 GB minimum without ClamAV)
Port 80:     in use by apache2         ✗ Stop apache2: sudo systemctl stop apache2 && sudo systemctl disable apache2
SMTP out:    port 25 blocked           ✗ Contact your hosting provider to unblock outbound SMTP (port 25)

2 checks failed, 2 warnings. Fix the above issues before installing.
```

---

### vectis install

Performs full installation on a fresh host.

| Property | Value |
|----------|-------|
| **Input** | `config.yaml` and `secrets.yaml` from `--config-dir` (default `/etc/vectis`). No prompts: `install.sh` creates both files and asks for the hostname and admin email |
| **Output** | Progress per step (Docker's output only if a step fails, or with `--verbose`); final: state of the services, admin URL and initial admin credentials, DNS records |
| **Side effects** | Generates configs, pulls images, runs migrations, creates the admin account, starts containers, sets up Fail2ban |
| **Exit code 0** | Every service works, or is still starting: the message names those (ClamAV loads its signatures for minutes) |
| **Exit code 1** | A step failed, Docker couldn't start all services, or a service doesn't work 90 s after the last step; the message names it. The generated admin password is shown in any case, because no later run can show it. A service without a container counts as `missing`. After the cause is fixed, the same command again goes on. It first waits up to 3 minutes for an orchestrator that is still starting, because that one may be recreating containers |

**Example output (end):**

```
[13/13] Waiting for DNS to come up so TLS can issue... DNS resolved — triggered cert issuance
  verifying Let's Encrypt issuance (up to 90s)... issued by R12
Checking the services (up to 90s)...

═══════════════════════════════════════════
  Vectis is ready!

  Admin URL:      https://mail.example.com/admin
  Admin email:    admin@example.com
  Admin password: (shown once)
  ...
```

**On a server that is already installed.** The same version again is safe: domains, their signatures and allow/block lists, the image digest pins and the admin account stay, and a service whose files changed loads them. If the database can't be read, the spam filter's files stay as they are and the output says so. Another version is refused before anything is written, because only `vectis update apply` takes a snapshot first. `install.sh` does the same: on such a server it replaces the `vectis` command only and names the update commands.

**Your own certificate (`tls.provider: custom`).** Install stops before it changes anything if the certificate can't be used (see `config validate`). Otherwise it waits up to 60 s until web presents it, instead of waiting for DNS and Let's Encrypt.

---

## E.3 Status & Health Commands

### vectis status

| Property | Value |
|----------|-------|
| **Input** | None |
| **Output** | Per-service: name, status, uptime, CPU %, memory usage |
| **Side effects** | None |
| **Exit code 0** | All services healthy |
| **Exit code 1** | One or more services unhealthy or stopped |

**Example output:**

```
Vectis Status
═════════════
Service        Status     Uptime      CPU     Memory
─────────────────────────────────────────────────────
postfix        healthy    14d 3h      0.2%    48 MB
dovecot        healthy    14d 3h      0.1%    92 MB
rspamd         healthy    14d 3h      1.4%    312 MB
clamav         healthy    14d 3h      0.0%    1.2 GB
postgres       healthy    14d 3h      0.3%    156 MB
valkey         healthy    14d 3h      0.1%    42 MB
api            healthy    14d 3h      0.2%    38 MB
admin-ui       healthy    14d 3h      0.0%    12 MB
traefik        healthy    14d 3h      0.1%    45 MB
orchestrator   healthy    14d 3h      0.0%    28 MB
```

---

### vectis health

| Property | Value |
|----------|-------|
| **Input** | Optional: `--service NAME` for single service detail |
| **Output** | Per-service health with check details and response times |
| **Side effects** | None |
| **Exit code 0** | All healthy (a container without a healthcheck counts as healthy while it runs) |
| **Exit code 1** | One or more unhealthy |

### vectis tls status

| Property | Value |
|----------|-------|
| **Input** | Optional: `--hostname NAME` (default: `hostname` in `config.yaml`), `--cert-dir DIR` to read `fullchain.pem` there instead of asking the services |
| **Output** | The certificate that web (443), SMTP (465) and IMAP (993) present on this server: name, issuer, expiry, and whether it is temporary, expiring, expired or not trusted. Also the API ↔ orchestrator certificates, if mTLS is set up. Inside the cert-extractor container, which has no `config.yaml`, the file the mail services read |
| **Side effects** | None |
| **Exit code 0** | Status shown |
| **Exit code 1** | `config.yaml` can't be read |

**Example output:**

```
web:       ✓  CN=mail.example.com  issuer=R12  expires=2027-02-28  days_left=62
smtp:      ! expiring soon  CN=mail.example.com  issuer=R12  expires=2027-01-06  days_left=9
imap:      ! expiring soon  CN=mail.example.com  issuer=R12  expires=2027-01-06  days_left=9
```

---

## E.4 Configuration Commands

### vectis config validate

| Property | Value |
|----------|-------|
| **Input** | Reads `config.yaml` and `secrets.yaml` from default location (`/etc/vectis/`) or `--config-dir PATH` |
| **Output (valid)** | "Configuration is valid", with a list of warnings if there are any: what a running server can do without, such as a missing `database.superuser_password` (`vectis install` and `vectis backup restore --db-host` need it) or `api.backup_encryption_key` |
| **Output (invalid)** | List of errors with locations and fix suggestions |
| **Side effects** | None |
| **Exit code 0** | Valid, also with warnings |
| **Exit code 1** | A file is missing, unreadable or not valid YAML |
| **Exit code 2** | One or more validation errors. `config diff`, `config apply` and the API (`/config/apply`, `/config/diff`) refuse the same ones; only the command line looks at your own certificate |

**Example error output:**

```
Configuration has 2 validation error(s):
  - clamav.profile: unknown profile "turbo" (use none, dev, small, production, or enterprise)
  - valkey.password: must not be empty
```

**Your own certificate (`tls.provider: custom`).** `config validate`, `config diff`, `config apply` and `install` look at the files in `tls.cert_path` and `tls.key_path`:

| | Finding |
|---|---|
| **Error** | A path is missing or not absolute, there is no such file, or it is a link that leads out of the folder the server gets to see (the folder with the file; for certbot's `live/<name>/`, the folder above `live`) |
| **Error** | Not PEM, or the key is protected with a passphrase or belongs to another certificate (the server's own certificate comes first in the file, then the intermediate ones) |
| **Error** | The certificate has expired or isn't valid yet |
| **Warning** | The certificate isn't for `hostname` (web then answers with a temporary one), expires within 14 days, or has no intermediate certificates below it |

Once the server uses these two files, `config diff` and `config apply` print an error as a warning on stderr and go on: the server keeps the certificate it has, and other changes needn't wait for a new one.

---

### vectis config diff

| Property | Value |
|----------|-------|
| **Input** | Reads config.yaml, secrets.yaml, DB state, current generated configs |
| **Output** | Per-file diff; per-service action summary; containers `config apply` would recreate or remove (`recreate` in `--json`) |
| **Side effects** | None (read-only) |
| **Exit code 0** | No changes pending |
| **Exit code 1** | Changes pending (diff shown) |
| **Exit code 2** | Validation error in config |

**Example output:**

```
Configuration changes detected:

  postfix/main.cf:
    - smtpd_tls_security_level = may
    + smtpd_tls_security_level = encrypt

  rspamd/local.d/actions.conf:
    - reject = 15;
    + reject = 12;

Service actions required:
  postfix:   reload
  rspamd:    reload
  dovecot:   no change
  clamav:    no change
  traefik:   no change

Run 'vectis config apply' to apply these changes.
```

---

### vectis config apply

| Property | Value |
|----------|-------|
| **Input** | Reads config.yaml, secrets.yaml, DB state |
| **Output** | Changes applied; per-service actions taken |
| **Side effects** | Writes the config files whose content changed, and only those (`files_written` in `--json` counts them); triggers reloads/restarts as needed; recreates containers whose compose block changed and removes services dropped from the compose, through the orchestrator (D.9a), backing up the previous compose first |
| **Exit code 0** | All changes applied successfully |
| **Exit code 1** | Partial failure (some reloads or recreates failed, or the orchestrator was unreachable; details in output; a re-run retries pending recreates) |
| **Exit code 2** | Config validation failed, or the CLI renders different image tags than the running stack; no changes made |
| **Flags** | `--dry-run` (equivalent to `vectis config diff`) |

**Image digest pins (#262).** The templates render vectis-* images by tag only; `vectis update apply` pins each to its signed manifest digest (`…:vX.Y.Z@sha256:…`). `config diff` and `config apply` carry those pins over from the live `docker-compose.yml` for every service whose rendered repo and tag match the live line, so an apply with no config change leaves the compose byte-identical and `vectis verify` keeps passing. If the CLI renders different vectis-* image tags than the live compose (a CLI of another release), `config diff` warns and `config apply` exits 2 without writing anything: versions change only through `vectis update apply`.

---

## E.5 Update Commands

### vectis update plan

| Property | Value |
|----------|-------|
| **Input** | None (checks upstream registry for new images) |
| **Output** | Structured plan: version changes, config changes, migrations, warnings |
| **Side effects** | Stores plan in orchestrator state |
| **Exit code 0** | Plan generated (may be "no updates available") |
| **Exit code 1** | Cannot generate plan (network error, registry unreachable) |

**Example output:**

```
Update plan generated:

  Container changes:
    postfix:   1.2.0 → 1.3.0
    rspamd:    3.8.0 → 3.9.0
    api:       0.4.0 → 0.5.0

  Database migrations:
    042_add_quota_tracking (non-destructive)
    043_add_audit_log_indexes (non-destructive)

  Config changes:
    postfix/main.cf will be regenerated

  No destructive operations.

  Run 'vectis update apply' to execute this plan.
  Plan expires if system state changes before apply.
```

---

### vectis update apply

| Property | Value |
|----------|-------|
| **Input** | The stored plan. Without one, or with `--force`, the command makes a new plan, shows it and applies it |
| **Output** | Step-by-step progress. If there is nothing to update: `No updates available.`, with `--json` `{ "status": "no_updates" }`, exit code 0 |
| **Side effects** | Full update cycle per orchestrator state machine |
| **Exit code 0** | Update successful |
| **Exit code 1** | Update failed, automatic rollback succeeded (previous state restored) |
| **Exit code 2** | Update failed, rollback ALSO failed (**CRITICAL** — manual intervention needed) |

**Example output:**

```
Applying update plan...

  [1/6] Validating configuration... passed
  [2/6] Taking database snapshot... done (snapshot-20260328-120000.sql)
  [3/6] Applying database migrations... done (2 migrations)
  [4/6] Pulling new container images... done (1m 34s)
  [5/6] Restarting services... done
  [6/6] Running health checks... all healthy

Update applied successfully.
  postfix:   1.2.0 → 1.3.0
  rspamd:    3.8.0 → 3.9.0
  api:       0.4.0 → 0.5.0
```

**Example failure output:**

```
Applying update plan...

  [1/6] Validating configuration... passed
  [2/6] Taking database snapshot... done
  [3/6] Applying database migrations... done
  [4/6] Pulling new container images... done
  [5/6] Restarting services... done
  [6/6] Running health checks... FAILED
        rspamd: unhealthy after 60s (exit code 1)

  Automatic rollback initiated...
  [R1/3] Restoring database... done
  [R2/3] Reverting containers... done
  [R3/3] Health checks... all healthy

  Update rolled back successfully. System restored to previous state.
  Check rspamd logs: vectis logs rspamd
```

---

### vectis update rollback

| Property | Value |
|----------|-------|
| **Input** | `[--restore-database]` (rolls back the last update) |
| **Output** | Waits for the end of the rollback and prints the result. `--json`: `{ status: "success" \| "failed", job_id, error }` |
| **Side effects** | Reverts container images and configuration. Restores the DB snapshot if the update changed the structure of the database, but only with `--restore-database` |
| **Exit code 0** | Rollback successful |
| **Exit code 1** | Rollback failed (**CRITICAL**), there is no update to roll back, the database would have to go back and `--restore-database` is missing (nothing changes), or no result within 15 minutes |

---

### vectis update self

| Property | Value |
|----------|-------|
| **Input** | Optional: `--force` (also while the orchestrator is busy, e.g. because an update hangs) |
| **Output** | Progress; restart notice |
| **Side effects** | Refreshes the `vectis` program on the host, and recreates the orchestrator and API containers at their pinned tags (bypasses orchestrator state machine) |
| **Exit code 0** | Self-update successful |
| **Exit code 1** | Self-update failed, reverted to previous images; or refused, nothing restarted, because an update, a rollback or `vectis config apply` is running |

---

## E.6 Data Management Commands

### vectis backup create

| Property | Value |
|----------|-------|
| **Input** | Optional: `--output /path/to/backup.tar.gz` (default `/var/vectis/backups/vectis-YYYYMMDD-HHMMSS.tar.gz`); `--db-host <host>` dumps the DB over TCP from a directly-reachable Postgres (requires `pg_dump` on the host) instead of the default `docker exec` into the `vectis-postgres` container |
| **Output** | Progress per component; final: backup path + size |
| **Side effects** | Creates backup archive |
| **Exit code 0** | Backup complete |
| **Exit code 1** | Backup failed (partial file cleaned up) |

**Example output:**

```
Creating backup...
  [1/4] Database dump... done (12 MB)
  [2/4] Mail data... done (2.3 GB, 4,812 files)
  [3/4] Configuration... done
  [4/4] DKIM keys... done

Backup saved: /var/vectis/backups/vectis-20260328-120000.tar.gz (2.4 GB)
```

---

### vectis backup restore

| Property | Value |
|----------|-------|
| **Input** | Path to backup archive (required). `--confirm` flag required (destructive operation). `--skip-mail` leaves the mail on the server as it is |
| **Output** | Restore progress; service restart notification; whether the backup had no mail in it; the release the server runs now, if it is older than this command. `--json`: `{ status, backup_path, mail_restored }` |
| **Side effects** | Unpacks the mail on the mail volume. Then stops all services, replaces database, configuration (except `secrets.yaml`) and DKIM keys, adds the mail, has the server write its generated configuration for the restored data (Spec D.8a), and starts all services. The server runs the release the backup is from |
| **Mail** | Added to what is there; nothing is deleted or overwritten. A message that was read or flagged since the backup counts as the same one. One that was deleted or moved to another folder comes back |
| **Erasures** | The list of erased people (`erasure_tombstones`) keeps the entries the backup doesn't have, so the API repeats those erasures when it starts |
| **Exit code 0** | Restore complete, configuration written, services started |
| **Exit code 1** | Restore failed, the services are started again. Before the database is loaded nothing has changed; the load itself is all or nothing. After that, the message says what is restored already, and the same command again finishes the job. Or: Ctrl-C before the database is loaded; later the restore finishes. Or: another restore or `config apply` is running, nothing has changed. Or: everything is restored and the services run, but the server couldn't write its configuration. The message then says how to finish |

---

### vectis domain add

| Property | Value |
|----------|-------|
| **Input** | `--name example.com` (required). Optional: `--max-mailboxes 50`, `--no-dkim`. (`--spam-threshold` was removed in v0.1.50 and exits 2 with guidance: the per-domain override is now a Pro setting made through the API or admin UI.) |
| **Output** | Domain created; DKIM DNS record to add; deliverability reminder |
| **Side effects** | Inserts domain in Postgres; generates DKIM keys; adds the domain to Rspamd's signing config and reloads Rspamd. If that last step fails (say, an update is running, or this command and the server are of different releases), the domain is added all the same and a warning on stderr says how to finish. The files it rewrites follow the current `config.yaml`, so an edit there that hasn't been applied yet can already take effect in them |
| **Exit code 0** | Domain added |
| **Exit code 1** | Error (domain already exists, invalid name, etc.) |

**Example output:**

```
Domain example.com created.

Add this DNS TXT record for DKIM:
  Name:  202603._domainkey.example.com
  Value: v=DKIM1; k=rsa; p=MIIBIjANBgkqh...

Also ensure these DNS records exist:
  SPF:   v=spf1 mx a ip4:203.0.113.10 -all
  DMARC: v=DMARC1; p=quarantine; rua=mailto:dmarc@example.com

Check deliverability: vectis domain check example.com
```

---

### vectis domain list

| Property | Value |
|----------|-------|
| **Input** | Optional: `--active-only`, `--json` |
| **Output** | Domain list with status and mailbox count |
| **Side effects** | None |
| **Exit code 0** | Always |

---

### vectis domain remove

| Property | Value |
|----------|-------|
| **Input** | `--name example.com` (required), `--confirm` (required — destructive) |
| **Output** | Removal confirmation |
| **Side effects** | Deletes domain from Postgres; removes it from Rspamd's config and reloads Rspamd (if that fails, a warning on stderr says how to finish). Refuses (exit 1) if mailboxes or aliases still exist |
| **Exit code 0** | Domain removed |
| **Exit code 1** | Error (not found, mailboxes/aliases present, `--confirm` omitted) |
| **Exit code 2** | `--name` missing |

---

### vectis mailbox add

| Property | Value |
|----------|-------|
| **Input** | `--email user@example.com` and `--password` (both required; the password has 8 to 128 characters). Optional: `--quota 2048`, `--display-name "User Name"`, `--existing-mail delete` or `keep` (what happens to mail, filter rules, and webmail contacts and settings an earlier mailbox with this address left) |
| **Output** | Mailbox created confirmation |
| **Side effects** | Inserts mailbox in Postgres; capitals in the address are stored in lower case |
| **Exit code 0** | Mailbox added |
| **Exit code 1** | Error (domain not found, mailbox exists, an alias with this address would take its mail, an earlier mailbox left mail or webmail data and `--existing-mail` is missing, or the webmail doesn't answer and `--existing-mail` isn't `keep`) |
| **Exit code 2** | `--email` or `--password` missing, malformed, or the password is too short or too long |

---

### vectis mailbox resume-send

Lets a mailbox send again after `vectis mailbox suspend-send` or an automatic suspension.

| Property | Value |
|----------|-------|
| **Input** | `--email user@example.com` (required) |
| **Output** | Confirmation |
| **Side effects** | Ends the suspension in Postgres and starts the mailbox's count for this hour again in Valkey. If Valkey can't be reached, the suspension still ends and a warning says that the mailbox may be suspended again before the next full hour |
| **Exit code 0** | Sending re-enabled |
| **Exit code 1** | Error (domain or mailbox not found, database unreachable) |
| **Exit code 2** | `--email` missing or malformed |

---

### vectis admin reset-password

Gives an admin a new random password, for when nobody can sign in or receive a reset link. Run it on the server: `sudo vectis admin reset-password admin@example.com`.

| Property | Value |
|----------|-------|
| **Input** | Optional: the admin's email address (default: `admin_email` in `secrets.yaml`), `--disable-totp` if the authenticator app is lost too |
| **Output** | `admin_email=…` and `admin_password=…` |
| **Side effects** | Replaces the password hash in Postgres, cancels unused reset links and ends all of the admin's sessions. `--disable-totp` also turns TOTP off and removes its secret. API keys keep working. If Valkey can't be reached, the password still changes and a warning says how to end the sessions |
| **Exit code 0** | Password changed |
| **Exit code 1** | Error (no such admin, database unreachable) |

---

### vectis mailbox list

| Property | Value |
|----------|-------|
| **Input** | Optional: `--domain example.com` (default: all domains), `--json` |
| **Output** | Mailbox list (email, quota, active, sending status, created) |
| **Side effects** | None |
| **Exit code 0** | Mailboxes listed |
| **Exit code 1** | Error (named domain not found) |

---

### vectis mailbox remove

| Property | Value |
|----------|-------|
| **Input** | `--email user@example.com` (required), `--confirm` (required — destructive). Optional: `--keep-mail` |
| **Output** | Removal confirmation, and whether mail was deleted |
| **Side effects** | Deletes the mailbox from Postgres, then its mail and filter rules from the `vectis_mail-data` volume, then its webmail contacts and settings (through the orchestrator). `--keep-mail` leaves all of that |
| **Exit code 0** | Mailbox removed |
| **Exit code 1** | Error (domain/mailbox not found, `--confirm` omitted, the folder with the mail could not be found, in which case nothing is removed, or the mailbox is removed but its mail could not be deleted; the message names the folder). A webmail that can't be reached is no error: its contacts and settings are deleted as soon as it can, and the output says so |
| **Exit code 2** | `--email` missing or malformed |

---

### vectis logs

| Property | Value |
|----------|-------|
| **Input** | Service name (required): postfix, dovecot, rspamd, clamav, postgres, valkey, api, admin-ui, traefik, orchestrator. Flags: `--tail N`, `--since TIMESTAMP`, `--follow` |
| **Output** | Log lines from specified service |
| **Side effects** | None |
| **Exit code 0** | Always |

---

### vectis fail2ban setup

Sets up Fail2ban on the host for SSH and mailbox logins. `vectis install` does this too; run it by hand on a server installed by an older version, or after changing the SSH port.

| Property | Value |
|----------|-------|
| **Input** | None. Must run as root on the host |
| **Output** | Confirmation, and how to list blocked addresses |
| **Side effects** | Installs Fail2ban if missing; writes `jail.d/vectis.conf`, `filter.d/vectis-postfix.conf` and `action.d/vectis-docker-user.conf` under `/etc/fail2ban`, and a systemd drop-in; restarts Fail2ban. `/etc/fail2ban/jail.local` is not touched, and any option set there wins |
| **Exit code 0** | Both jails are running |
| **Exit code 1** | Not root, Fail2ban could not be installed or started, or only SSH is protected (no Postfix log yet, no `DOCKER-USER` chain, or the mail jail failed to start). The message says which |

An address with 10 refused SMTP logins in a day is dropped on 465, 587, 993, 995 and 4190 for an hour, doubling for repeat offenders up to a week. Port 25 is never blocked. IMAP and POP3 failures aren't counted. A login refused because Dovecot can't reach its database does count, because Postfix logs it like a wrong password. IPv6 clients can't be banned, because Docker presents them to the containers as its own gateway address.

---

## E.7 Global Flags

All commands support:

| Flag | Purpose |
|------|---------|
| `--json` | Output structured JSON instead of human-readable text |
| `--quiet` | Suppress non-essential output (only errors and final result) |
| `--verbose` | Show detailed debug output |
| `--config-dir PATH` | Override default config directory (default: `/etc/vectis/`) |
| `--help` | Show help for the command |
| `--version` | Show Vectis CLI version |
