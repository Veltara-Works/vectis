# Vectis Mail — Disaster Recovery Runbook

**Status:** Active
**Created:** 2026-04-03
**Owner:** Veltara Works
**Audience:** System administrators, on-call operators
**Last tested:** 2026-05-30 — **two drills**:
1. Isolated backup-restore (P8-H1) PASSED — real prod backup restored to a working
   system in a sandbox. See [dr-drill-2026-05-30.md](dr-drill-2026-05-30.md).
2. **Full-rebuild Scenario B** PASSED on a clean-OS rebuild — service health +
   mail send/receive after restore both verified for the first time. See
   [dr-drill-scenario-b-2026-05-30.md](dr-drill-scenario-b-2026-05-30.md).
   ⚠️ It also found the **documented `vectis backup restore` host procedure does
   NOT work as written** (Finding B — see ⚠️ in Scenario B below), a
   **backup secrets leak** (Finding A — `secrets.yaml.*` renamed copies were
   included in archives), and a **destructive restore** (Finding E — restore wiped
   the live `secrets.yaml`). **All three are fixed in code (branch
   `dr-scenario-b-2026-05-30`) and ship in the next release.** Until that release is
   deployed, prod still runs the old path — use the manual fallback in step 7.

---

## 1. Recovery Objectives

| Metric | Target | Notes |
|--------|--------|-------|
| **RPO** (Recovery Point Objective) | 24 hours | Based on default daily backup schedule (`0 3 * * *`). Configurable via `config.yaml` `backup.schedule`. |
| **RTO** (Recovery Time Objective) | 1 hour | Full restore from backup on a prepared server. Excludes DNS propagation time. |
| **MTTR** (Mean Time to Repair) | 2 hours | Includes diagnosis, restore, and verification. |

**Note:** RPO can be reduced to as low as 1 hour by adjusting the backup cron schedule. For critical deployments, consider `0 * * * *` (hourly backups) with a shorter retention period.

---

> ✅ **2026-05-30 drill gaps — REMEDIATED** (see [dr-drill-2026-05-30.md](dr-drill-2026-05-30.md)):
> 1. **Backup persistence (F1) — FIXED.** The api service now bind-mounts
>    `/var/vectis/backups` (compose template + applied to prod; durability
>    proven across a container recreate). Permanent from v0.1.18.
> 2. **Scheduled backups (F2) — FIXED.** An in-app cron scheduler ships in
>    v0.1.18; a host-cron stopgap (`/etc/cron.d/vectis-backup`, daily 02:00,
>    30-day retention) gives prod scheduled durable backups right now. At the
>    v0.1.18 cutover, set `backup.enabled: true` AND remove the stopgap cron.

---

## 2. What's Protected

### Included in backups
- **PostgreSQL database** — all tables (domains, mailboxes, aliases, admins, sessions, audit log, orchestrator history, etc.)
- **Mail data** — all Maildir directories at `/var/vectis/mail/`
- **Configuration** — `/etc/vectis/config.yaml` (secrets.yaml is excluded for security)
- **DKIM private keys** — `/var/vectis/dkim/`

### NOT included in backups (manual recovery required)
- **`/etc/vectis/secrets.yaml`** — contains DB passwords, API secret, orchestrator token, backup encryption key. Must be backed up separately via secure out-of-band mechanism (e.g., encrypted vault, password manager).
- **Docker images** — pulled from GHCR on install; not backed up.
- **TLS certificates** — re-provisioned automatically by Traefik (ACME) on startup; the `cert-extractor` sidecar then splits Traefik's `acme.json` into mail-stack PEM files and HUPs Postfix/Dovecot on rotation. No backup of cert material is needed; both certificate chains rebuild from a clean ACME challenge. With your own certificate (`tls.provider: custom`) keep a copy of its files (`tls.cert_path`, `tls.key_path`): `vectis install` stops without them, so you need them before you can restore. Backups contain them only if they are in `/etc/vectis`. A restore then brings back the files from the day of the backup: put newer ones in their place again.
- **Fail2ban state** — jail state is ephemeral; rebuilds on restart.

---

## 3. Backup Verification

### 3.1 Verify backup exists and is recent

```bash
vectis backup list
```

Expected output: at least one backup within the RPO window (24 hours by default).

### 3.2 Verify backup integrity

```bash
# For unencrypted backups:
tar -tzf /var/vectis/backups/vectis-YYYYMMDD-HHMMSS.tar.gz | head -20

# Verify database dump is present:
tar -tzf /var/vectis/backups/vectis-YYYYMMDD-HHMMSS.tar.gz | grep database.sql
```

For encrypted backups (`.tar.gz.enc`), integrity can only be verified by attempting a restore to a test environment.

### 3.3 Scheduled verification (recommended)

Add a weekly cron job to verify the most recent backup:

```bash
# /etc/cron.weekly/vectis-backup-verify
#!/bin/bash
LATEST=$(ls -t /var/vectis/backups/vectis-*.tar.gz 2>/dev/null | head -1)
if [ -z "$LATEST" ]; then
    echo "ALERT: No Vectis backup files found" | logger -t vectis-backup
    exit 1
fi
AGE=$(( ($(date +%s) - $(stat -c %Y "$LATEST")) / 3600 ))
if [ "$AGE" -gt 48 ]; then
    echo "ALERT: Most recent Vectis backup is ${AGE}h old (>48h)" | logger -t vectis-backup
    exit 1
fi
echo "OK: Vectis backup ${LATEST} is ${AGE}h old" | logger -t vectis-backup
```

### 3.4 Full backup validation procedure (monthly)

Run this procedure monthly to confirm backups are fully restorable:

```bash
# 1. Create a temporary directory for test restore.
TESTDIR=$(mktemp -d /tmp/vectis-validate-XXXXXX)
LATEST=$(ls -t /var/vectis/backups/vectis-*.tar.gz 2>/dev/null | head -1)

# 2. Extract the archive.
tar -xzf "$LATEST" -C "$TESTDIR"

# 3. Verify all expected components are present.
echo "=== Checking archive contents ==="
for FILE in database.sql; do
    if [ -f "$TESTDIR/$FILE" ]; then
        echo "  [OK] $FILE ($(wc -c < "$TESTDIR/$FILE") bytes)"
    else
        echo "  [FAIL] $FILE missing!"
    fi
done

for ARCHIVE in mail-data.tar config.tar dkim.tar; do
    if [ -f "$TESTDIR/$ARCHIVE" ]; then
        COUNT=$(tar -tf "$TESTDIR/$ARCHIVE" 2>/dev/null | wc -l)
        echo "  [OK] $ARCHIVE ($COUNT entries)"
    else
        echo "  [WARN] $ARCHIVE missing (may be empty if no data)"
    fi
done

# 4. Validate the SQL dump is parseable.
echo "=== Validating database dump ==="
if head -5 "$TESTDIR/database.sql" | grep -q "PostgreSQL"; then
    TABLES=$(grep -c "CREATE TABLE" "$TESTDIR/database.sql" || true)
    echo "  [OK] Valid PostgreSQL dump ($TABLES tables)"
else
    echo "  [FAIL] database.sql does not appear to be a valid dump"
fi

# 5. Clean up.
rm -rf "$TESTDIR"
echo "=== Validation complete ==="
```

**Expected output for a healthy backup:**
- `database.sql` present and valid PostgreSQL dump
- `mail-data.tar` present with Maildir entries (may be empty on fresh install)
- `config.tar` present with config files
- `dkim.tar` present with DKIM keys

**For encrypted backups** (`.tar.gz.enc`): Decrypt first using the backup encryption key:
```bash
# Decryption requires the vectis binary or a compatible AES-256-GCM decryptor.
# The simplest validation is a full test restore:
vectis backup restore "$LATEST" --confirm  # On a TEST server only!
```

---

## 4. Disaster Recovery Procedures

**If a restore fails halfway,** it starts the services again and says what is restored
already. Run the same command again to finish the job. Ctrl-C stops a restore only as
long as nothing has changed; after that it finishes. After a power cut, run it again too.
Until then the services may be down, and folders named `.vectis-restore-stage-*` may be
left in `/etc/vectis`, next to the DKIM keys and in the mail volume. The next restore
removes them. They can hold mail, DKIM keys and a copy of `secrets.yaml`, so delete them
if you don't restore again.

### Scenario A: Database corruption (services running, data corrupted)

**Symptoms:** API errors, missing data, constraint violations in logs.

**Procedure:**

1. **Confirm the issue:**
   ```bash
   vectis health
   docker compose logs vectis-api --tail=50
   ```

2. **Stop services to prevent further writes:**
   ```bash
   docker compose stop
   ```

3. **Restore from latest backup.** The mail isn't affected, so leave it as it is:
   ```bash
   vectis backup restore /var/vectis/backups/vectis-YYYYMMDD-HHMMSS.tar.gz --confirm --skip-mail
   ```

4. **Verify recovery:**
   ```bash
   vectis health
   vectis status
   ```

5. **Check mail flow:**
   - Send a test email to a mailbox
   - Verify delivery in Maildir
   - Check deliverability dashboard

**Expected duration:** 15-30 minutes.

---

### Scenario B: Complete server loss (rebuild on new server)

**Symptoms:** Server unreachable, hardware failure, hosting provider outage.

**Prerequisites:**
- A new server meeting Vectis requirements (Ubuntu 24.04 LTS, Docker Engine)
- A copy of the most recent backup archive
- A copy of `/etc/vectis/secrets.yaml` (from secure out-of-band storage)
- DNS access to update records

**Procedure:**

1. **Provision new server:**
   ```bash
   # Install Docker Engine
   curl -fsSL https://get.docker.com | sh

   # Install Vectis binary
   # (download from GHCR or copy from backup)
   ```

2. **Run preflight:**
   ```bash
   vectis preflight
   ```

3. **Restore secrets.yaml:**
   ```bash
   mkdir -p /etc/vectis
   # Copy secrets.yaml from secure storage
   chmod 0600 /etc/vectis/secrets.yaml
   ```

4. **Run install:**
   ```bash
   vectis install
   ```

5. **Stop services before restore:**
   ```bash
   docker compose stop
   ```

6. **Copy backup archive to new server:**
   ```bash
   scp -P <your-ssh-port> backup-server:/path/to/vectis-YYYYMMDD-HHMMSS.tar.gz /var/vectis/backups/
   ```

7. **Restore from backup:**
   ```bash
   vectis backup restore /var/vectis/backups/vectis-YYYYMMDD-HHMMSS.tar.gz --confirm
   ```
   This replaces the database, the configuration and the DKIM keys, and adds the
   mail to the mail on the server. Erasures (GDPR) made after the backup are
   unknown on a new server: repeat them.

   The server then runs the release the backup is from. To get the current one,
   run `vectis update plan` and `vectis update apply`.

   With a command older than v0.1.72 two things are left to do by hand:
   - The mail is still in `/var/vectis/mail` on the server itself, not in the
     Docker volume the mail services use:
     ```bash
     docker compose -f /etc/vectis/docker-compose.yml stop postfix dovecot
     cp -an /var/vectis/mail/. "$(docker volume inspect -f '{{.Mountpoint}}' vectis_mail-data)/"
     docker compose -f /etc/vectis/docker-compose.yml start dovecot postfix
     ```
   - `vectis config apply`: until then, mail from the restored domains may go out
     without a DKIM signature.

8. **Update DNS records to point to new server IP:**
   - A/AAAA records for mail hostname
   - MX records for all domains
   - PTR record (reverse DNS) — contact hosting provider

9. **Verify recovery:**
   ```bash
   vectis health
   vectis status
   # Check deliverability for each domain:
   # Admin UI → Deliverability → Run checks
   ```

**Expected duration:** 45-60 minutes (excluding DNS propagation).

---

### Scenario C: Orchestrator rollback (failed update)

**Symptoms:** Update applied, health checks failing, services degraded.

**Procedure:**

1. **Check what the orchestrator did:** see the Updates page of the admin UI, or
   ```bash
   docker logs vectis-orchestrator
   ```
   If the orchestrator detected the failure, it may have already auto-rolled back.

2. **Manual rollback:**
   ```bash
   vectis update rollback
   ```
   This reverts the containers and their configuration to the previous version. The
   database stays as it is, unless the update changed its structure. Then the command
   stops and says to which time the database would go back: accounts, passwords and
   settings that were changed since then are lost, the mail stays. To go ahead, add
   `--restore-database`.

3. **If the rollback fails,** the output of the command, the Updates page and
   `docker logs vectis-orchestrator` say why. Remove the cause (disk space, network,
   registry) and roll back again. That can be repeated: the database either goes back
   as a whole or stays as it was.

4. **Without the orchestrator,** if it doesn't start or the rollback keeps failing, do
   the same by hand. The newest `pre-update-*` files belong to the last update:
   ```bash
   S=$(docker volume inspect -f '{{.Mountpoint}}' vectis_snapshots); ls -t $S
   N=$S/pre-update-YYYYMMDD-HHMMSS
   cd /etc/vectis && docker compose stop

   # Only if the update changed the structure of the database (vectis health shows the
   # api restarting with "no migration found for version ..."):
   docker compose up -d --wait postgres
   grep -q 'PostgreSQL database dump complete' $N.sql &&   # otherwise the file is incomplete
   { echo 'BEGIN; SET client_min_messages = warning; DROP SCHEMA public CASCADE; CREATE SCHEMA public AUTHORIZATION pg_database_owner; GRANT USAGE ON SCHEMA public TO PUBLIC;' &&
     cat $N.sql && echo 'COMMIT;'; } |
     docker exec -i vectis-postgres psql -U postgres -d vectis -q -v ON_ERROR_STOP=1 && echo "database restored"

   cp $N-compose.yml docker-compose.yml
   [ ! -d $N-configs ] || cp -r $N-configs/. /var/vectis/generated/
   docker compose up -d
   ```
   Restoring the database by hand also undoes erasures (GDPR) that were made since the
   update. Repeat those.

5. **Verify:**
   ```bash
   vectis health
   ```

**Expected duration:** 5-10 minutes.

---

### Scenario D: Partial data loss (specific domain/mailbox)

**Symptoms:** Missing mailbox data, accidentally deleted domain.

**Procedure:**

1. **Create a current backup first** (to preserve current state):
   ```bash
   vectis backup create
   ```

2. **Restore from a backup that contains the lost data** to a temporary location:
   ```bash
   mkdir /tmp/vectis-restore
   tar -xzf /var/vectis/backups/vectis-YYYYMMDD-HHMMSS.tar.gz -C /tmp/vectis-restore
   ```

3. **Extract specific data:**
   - For mail data: copy specific Maildir from `mail-data.tar`
   - For database records: extract `database.sql` and query for specific rows

4. **Manually restore the specific data** using `psql` or file copy.

5. **Clean up:**
   ```bash
   rm -rf /tmp/vectis-restore
   ```

**Note:** This is a manual process. A full restore is simpler and also brings lost mail back, but it replaces the whole database and configuration.

---

## 5. Cross-Region Replication (Future)

For production deployments requiring geographic redundancy:

### Current recommendation (Phase 1.5)
- **Off-site backup copy:** Schedule daily rsync of `/var/vectis/backups/` to a remote server or object storage (S3, B2, etc.)
- **secrets.yaml:** Store in a password manager or encrypted vault accessible from both regions
- **DNS failover:** Use Cloudflare DNS with health checks for automatic failover (requires DNS TTL consideration)

### Future (Phase 3 — Clustering)
- Native multi-node clustering with shared state
- Docker overlay networks for cross-node communication
- Postgres replication for zero-RPO database recovery
- Valkey replication for session continuity

---

## 6. DR Drill Schedule

| Drill | Frequency | Procedure |
|-------|-----------|-----------|
| Backup verification | Weekly (automated) | Verify backup exists and is within RPO |
| Backup restore test | Monthly | Restore to test environment, verify data integrity |
| Full rebuild drill | Quarterly | Simulate Scenario B on a clean test server |
| Orchestrator rollback test | After each update | Verify rollback path works after applying updates |

### Drill checklist
- [ ] Latest backup is within RPO window
- [ ] Backup archive passes integrity check
- [ ] `secrets.yaml` is accessible from secure storage
- [ ] Restore completes without errors
- [ ] All services healthy after restore (`vectis health`)
- [ ] Mail send/receive works after restore
- [ ] Deliverability checks pass for all domains
- [ ] Admin UI accessible and functional
- [ ] Audit log intact

---

## 7. Contact Information

| Role | Contact |
|------|---------|
| System Owner | [Your name / role] |
| Hosting Provider | [Update with provider details] |
| DNS Provider | [e.g. Cloudflare, Route 53] |
| Production Server | [Update after production deployment] |

---

## 8. Key File Paths

| Path | Purpose | Backed up? |
|------|---------|-----------|
| `/etc/vectis/config.yaml` | System configuration | Yes |
| `/etc/vectis/secrets.yaml` | Sensitive credentials | **No** (manual) |
| `/var/vectis/mail/` | Maildir storage | Yes |
| `/var/vectis/dkim/` | DKIM private keys | Yes |
| `/var/vectis/backups/` | Backup archives | Source |
| `/var/vectis/snapshots/` | Pre-update DB snapshots | No (ephemeral) |
| `/var/vectis/certs/` | Mail TLS certificates | No (auto-renewed) |
