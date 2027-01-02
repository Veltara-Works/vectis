# D. Orchestrator State Machine

**Status:** DRAFT — For review with Copilot before integration into Spec v1.1  
**Prepared by:** Claude (round 5)  
**Complements:** Vectis Architecture v1.3, Implementation Spec v1.0

---

## D.1 Overview

The orchestrator is a stateful component with well-defined states and transitions. It is the only component with Docker socket access, and it enforces serialised execution — only one operation can be active at a time.

The orchestrator exposes an internal HTTP API (bearer token authenticated, internal network only) consumed by the Go API. It persists its state to both Valkey (for fast queries) and Postgres (for persistence across restarts).

---

## D.2 States

| State | Description | API Accepts |
|-------|-------------|-------------|
| `idle` | No operation in progress. System is stable. | plan, apply (if plan exists), rollback, recreate |
| `planning` | Computing diff between current and desired state. | status only |
| `validating` | Running validation checks on planned changes. | status only |
| `applying` | Executing the update plan (snapshot → migrate → pull → restart → health check). | status only |
| `rolling_back` | Reverting to previous state after failure or manual trigger. | status only |
| `failed` | Last operation failed. System may be in inconsistent state. | rollback, plan, recreate |
| `completed` | Last operation completed successfully. Transitions to idle automatically. | plan, apply, rollback, recreate |
| `recreating` | `vectis config apply` is recreating the services whose compose block changed (#262). Not part of the update pipeline; no rollback. | status only |

---

## D.3 State Transitions

All transitions not listed below are rejected with `HTTP 409 Conflict`.

| From | To | Trigger | Notes |
|------|----|---------|-------|
| `idle` | `planning` | `POST /plan` | Orchestrator computes diff |
| `planning` | `idle` | Plan computation completes | Plan stored in memory and Postgres |
| `planning` | `failed` | Plan computation error | e.g., cannot reach Docker, cannot connect to registry |
| `idle` | `validating` | `POST /apply` | Requires a stored plan; begins validation |
| `validating` | `applying` | All validation checks pass | Automatic transition |
| `validating` | `failed` | Validation fails | Plan rejected; no changes made to system |
| `applying` | `idle` | All health checks pass post-update | Update successful; history recorded |
| `applying` | `rolling_back` | Health check failure or timeout | Automatic rollback triggered |
| `applying` | `failed` | Error before snapshot taken | Nothing to rollback; e.g., image pull fails before any state change |
| `idle` | `rolling_back` | `POST /rollback` | Manual rollback request |
| `failed` | `rolling_back` | `POST /rollback` | Recovery from failed state |
| `rolling_back` | `idle` | Rollback succeeds | System restored to previous state |
| `rolling_back` | `failed` | Rollback fails | **CRITICAL:** Manual intervention required |
| `idle` / `completed` / `failed` | `recreating` | `POST /internal/recreate/begin` | `config apply` reserves the orchestrator before reading the live compose (#262); `domain add` and `domain remove` do while they rewrite the Rspamd config (#433). Refused during an orchestrator self-replace window |
| `recreating` | `idle` (or `failed` if it was `failed`) | `POST /internal/recreate/cancel`, or the reservation expires (10 min) unused | Nothing to recreate, or the CLI stopped before writing |
| `recreating` | `idle` | Every removal and recreate succeeded, each recreated service healthy | History `action = recreate`, `status = completed` |
| `recreating` | `failed` | A step failed (stops there; later steps skipped) | No rollback: the change is configuration. Fix it and re-run `config apply` (allowed from `failed`) |

### Transition diagram (text representation)

```
                    ┌────────────┐
          ┌────────>│    idle    │<──────────────┐
          │         └─────┬──┬──┘               │
          │          plan │  │ apply        rollback
          │               │  │              succeeds
          │               v  │                  │
          │         ┌─────────┐           ┌─────┴──────┐
     plan │         │planning │           │rolling_back│
  completes         └────┬────┘           └─────┬──────┘
          │              │                      │
          │         error│               rollback│fails
          │              │                      │
          │              v                      v
          │         ┌────────┐            ┌────────┐
          └─────────│ failed │<───────────│ failed │
                    └────┬───┘            └────────┘
                         │
                    rollback
                         │
                         v
                    ┌──────────┐
             ┌─────│validating│
             │     └─────┬────┘
             │           │ passes
        fails│           v
             │     ┌──────────┐
             │     │ applying  │
             │     └──┬────┬──┘
             │        │    │
             │   health│  health
             │   check │  check
             │   fails │  passes
             │        │    │
             v        v    v
          failed   rolling  idle
                    _back
```

---

## D.4 Concurrency Control

### Locking mechanism

The orchestrator uses a Postgres advisory lock to ensure mutual exclusion:

```go
// At the start of any operation
_, err := db.Exec("SELECT pg_advisory_lock(1)")  // lock ID 1 = orchestrator
if err != nil {
    return ErrOrchestratorBusy
}
defer db.Exec("SELECT pg_advisory_unlock(1)")
```

### Behaviour under contention

- If a second request arrives while an operation is active, the Go API (not the orchestrator) checks the current state in Valkey and returns `409 Conflict` immediately — it doesn't even forward the request to the orchestrator.
- The `409` response includes the current state and operation start time so the admin can monitor progress.

### Crash recovery

- If the orchestrator process crashes mid-operation, the Postgres connection drops, which automatically releases the advisory lock.
- On restart, the orchestrator checks `orchestrator_history` for the last operation:
  - If `status = running` → set to `failed`, enter `failed` state
  - If `status = completed` → enter `idle`
  - If `status = failed` → remain in `failed`
- The admin can then decide whether to rollback or re-attempt.

---

## D.5 Timeout Configuration

| Operation | Default Timeout | Configurable | Notes |
|-----------|----------------|--------------|-------|
| Image pull (per image) | 300s | Yes (config.yaml) | ClamAV image is ~1 GB, needs longer on slow connections |
| Container health check | 120s | Yes, per service | ClamAV needs longer startup (signature loading) |
| DB migration (total) | 60s | No | Should be fast; failure triggers rollback |
| Full apply cycle | 600s | Yes (config.yaml) | Overall timeout for the entire apply operation |
| Rollback (total) | 300s | No | Own time, also for an automatic rollback after the 600s of the update are over. If it runs out, the stopped services are started again |

### Per-service health check timeouts

| Service | Default Health Timeout | Rationale |
|---------|----------------------|-----------|
| Postfix | 30s | Fast startup |
| Dovecot | 30s | Fast startup |
| Rspamd | 60s | Loads rules and models |
| ClamAV | 180s | Loads virus signature database (~1–2 GB in memory) |
| Postgres | 30s | Fast startup |
| Valkey | 15s | Very fast startup |
| Go API | 30s | Depends on Postgres + Valkey being healthy first |
| Admin UI | 15s | Static file serving |

These timeouts are used by the orchestrator to determine how long to wait for Docker's HEALTHCHECK to report `healthy` after a container restart.

---

## D.6 Apply Sequence (Detailed)

When `POST /apply` is called, the orchestrator executes this sequence:

```
1. VALIDATE
   1.1  Verify stored plan exists and is not stale
   1.2  Validate config.yaml syntax (JSON Schema)
   1.3  Validate config.yaml semantics (domain format, port ranges, etc.)
   1.4  Dry-run DB migrations (if supported by migration tool)
   1.5  Verify required container images are available in registry
   1.6  Verify disk space is sufficient (images + snapshot)
   1.7  Optional: verify DNS readiness (DKIM/SPF/DMARC records)
   → If any validation fails: set state = failed, return errors

2. SNAPSHOT
   2.1  Run pg_dump of Vectis database → /var/vectis/snapshots/pre-update-{timestamp}.sql
   2.2  Record current container versions in orchestrator_history
   2.3  Record current config hash
   → If snapshot fails: set state = failed (no changes made yet)

3. MIGRATE
   3.1  Apply forward-only DB migrations in order
   → If migration fails: restore from snapshot (step 2.1), set state = rolling_back → idle

4. UPDATE CONTAINERS
   4.1  Pull new container images (in parallel where possible)
   4.2  Stop services in reverse dependency order:
        Admin UI → Go API → Rspamd → ClamAV → Dovecot → Postfix → Valkey → Postgres
   4.3  Apply new docker-compose.yml (generated by config engine)
   4.4  Start services in dependency order:
        Postgres → Valkey → Postfix → Dovecot → Rspamd → ClamAV → Go API → Admin UI
   → If pull fails: set state = failed (DB already migrated → attempt rollback)
   → If start fails: attempt rollback

5. HEALTH CHECK
   5.1  Wait for each container's Docker HEALTHCHECK to report healthy
   5.2  Use per-service timeouts (see D.5)
   5.3  Check services in dependency order
   → If any service fails health check: trigger full rollback

6. COMPLETE
   6.1  Update orchestrator_history: status = completed
   6.2  Set state = idle
   6.3  Report success to API
```

### Service dependency order

The start/stop order matters because services depend on each other:

```
Postgres ─── Valkey ─── Postfix ─── Dovecot
                │         │
                │         └── Rspamd ─── ClamAV
                │
                └── Go API ─── Admin UI
```

Start order: left to right (dependencies first).  
Stop order: right to left (dependents first).

---

## D.7 Rollback Sequence (Detailed)

Rollback is triggered either automatically (health check failure) or manually (`POST /rollback`).

A manual rollback undoes the last update: the latest `apply` in `orchestrator_history` that has a snapshot, so the latest one that got as far as changing something. Plans, recreates (D.9a), interrupted rollbacks and updates that stopped before their snapshot don't count. An update keeps its snapshot if its automatic rollback fails, so that somebody can remove the cause and roll back again. If there is no such update, if it has been rolled back completely already, by itself or by hand, or if its snapshot is gone, the request is refused with 409 `NO_SNAPSHOT` and nothing changes. A second rollback of the same update would have nothing left to do.

The database only goes back if the update changed its structure (ADR-016, Amendment A). Then accounts, passwords and settings that were changed since the update get lost. A manual rollback, which can come weeks after the update, is therefore refused with 409 `DATABASE_RESTORE` and the time of the snapshot, unless the request says `restore_database: true`. An automatic rollback doesn't ask: its snapshot is only minutes old, and without it the server would stay without a dashboard.

```
1. STOP CURRENT CONTAINERS
   1.1  Stop all Vectis containers except Postgres, Valkey and the orchestrator (reverse dependency order)

2. RESTORE DATABASE, if the update changed its structure
   2.1  Compare schema_migrations (version and dirty flag) in the snapshot and in the database
   → If they are the same: the database stays as it is, go to 3
   2.2  Load /var/vectis/snapshots/pre-update-{timestamp}.sql as the superuser, inside the Postgres
        container, in one transaction that replaces the whole schema. Only the list of erased people
        (erasure_tombstones) stays, so that the API repeats their erasure when it starts
   2.3  Put the operations since the update back into orchestrator_history
   → If the load fails: the database is as it was; start the stopped containers again,
     set state = failed (CRITICAL — manual intervention required)

3. REVERT CONTAINERS
   3.1  Put back the docker-compose.yml and the configuration files from before the update
   3.2  Have the previous version write its configuration files again, for the domains and settings
        that there are now: `vectis config generate` in a throwaway container of its API image
   → If that fails or takes more than 30 seconds: log a warning and go on with the files from 3.1.
     Domains that were added since the update are missing in them until the next `vectis config apply`
   3.3  Recreate the containers and start them in dependency order

4. HEALTH CHECK
   4.1  Wait for all health checks to pass
   → If health checks fail after rollback: set state = failed (CRITICAL)

5. COMPLETE
   5.1  Update orchestrator_history: status = rolled_back
   5.2  Set state = idle
   5.3  Report rollback result to API
```

### Critical failure: rollback fails

If rollback itself fails (step 2.2 or 4.1), the system enters the `failed` state with no automated recovery path. The orchestrator:

1. Logs detailed error information
2. Sends alert (email/webhook) with subject "CRITICAL: Vectis rollback failed — manual intervention required"
3. Remains in `failed` state
4. The admin must follow the manual recovery procedure in `docs/notes/disaster-recovery-runbook.md`, Scenario C

---

## D.8 Orchestrator Self-Update

The orchestrator cannot restart itself. Self-updates are a special case handled by the CLI on the host:

### Flow

```
1. vectis update self
2. CLI checks registry for new orchestrator + API images
3. CLI pulls new images
4. CLI stops orchestrator container
5. CLI stops API container
6. CLI updates docker-compose.yml with new image tags (for orchestrator + API only)
7. CLI starts new orchestrator container
8. CLI starts new API container
9. CLI runs health checks on both
10. If health checks fail:
    - CLI reverts docker-compose.yml to previous tags
    - CLI restarts previous images
    - CLI reports failure
11. If health checks pass:
    - CLI reports success
```

This is the **only operation** that bypasses the orchestrator's state machine. It is implemented entirely in the CLI binary running on the host (not inside any container).

---

## D.8a Writing the Configuration at Start

When the orchestrator starts, it compares its release with the one it noted in Valkey last (`orchestrator:last_seen_version`). If they differ, or if there is no note, it renders the compose file and the generated configuration from its own templates, `config.yaml` and the database, writes the files that differ, and brings the services onto them. It notes its release when that went well, and answers health checks only after it has tried.

`vectis backup restore` uses this: with the services stopped and the data restored, it deletes the note, starts the orchestrator, and starts the other services once the note is back. Without that, the generated files would still be those from before the restore, and Rspamd, for one, wouldn't sign mail from the restored domains.

---

## D.9 Plan Staleness

A stored plan can become stale if the system state changes between `plan` and `apply`. The orchestrator checks for staleness at the start of `apply`:

- Compare current config.yaml hash against the plan's recorded hash
- Compare current container versions against the plan's baseline versions
- If either has changed, reject the apply with `PLAN_STALE` error and require a new plan

This prevents applying an update plan that was computed against a different system state.

---

## D.9a Config-apply recreate (#262)

`vectis config apply` rewrites the live `docker-compose.yml`. Settings that live in the compose (container environment, healthchecks, `mem_limit`, mounts, optional services switched on or off) only take effect when the container is recreated, so `config apply` asks the orchestrator to do it:

1. The CLI holds an exclusive lock on the config dir for the whole run (a restore holds it too), and reserves the orchestrator (`POST /internal/recreate/begin`, state `recreating`) before reading the live compose, so no plan, apply, rollback or self-replace can start until the run ends. An unreachable orchestrator is tolerated only when nothing needs recreating. It refuses, writing nothing, if the CLI renders different vectis-* image tags than the live compose (versions change only through `vectis update apply`). It compares the live and rendered compose per service (decoded values; formatting and key order don't count) and merges any recreate a previous run left pending (`.config-apply-recreate-pending.json` in the config dir). When a recreate is needed it first pins newly enabled vectis-* services to the installed release's signed manifest (on a pinned install; refuses if it can't), and writes the pending marker atomically, all before the first live write. An unreadable marker stops the run rather than being ignored. It then backs up the live compose (`docker-compose.yml.pre-config-apply-<UTC>`), writes the new files, drops the reload/restart for services being recreated, and sends `POST /internal/recreate`.
2. The orchestrator consumes the reservation, takes the advisory lock (same as plan/apply), validates the request against the live compose (names `^[a-z0-9][a-z0-9-]{0,40}$`; never `orchestrator`; core services can't be removed; a removed service must be gone from the compose, a recreated one present), and records `action = recreate` in `orchestrator_history`.
3. Removed services are stopped (30 s) and their containers removed (volumes kept). Changed and added services are recreated in `ServiceStartOrder`, then the rest alphabetically, with `docker compose up -d --no-deps --force-recreate <svc>` (forced, so a retry or a superseded config reload always replaces the container), each waiting for its healthcheck (`ServiceHealthTimeouts`, default 60 s) or, without one, for 5 s of running (measured from the container's `State.StartedAt`). Postfix's queue lives on the `postfix-spool` volume (#298), so a recreate keeps it. A `postfix` container without that mount (an install still on a pre-#298 compose, e.g. after a rollback) holds its queue in its writable layer: before recreating it the orchestrator checks the queue (`postqueue -j`), flushes a non-empty one and gives it 60 s to deliver, and if mail is still queued (or the container isn't running, so the queue can't be read) the postfix step fails rather than deleting it.
4. The first failure stops the run; the rest are reported as skipped and the state becomes `failed`. The CLI keeps the pending marker, so the next `config apply` retries them.

A change to the orchestrator's own compose block is not recreated here; it takes effect on the next `vectis update apply` (self-replace helper, D.8).

Recreate rows in `orchestrator_history` carry no snapshot; a rollback (D.7) looks for the last update, so a recreate after it doesn't hide that update's snapshot.

## D.10 Orchestrator Internal API

The orchestrator exposes these internal HTTP endpoints (Docker internal network only, bearer token authenticated):

| Method | Endpoint | Request Body | Response |
|--------|----------|-------------|----------|
| POST | /internal/plan | `{}` | `{ plan: {...}, state: "idle" }` |
| POST | /internal/apply | `{}` | `{ job_id: "uuid", state: "validating" }` |
| POST | /internal/rollback | `{ restore_database: false }` (optional) | `{ job_id: "uuid", state: "rolling_back" }` once the rollback runs; its result shows in the status. 409 `NO_SNAPSHOT` (no update to roll back), `DATABASE_RESTORE` (the database would go back too, and the request doesn't agree to that) or `STATE_CONFLICT` |
| POST | /internal/recreate/begin | `{}` | `{ state: "recreating", data: { reservation: "uuid" } }`; 409 `STATE_CONFLICT` (busy or self-update window) |
| POST | /internal/recreate/cancel | `{ reservation }` | `{ state: "idle" }` |
| POST | /internal/recreate | `{ reservation, services: ["api", ...], removed: ["clamav", ...] }` | `{ state: "idle", data: { result: { success, steps: [{service, action, success, error, seconds}], skipped } } }` — synchronous (up to 15 min); 400 `INVALID_RECREATE`, 409 `STATE_CONFLICT` |
| POST | /internal/webmail/account | `{ address, action: "look", before: 0 }` | `{ data: { found: true } }`: whether the webmail has contacts, a signature and settings of this address. `action: "remove"` deletes them and ends its webmail sessions; with `before` (Unix time) only if the webmail account was created up to then. `action: "export"` returns them in `data.data`, or `too_large: true` above 16 MB. In any state. Without webmail in the compose file `found` is false, and `off: true` says that its volume is still there. 503 `WEBMAIL_UNAVAILABLE` if it doesn't answer |
| GET | /internal/status | — | `{ state: "idle", data: { last_operation: { job_id, type, state, started_at, ended_at, error } } }`; `ended_at` is absent while it runs |
| GET | /internal/health | — | `{ healthy: true }` |

All responses include the current state machine state. The Go API maps these to the public API endpoints documented in Section A.
