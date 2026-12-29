# G. Container Networking Topology

**Status:** DRAFT — For review with Copilot before integration into Spec v1.1  
**Prepared by:** Claude (round 5)  
**Complements:** Vectis Architecture v1.3, Implementation Spec v1.0

---

## G.1 Overview

Vectis uses Docker Compose named networks to control which containers can communicate with each other. This follows the principle of least privilege: a container should only be able to reach the services it actually needs.

The config engine generates the network definitions in `docker-compose.yml`. All networks are internal Docker bridge networks (not exposed to the host network) except where port mapping is required.

---

## G.2 Network Definitions

| Network | Purpose | Type |
|---------|---------|------|
| `vectis-frontend` | Web-facing traffic (Traefik ↔ UI, API) | bridge, **external** (`internal: false`) |
| `vectis-mail` | Mail service communication + public mail ports | bridge, **external** (`internal: false`) |
| `vectis-data` | Database and cache access | bridge, internal |
| `vectis-orchestrator` | Orchestrator control plane | bridge, internal |

### Docker Compose network configuration

```yaml
networks:
  vectis-frontend:
    driver: bridge
    internal: false  # Traefik needs external access for ACME challenges
  vectis-mail:
    driver: bridge
    internal: false  # mail flows to/from the public internet; Docker drops
                     # `ports:` on all-internal networks (see note)
  vectis-data:
    driver: bridge
    internal: true
  vectis-orchestrator:
    driver: bridge
    internal: true
```

Note: `vectis-frontend` and `vectis-mail` are the two non-internal networks. `vectis-frontend` is external so Traefik can reach Let's Encrypt for ACME challenges and accept incoming HTTP/HTTPS. `vectis-mail` MUST also be external: mail by definition flows in/out of the public internet (inbound 25, outbound MTA delivery, IMAPS from clients), and Docker silently drops `ports:` directives on a container whose networks are *all* `internal: true` — so marking `vectis-mail` internal meant Postfix/Dovecot host-port publishing (25/465/587/993/995) was never honoured while process-local healthchecks still reported healthy. Do **not** set it to `internal: true`.

---

## G.3 Container Network Membership

| Container | vectis-frontend | vectis-mail | vectis-data | vectis-orchestrator |
|-----------|:-:|:-:|:-:|:-:|
| Traefik | ✓ | | | |
| Go API (+ Admin UI) | ✓ | | ✓ | ✓ |
| Postfix | | ✓ | ✓ | |
| Dovecot | | ✓ | ✓ | |
| Rspamd | | ✓ | ✓ | |
| ClamAV | | ✓ | | |
| Postgres | | | ✓ | |
| Valkey | | | ✓ | |
| cert-extractor | | ✓ | | |
| Orchestrator | ✓ | | ✓ | ✓ |
| Webmail (Roundcube) | ✓ | ✓ | | |
| Loki | | | ✓ | |
| Promtail | | | ✓ | |
| Grafana | ✓ | | ✓ | |
| PgBouncer | | | ✓ | |

> **Note — ValidonX:** ValidonX is **not** a container in the stack. Licensing
> is an *outbound* integration: the API/orchestrator call the external ValidonX
> service over the internet (via `vectis-frontend` egress) using a per-domain
> egress key — there is no in-cluster `validonx-agent`. Earlier drafts of this
> spec listed one; it was never built.

> **Implementation note (Phase 1):** The Admin UI is not a separate container. The React SPA is compiled to static files and served directly by the Go API container. This is an intentional simplification — the Admin UI communicates exclusively via the API, so a separate container adds operational complexity without security benefit. The API container therefore appears on `vectis-frontend` in place of a dedicated UI container. If a future phase requires separation (e.g., for independent scaling), the SPA can be extracted with no API changes.

---

## G.4 Connectivity Matrix

This matrix shows which **core mail/data-plane** containers can reach which. "✓" means the two containers share at least one network and can communicate. Blank means no direct network path. The observability/webmail stack (Webmail, Loki, Promtail, Grafana, PgBouncer) is omitted here for brevity — its network memberships are in G.3. ValidonX is an external service (not a container) and is therefore not in the matrix.

| | Traefik | UI | API | Postfix | Dovecot | Rspamd | ClamAV | Postgres | Valkey | Orch. |
|-|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|
| **Traefik** | — | ✓ | ✓ | | | | | | | ✓ |
| **Admin UI** | ✓ | — | | | | | | | | |
| **Go API** | ✓ | | — | | | | | ✓ | ✓ | ✓ |
| **Postfix** | | | | — | ✓ | ✓ | ✓ | ✓ | | |
| **Dovecot** | | | | ✓ | — | | | ✓ | | |
| **Rspamd** | | | | ✓ | | — | ✓ | | ✓ | |
| **ClamAV** | | | | ✓ | | ✓ | — | | | |
| **Postgres** | | | ✓ | ✓ | ✓ | | | — | | |
| **Valkey** | | | ✓ | | | ✓ | | | — | |
| **Orch.** | ✓ | | ✓ | | | | | ✓ | ✓ | — |

---

## G.5 Design Rationale

### Why Admin UI cannot reach Postgres or Valkey

The Admin UI is a React SPA served as static files. It communicates exclusively with the Go API via HTTP. There is no reason for the UI container to have network access to the database or cache. If the UI container were compromised (e.g., via a supply chain attack on an npm dependency), the blast radius is limited to what the UI can do through the API — which is authenticated and rate-limited.

### How your own certificate reaches the services

With `tls.provider: custom` the cert-extractor sees the folders of `tls.cert_path` and `tls.key_path`, read-only (for certbot's files all of `/etc/letsencrypt`). It checks the certificate every 30 s and copies a new one to where the services read theirs: the `mail-certs` volume (Postfix, Dovecot) and `custom/` in the `traefik-acme` volume (Traefik). Then it reloads Postfix and Dovecot and restarts Traefik, which doesn't notice a changed certificate file; web connections drop for about a second. It needs no other network than `vectis-mail`, and no other service sees the operator's folders. A certificate that can't work (unreadable, expired, key of another one) is not copied, so after a bad renewal the services keep the one they have. The mount follows the folder, not its name: if the whole folder is replaced, or a link to it changes, the container needs a restart (`docker restart vectis-cert-extractor`). After a switch back to Let's Encrypt, the copy in the `traefik-acme` volume stays there unused.

### Why the Orchestrator requires data network access

The orchestrator requires `vectis-data` network access for Postgres advisory locks, crash recovery state queries, and `pg_dump`/`psql` snapshot operations. This is an acknowledged deviation from the original isolation design — the orchestrator's database access is limited to these operational functions and does not access mail entity data.

### Why the Orchestrator requires frontend network access

The orchestrator also joins `vectis-frontend` because it needs outbound internet access during Plan/Apply — to fetch the release channel manifest and pull container images. `vectis-orchestrator` and `vectis-data` are both `internal: true`, so without a non-internal network the orchestrator could not reach the registry or `dl.vectismail.com`. `vectis-frontend` (shared with Traefik and the API) provides that egress; the added blast radius is minimal since the orchestrator already holds the Docker socket.

Specifically, the orchestrator connects to Postgres for:
- **Advisory lock** (`pg_advisory_lock(1)`): Ensures mutual exclusion during apply/rollback operations
- **Crash recovery**: On restart, checks `orchestrator_history` for orphaned `running` status and marks as `failed`
- **Snapshots**: Runs `pg_dump` before every apply. A rollback loads the snapshot with `psql` inside the Postgres container (`docker exec`), because that needs the superuser
- **State persistence**: Records operation history in `orchestrator_history` table

The orchestrator does not access mail entity tables (domains, mailboxes, aliases) or authentication tables (admins, sessions). Bearer token authentication on the internal API provides an additional security layer.

### Why Postfix reaches Postgres directly

Postfix queries Postgres for virtual domain, mailbox, and alias lookups on every mail delivery (see Section C). This is a direct SQL connection using a read-only database user (`vectis_postfix`). Routing these queries through the Go API would add latency to every mail delivery and create a single point of failure — if the API is down, mail delivery would stop.

### Why Dovecot reaches Postgres directly

Same rationale as Postfix. Dovecot queries Postgres for user authentication and mailbox location on every IMAP/POP3 connection. Using a read-only database user (`vectis_dovecot`).

### Why Rspamd reaches Valkey

Rspamd uses Valkey for several purposes:
- Bayes classifier training data
- Neural network model state
- Rate limiting counters
- Greylisting data
- Fuzzy hash storage

This data is stored in Valkey DB 0 (cache) and is ephemeral — losing it degrades spam detection temporarily but doesn't break mail flow.

### Why ClamAV is isolated to the mail network

ClamAV only needs to communicate with Rspamd (which passes messages to ClamAV for scanning) and Postfix (milter protocol). ClamAV does not need database access, cache access, or API access. Its signature updates are fetched directly from the internet by the freshclam process inside the container.

Note: If ClamAV uses the `none` profile, the container is omitted entirely from the Compose file, and Rspamd is configured to skip virus scanning.

### ValidonX is an external service, not a container

ValidonX licensing is an **outbound** integration, not an in-cluster container. The API/orchestrator call the external ValidonX service over the internet (egress via `vectis-frontend`) using a per-domain egress key; entitlement results are cached in Postgres (the `validonx_config`/`validonx_cache` tables — see B.11/B.22) so that a 30-day grace period survives ValidonX being unreachable. An earlier draft of this spec modelled a `validonx-agent` sidecar container with its own Postgres access; that was never built and has been removed from the topology above.

---

## G.6 Port Mapping (Host ↔ Container)

Only specific containers have ports mapped to the host:

| Container | Host Port | Container Port | Protocol | Notes |
|-----------|-----------|---------------|----------|-------|
| Traefik | 80 | 80 | TCP (HTTP) | HTTP → HTTPS redirect + ACME challenges |
| Traefik | 443 | 443 | TCP (HTTPS) | Admin UI + API (TLS terminated by Traefik) |
| Postfix | 25 (IPv4 only) | 25 | TCP (SMTP) | Inbound mail (direct mapping, not via Traefik) |
| Postfix | 465 | 465 | TCP (SMTPS) | Implicit TLS submission |
| Postfix | 587 | 587 | TCP (Submission) | STARTTLS submission |
| Dovecot | 993 | 993 | TCP (IMAPS) | IMAP over TLS (direct mapping, not via Traefik) |
| Dovecot | 995 | 995 | TCP (POP3S) | POP3 over TLS (direct mapping, not via Traefik) |

Port 25 is server-to-server only: it does not offer SMTP AUTH (`-o smtpd_sasl_auth_enable=no`, #287). Clients and webmail authenticate on 587/465, where the submission policy (send-suspend, abuse rate limit, IP warmup) applies. It accepts mail for hosted domains only and relays for no one, whatever the client address. Vectis's own senders (send API, alerts) use the unpublished 10587 listener, which trusts `mynetworks`. Port 25 is published on IPv4 only: `vectis-mail` has no IPv6, so Docker would forward IPv6 clients from the bridge gateway's address and hide who they are.

No other containers have host port mappings. All inter-container communication uses Docker DNS (service names as hostnames on shared networks).

### Why mail ports are direct-mapped (not via Traefik)

As established in Architecture v1.3 §3.3:
- HTTP/HTTPS → via Traefik (TLS termination, routing, rate limiting)
- SMTP/IMAP/POP3 → direct Docker port mapping

Mail protocols handle their own TLS (STARTTLS for SMTP, implicit TLS for IMAPS/POP3S/SMTPS). Routing them through Traefik would add complexity (TCP passthrough configuration, STARTTLS handling gotchas) without meaningful benefit in Phase 1.

---

## G.7 IPv6 Considerations

All networks support IPv6 if the Docker daemon is configured with IPv6 support (handled by the installer):

```json
// /etc/docker/daemon.json (generated by installer)
{
  "log-driver": "json-file",
  "log-opts": { "max-size": "50m", "max-file": "5" },
  "ipv6": true,
  "fixed-cidr-v6": "fd00::/80",
  "ip6tables": true,
  "live-restore": true
}
```

`live-restore` keeps containers running while a docker-ce/containerd package upgrade restarts the daemon (#311). On an existing `daemon.json` the installer adds it only when the key is absent, never overriding an explicit `false`, and applies it with `systemctl reload docker`, which leaves running containers alone. Removing the key and reloading does not turn it off: set `"live-restore": false` and reload, or restart the daemon.

Host port mappings bind to both IPv4 and IPv6 by default (Docker's default behaviour when the daemon has IPv6 enabled).

---

## G.8 Dual-Network Driver: Bridge vs Overlay

The Docker Compose template conditionally renders the network driver based on the `cluster.enabled` flag in `config.yaml`:

```yaml
networks:
  vectis-frontend:
    driver: {{ if .Cluster.Enabled }}overlay{{ else }}bridge{{ end }}
    internal: false
  vectis-mail:
    driver: {{ if .Cluster.Enabled }}overlay{{ else }}bridge{{ end }}
    internal: false  # external: mail flows to/from the internet; Docker drops
                     # `ports:` on all-internal networks (see G.2 note)
  vectis-data:
    driver: {{ if .Cluster.Enabled }}overlay{{ else }}bridge{{ end }}
    internal: true
  vectis-orchestrator:
    driver: {{ if .Cluster.Enabled }}overlay{{ else }}bridge{{ end }}
    internal: true
```

**Single-node (default):** All four networks use the `bridge` driver. Traffic stays on the local Docker host. No Docker Swarm dependency.

**Clustered (`cluster.enabled: true`):** All networks switch to `overlay` drivers, enabling cross-node container communication via Docker Swarm or equivalent. The network names and segmentation (frontend / mail / data / orchestrator) remain identical — only the driver changes.

This is automatic at generation time — operators set `cluster.enabled: true` in `config.yaml` and run `vectis config apply`. No manual network reconfiguration is needed.

### Operational notes

- Overlay networks require Docker Swarm mode or an equivalent orchestrator. Single-node deployments must not set `cluster.enabled: true`.
- When migrating from single-node to clustered, running `vectis config apply` regenerates `docker-compose.yml` with overlay drivers. Existing containers must be recreated (network driver changes are not hot-swappable).
- Postgres and Valkey may move to external hosts in clustered deployments. Their connection details are in `secrets.yaml`, independent of Docker networking.

---

## G.9 Docker Compose Network Example

For reference, here's how the networks appear in the generated `docker-compose.yml`:

```yaml
services:
  traefik:
    networks:
      - vectis-frontend
    ports:
      - "80:80"
      - "443:443"

  admin-ui:
    networks:
      - vectis-frontend

  api:
    networks:
      - vectis-frontend
      - vectis-data
      - vectis-orchestrator

  postfix:
    networks:
      - vectis-mail
      - vectis-data
    ports:
      - "25:25"
      - "465:465"
      - "587:587"

  dovecot:
    networks:
      - vectis-mail
      - vectis-data
    ports:
      - "993:993"
      - "995:995"

  rspamd:
    networks:
      - vectis-mail
      - vectis-data

  clamav:
    networks:
      - vectis-mail

  postgres:
    networks:
      - vectis-data

  valkey:
    networks:
      - vectis-data

  orchestrator:
    networks:
      - vectis-frontend      # Outbound internet for release-channel/image fetch (Plan/Apply)
      - vectis-orchestrator
      - vectis-data          # Required for pg_dump, advisory locks, crash recovery
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro
```

This is a simplified illustration — the actual generated Compose file will include resource limits, health checks, Traefik labels, environment variables, volume mounts, and other configuration from the config engine.
