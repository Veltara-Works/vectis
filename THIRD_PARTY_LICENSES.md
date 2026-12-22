# Third-Party Licenses

Vectis Mail itself is distributed under the Business Source License 1.1 (see
[`LICENSE`](LICENSE)). This document lists the third-party software that Vectis
Mail incorporates or distributes, together with the license each component is
made available under.

It covers three categories:

1. **Go modules** compiled into the Vectis binaries (`vectis`, `orchestrator`,
   `render-configs`).
2. **npm packages** bundled into the shipped admin UI.
3. **Container images** referenced by the deployment templates.

All directly-compiled and bundled dependencies (categories 1 and 2) are under
permissive licenses (MIT, BSD-2-Clause, BSD-3-Clause, Apache-2.0) — there is **no copyleft and
no unknown/unlicensed code linked into the Vectis binaries or the admin UI
bundle**. The copyleft components in the stack (Roundcube, the optional Grafana
observability profile, acme.sh) are independent upstream programs run in their
own containers at arm's length; see the [Container images](#3-container-images)
section for the analysis.

> **How this file is generated.** Categories 1 and 2 are produced by tooling, not
> by hand — see [Regenerating this file](#regenerating-this-file). Category 3 is
> maintained manually and each entry was verified against the upstream license
> file. Last generated **2026-05-29** (Go 1.25.10, `go-licenses` v1.6.0);
> incrementally updated **2026-06-08** for the Enterprise SAML SSO dependencies
> (`crewjam/saml` + its compiled transitives), each license re-verified with
> `go-licenses` v1.6.0. Build toolchain bumped to **Go 1.26.4** on **2026-06-12**
> (`golang:1.26-alpine` builders). Incrementally updated **2026-06-24** for the
> native IMAP-import dependencies (`emersion/go-imap` + the indirect
> `emersion/go-sasl`, both MIT), verified with `go-licenses` against the Go 1.26.4
> SDK GOROOT. Reconciled **2026-06-26** against `go list -m` after a prelaunch
> audit found four stale versions (`spf13/pflag` → v1.0.9, `x/oauth2` → v0.36.0,
> `x/sync` → v0.21.0, `x/text` → v0.38.0); licenses unchanged (all BSD-3-Clause). Build toolchain bumped to **Go 1.26.7** on **2026-08-25**
> (six stdlib advisories: GO-2026-6088/6089/6090/6091/6218/5972), to **Go 1.26.9** on
> **2026-10-09** (three `net/http` advisories: GO-2026-6617/6613/6612), to **Go 1.26.10**
> on **2026-10-23** (`crypto/x509` intermediate denylist: GO-2026-6809), to **Go 1.27.3** on
> **2026-11-01** (#326), to **Go 1.27.4** on **2026-11-14** (`net/http`
> `MaxBytesReader` header race: GO-2026-6859), then to **Go 1.27.5** on **2026-12-19**
> (six `net/http`, `mime/multipart` and `encoding/json` advisories:
> GO-2026-7037/7038/7039/7049/7051/7052). **The closure is
> unchanged** — a toolchain patch bump moves the standard library, which carries no
> row here, and no module dependency changed; `go.mod`/`go.sum` are untouched apart
> from the `go` directive. Reproduction instructions below updated to match.
> Follow-up reconcile (same date): added the missing direct dependency
> `robfig/cron/v3` v3.0.1 (MIT) and corrected the summary count (was 38, now 41
> matching the table). Reconciled **2026-07-25** against `go.mod` after the
> `prometheus/client_golang` v1.24.0 bump (#191) pulled newer transitives: six
> stale versions corrected (`client_golang` ×2 rows → v1.24.0,
> `prometheus/common` → v0.70.0, `prometheus/procfs` → v0.21.1,
> `google.golang.org/protobuf` → v1.36.11, `go-chi/chi/v5` → v5.3.1); licenses
> unchanged. NOTE: a full `go-licenses` regeneration was not possible on the
> build box this round — `go.mod` now requires **Go ≥ 1.26.5** and the box still
> has 1.26.4, which `GOTOOLCHAIN=local` (required by the procedure below) refuses
> to upgrade. Bump the build box toolchain before the next full regeneration, so
> newly-added modules are caught and not just version drift. Category 1
> reconciled **2026-07-28** in the same PR as the `client_golang` v1.24.1 bump
> (#197): `client_golang` ×2 rows → v1.24.1, `prometheus/common` → v0.70.1;
> licenses unchanged. That bump also moved `klauspost/compress` → v1.19.1 and
> `golang.org/x/net` → v0.57.0, but neither is linked into the binaries, so
> neither has a row here — a graph-only change. Same Go 1.26.4 limitation as
> above still applies. Separately corrected a stale pin the 2026-07-25 pass
> could not have caught: `go.yaml.in/yaml/v2` v2.4.2 → **v2.4.4** — that module
> is resolved only in `go.sum` and never named in `go.mod`, so a `go.mod`-based
> reconcile structurally misses it; check `go.sum` too until a full
> `go-licenses` run is possible again. Category 2 reconciled the same day
> against `web/package-lock.json` alongside the `react-dom` v19.2.8 bump (#203):
> `react` + `react-dom` → v19.2.8, plus two pins that had drifted earlier and
> were caught by the same cross-check, `react-router` + `react-router-dom` →
> v7.18.1; all still MIT. Cross-check the lockfile — not just `package.json` —
> since the runtime deps are caret ranges and drift without either manifest
> changing. Category 2 rebuilt again **2026-07-28** for the React Router v8
> migration: the runtime closure was recomputed from `web/package-lock.json`
> rather than version-bumped, which is what caught that v8 drops `react-router-dom`,
> `cookie` and `set-cookie-parser` and adds `cookie-es` v3.1.1 — 7 packages down
> to 5, still all MIT. Recompute the closure (not just the versions) whenever a
> runtime dependency changes major.
>
> **Full regeneration 2026-10-16** for the v0.1.54 dependency batch (Go 1.26.9 SDK
> GOROOT, `go-licenses` over `./...`, 40 packages): `golang-migrate` → v4.20.1,
> `client_golang` ×2 rows → v1.25.0 (with `client_model` v0.6.3, `common` v0.72.0,
> `procfs` v0.22.0), `x/crypto` → v0.58.0, `x/oauth2` → v0.37.0, `x/sys` → v0.49.0,
> `x/sync` → v0.24.0, `x/text` → v0.43.0, `protobuf` → v1.36.12. The same run caught
> four rows that had drifted since earlier bumps (`etree` v1.8.1, `go-oidc` v3.21.0,
> `chi` v5.3.2, `valkey-go` v1.0.78), and `go.yaml.in/yaml/v2` is no longer linked
> (`prometheus/common` v0.72 dropped it), so its row is gone. Licenses unchanged.
> Category 2 recomputed from `web/package-lock.json` the same day: `react` +
> `react-dom` → v19.3.1, `scheduler` → v0.28.0, `react-router` → v8.4.0, which adds
> the runtime dependency `@remix-run/route-pattern` v0.22.1 (MIT): 6 packages, all MIT.
>
> **Full regeneration 2026-10-23** for the Dependabot batch #301–#309 (Go 1.26.9 SDK
> GOROOT, `go-licenses` over `./...`, still 40 packages): `chi` → v5.5.0, `pgx` →
> v5.11.0, `valkey-go` → v1.0.79. No module added or dropped, licenses unchanged.
> Category 2 recomputed from `web/package-lock.json`: unchanged (the batch's npm
> bumps are all dev-only), 6 packages, all MIT.
>
> **2026-10-31** (#321): `react-router` → v8.5.0. Category 2 recomputed from
> `web/package-lock.json`: only that version changes (`@remix-run/route-pattern`
> stays v0.22.1), 6 packages, all MIT. Category 1 unchanged (no Go change).

> **2026-11-05** (#336): `react-router` → v8.5.1. Category 2 recomputed from
> `web/package-lock.json`: only that version changes (`@remix-run/route-pattern`
> stays v0.22.1), 6 packages, all MIT. Category 1 unchanged (no Go change).

> **Full regeneration 2026-12-19** for the v0.1.68-rc2 security batch (Go 1.27.5 SDK
> GOROOT, `go-licenses` over `./...`, still 40 packages): `go-oidc` → v3.22.0,
> `go-jose` ×2 rows → v4.1.8, `x/crypto` → v0.61.0, `x/sys` → v0.51.0, `x/text` →
> v0.45.0. No module added or dropped, licenses unchanged. Category 2 recomputed
> from `web/package-lock.json`: `react-router` → v8.5.3 (the row had also missed
> v8.5.2 from #366), `@remix-run/route-pattern` stays v0.22.1, 6 packages, all MIT.
> Category 3 corrected: `roundcube/roundcubemail` → 1.7.6-apache (security release;
> the row had stayed at 1.7.1 through earlier bumps) and the builder image →
> `golang:1.27-alpine` (moved in #326).

> **Full regeneration 2026-12-22** for the first v0.1.69 dependency batch (still 40
> packages): `x/crypto` → v0.62.0, `valkey-go` → v1.0.81. No module added or dropped,
> licenses unchanged. Category 2 recomputed from `web/package-lock.json`:
> `react-router` → v8.5.5, `@remix-run/route-pattern` stays v0.22.1, 6 packages, all MIT.

> **2026-12-22** (SAML upgrade): `crewjam/saml` → v0.6.3, which drops its
> `mattermost/xml-roundtrip-validator` dependency. Now 39 packages, licenses unchanged.

---

## 1. Go modules (compiled into the binaries)

These are the third-party Go modules actually imported and compiled into the
shipped binaries, as reported by `go-licenses` over `./...` (test-only and
unused graph dependencies are excluded). A few modules vendor a second component
under its own license file (e.g. `go-jose/json`, the Prometheus internal `gddo`
fork) and are listed separately to reflect that.

**Summary:** 40 entries — 15 MIT, 11 BSD-3-Clause, 12 Apache-2.0, 2 BSD-2-Clause.

| Module / package | Version | License |
|---|---|---|
| `github.com/beevik/etree` | v1.8.1 | BSD-2-Clause |
| `github.com/beorn7/perks/quantile` | v1.0.1 | MIT |
| `github.com/boombuler/barcode` | 6c824513bacc | MIT |
| `github.com/cespare/xxhash/v2` | v2.3.0 | MIT |
| `github.com/coreos/go-oidc/v3/oidc` | v3.22.0 | Apache-2.0 |
| `github.com/crewjam/saml` | v0.6.3 | BSD-2-Clause |
| `github.com/emersion/go-imap` | v1.2.1 | MIT |
| `github.com/emersion/go-sasl` | b788ff22d5a6 | MIT |
| `github.com/go-chi/chi/v5` | v5.5.0 | MIT |
| `github.com/go-jose/go-jose/v4` | v4.1.8 | Apache-2.0 |
| `github.com/go-jose/go-jose/v4/json` | v4.1.8 | BSD-3-Clause |
| `github.com/golang-jwt/jwt/v5` | v5.3.1 | MIT |
| `github.com/golang-migrate/migrate/v4` | v4.20.1 | MIT |
| `github.com/google/uuid` | v1.6.0 | BSD-3-Clause |
| `github.com/jackc/pgerrcode` | 469b46aa5efa | MIT |
| `github.com/jackc/pgpassfile` | v1.0.0 | MIT |
| `github.com/jackc/pgservicefile` | 5a60cdf6a761 | MIT |
| `github.com/jackc/pgx/v5` | v5.13.0 | MIT |
| `github.com/jackc/puddle/v2` | v2.2.3 | MIT |
| `github.com/jonboulle/clockwork` | v0.5.0 | Apache-2.0 |
| `github.com/munnerz/goautoneg` | a7dc8b61c822 | BSD-3-Clause |
| `github.com/pquerna/otp` | v1.5.0 | Apache-2.0 |
| `github.com/prometheus/client_golang/internal/.../gddo/httputil` | v1.25.0 | BSD-3-Clause |
| `github.com/prometheus/client_golang/prometheus` | v1.25.0 | Apache-2.0 |
| `github.com/prometheus/client_model/go` | v0.6.3 | Apache-2.0 |
| `github.com/prometheus/common` | v0.72.0 | Apache-2.0 |
| `github.com/prometheus/procfs` | v0.22.0 | Apache-2.0 |
| `github.com/robfig/cron/v3` | v3.0.1 | MIT |
| `github.com/russellhaering/goxmldsig` | v1.6.1 | Apache-2.0 |
| `github.com/spf13/cobra` | v1.10.2 | Apache-2.0 |
| `github.com/spf13/pflag` | v1.0.9 | BSD-3-Clause |
| `github.com/valkey-io/valkey-go` | v1.0.81 | Apache-2.0 |
| `golang.org/x/crypto` | v0.62.0 | BSD-3-Clause |
| `golang.org/x/oauth2` | v0.38.0 | BSD-3-Clause |
| `golang.org/x/sync/semaphore` | v0.25.0 | BSD-3-Clause |
| `golang.org/x/sys` | v0.51.0 | BSD-3-Clause |
| `golang.org/x/text` | v0.45.0 | BSD-3-Clause |
| `google.golang.org/protobuf` | v1.36.12 | BSD-3-Clause |
| `gopkg.in/yaml.v3` | v3.0.1 | MIT |

The Go standard library is part of the Go distribution itself and is licensed
under BSD-3-Clause; it is not enumerated above.

---

## 2. npm packages (bundled into the admin UI)

The admin UI (`web/`) is built with Vite and the compiled bundle is served as
static assets. Only the **runtime** dependencies end up in the shipped bundle;
the build-time `devDependencies` (Vite, TypeScript, ESLint, etc.) are not
distributed and are out of scope.

**Summary:** 6 runtime packages — all MIT.

| Package | Version | License |
|---|---|---|
| `react` | 19.3.1 | MIT |
| `react-dom` | 19.3.1 | MIT |
| `scheduler` | 0.28.0 | MIT |
| `react-router` | 8.5.5 | MIT |
| `@remix-run/route-pattern` | 0.22.1 | MIT |
| `cookie-es` | 3.1.1 | MIT |

---

## 3. Container images

The deployment templates pull a number of third-party container images. These
are **independent works** distributed by their upstream maintainers under their
own licenses. Vectis Mail invokes them at arm's length — each runs as a separate
process in its own container and communicates over network/IPC boundaries — so
the copyleft obligations of the GPL/AGPL components below apply to **those
upstream programs only** and do **not** extend to Vectis Mail's own code (mere
aggregation). Where Vectis builds a derived image, it does so without modifying
the upstream copyleft program's source.

| Image | License | Role | Notes |
|---|---|---|---|
| `alpine:3.25` | MIT (Alpine), **GPL-2.0-only** (BusyBox), MIT (musl libc) | Runtime base for most Vectis images | We redistribute derived images; BusyBox/musl sources are provided by Alpine upstream. |
| `nginx:alpine` | BSD-2-Clause | Static asset server (admin UI) | |
| `roundcube/roundcubemail:1.7.6-apache` | **GPL-3.0-or-later** | Webmail | Used unmodified; only skin/config supplied. Roundcube's plugin/skin exception explicitly excludes such add-ons from copyleft. |
| `traefik:v3.3` | MIT | Reverse proxy / TLS | |
| `postgres:17-alpine` | PostgreSQL License (permissive, BSD-style) | Database | |
| `valkey/valkey:8-alpine` | BSD-3-Clause | Cache / key-value store | |
| `golang:1.27-alpine` | BSD-3-Clause (Go) | **Build-time only** (multi-stage builder) | Discarded; not shipped in final images. |
| `node:24` / `node:24-alpine` | MIT (Node.js) | **Build-time only** (admin UI builder) | Discarded; not shipped in final images. |

### Optional profiles (not in the default `small` runtime profile)

These images are referenced only by opt-in deployment profiles and are **not**
part of the default production stack:

| Image | License | Profile |
|---|---|---|
| `grafana/grafana:11.5` | **AGPL-3.0-only** | observability |
| `grafana/loki:3.4` | **AGPL-3.0-only** | observability |
| `grafana/promtail:3.4` | **AGPL-3.0-only** | observability |
| `edoburu/pgbouncer:1.23.1-p2` | ISC (PgBouncer) | connection pooling |
| `neilpang/acme.sh` | **GPL-3.0** | alternate ACME cert path (default deployments use the built-in cert-extractor instead) |

The AGPL-3.0 Grafana components, where deployed, run as standalone services. The
AGPL's network-source-availability obligation is satisfied by the unmodified
upstream images (Grafana Labs publishes the corresponding source); Vectis ships
no modifications to them.

---

## License compatibility summary

- **Linked/bundled code (categories 1 & 2):** 100% permissive
  (MIT / BSD-2 / BSD-3 / Apache-2.0 / PostgreSQL). No copyleft is linked into the
  Vectis binaries or the admin UI bundle. Compatible with redistribution under
  the Business Source License 1.1.
- **Container images (category 3):** permissive except for Roundcube
  (GPL-3.0-or-later), acme.sh (GPL-3.0), and the optional Grafana stack
  (AGPL-3.0-only). All are arm's-length separate programs used unmodified; no
  derivative-work or source-disclosure obligation falls on Vectis Mail's code.

---

## Regenerating this file

Sections 1 and 2 are tool-generated. Section 3 (container images) is maintained
by hand — update it when a base image or pulled image changes in a `Dockerfile`
or a compose template.

**Go modules (section 1):**

```sh
# go-licenses v1.6.0 needs a real SDK GOROOT (not the toolchain-cache GOROOT
# that GOTOOLCHAIN=auto produces), or it fails to resolve the standard library.
go install github.com/google/go-licenses@latest
go install golang.org/dl/go1.27.5@latest && go1.27.5 download   # -> ~/sdk/go1.27.5

GOROOT="$HOME/sdk/go1.27.5" PATH="$HOME/sdk/go1.27.5/bin:$(go env GOPATH)/bin:$PATH" \
  GOTOOLCHAIN=local \
  go-licenses csv ./... --ignore github.com/Veltara-Works/vectis
```

**npm runtime packages (section 2):**

```sh
cd web && npm ls --omit=dev --all
# license field per package: node -e "console.log(require('./node_modules/<pkg>/package.json').license)"
```
