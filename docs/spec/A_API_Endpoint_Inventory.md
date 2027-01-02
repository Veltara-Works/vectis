# A. API Endpoint Inventory

**Status:** Living reference — kept in sync with `internal/api/server.go`
**Last refreshed:** 2026-05-17 (against `main`)
**Complements:** Vectis Architecture v1.4 (frozen), Implementation Spec v1.1
**Source of truth:** Route registrations in [`internal/api/server.go`](../../internal/api/server.go) — refresh this doc whenever a new route is added.

---

## A.1 Overview

All endpoints are prefixed with `/api/v1`. Authentication is required for all endpoints except those listed in [A.2](#a2-public-no-auth).

All responses use a consistent JSON envelope:

```json
{
  "data": { ... },
  "error": null,
  "meta": {
    "request_id": "uuid",
    "timestamp": "2026-04-27T12:00:00Z"
  }
}
```

Error responses:

```json
{
  "data": null,
  "error": {
    "code": "DOMAIN_EXISTS",
    "message": "Domain example.com already exists",
    "details": { ... }
  },
  "meta": { ... }
}
```

Auth column legend used throughout: `none` = public; `session` = signed admin session cookie; `api-key` = `X-API-Key` header (sending API + storage); `admin+` = role ≥ admin (i.e. admin or super_admin); `super` = super_admin only.

---

## A.2 Public (no auth)

| Method | Endpoint | Purpose | Auth |
|--------|----------|---------|------|
| GET | /api/v1/health | System health summary: `status` (from Postgres + Valkey only; 503 when either is down) and per-service rows. `?probes=1` also probes postfix (`220` on :25), dovecot (`* OK` on :143), rspamd (milter OPTNEG on :11332) and traefik (`/ping`) over the network, 1 s timeout each, cached 15 s; these rows carry `error` when unhealthy and never change `status` (#264). `tls.web` and `tls.mail` describe the certificate each presented at the last hourly look: `status` (`valid`, `expiring`, `temporary`, `expired`), `subject`, `days_left` (#430) | none |
| GET | /api/v1/version | Vectis version + per-container image tags | none |
| GET | /api/v1/metrics/prometheus | Prometheus scrape endpoint (collector registered in `internal/metrics`) | super_admin |
| POST | /api/v1/auth/login | Authenticate admin, return session cookie | none |
| POST | /api/v1/auth/reset-request | Request password-reset email | none |
| POST | /api/v1/auth/reset-password | Complete password reset with token; signs the admin out everywhere | none |
| GET | /api/v1/auth/oidc/providers | List enabled OIDC providers (suppressed to `[]` on Free) | none |
| GET | /api/v1/auth/oidc/login/{provider} | Begin OIDC SSO redirect | none, gated by `oidc_sso` (browser-friendly 402+HTML on Free) |
| GET | /api/v1/auth/oidc/callback/{provider} | OIDC SSO callback | none, gated by `oidc_sso` |
| GET | /api/v1/auth/saml/providers | List enabled SAML providers (suppressed to `[]` unless Enterprise) | none |
| GET | /api/v1/auth/saml/metadata/{provider} | SP metadata XML for the IdP (no secrets) | none |
| GET | /api/v1/auth/saml/login/{provider} | Begin SP-initiated SAML SSO redirect | none, gated by `saml_sso` (browser-friendly 402+HTML on non-Enterprise) |
| POST | /api/v1/auth/saml/acs/{provider} | SAML Assertion Consumer Service (HTTP-POST binding) | none, gated by `saml_sso`; authenticity = signed assertion + RelayState, which must match the cookie of the browser that started the sign-in (400 `SAML_INVALID_STATE`) |
| POST | /api/v1/internal/inbound | Postfix → API inbound webhook delivery | localhost-only via socket |
| GET | /api/v1/track/open/{token} | Open-tracking pixel | none |
| GET | /api/v1/track/click/{token} | Click-tracking redirect | none |

---

## A.3 Authenticated session — auth + TOTP + sessions

| Method | Endpoint | Purpose | Auth |
|--------|----------|---------|------|
| GET | /api/v1/auth/me | Current admin profile | session |
| POST | /api/v1/auth/logout | Invalidate current session | session |
| POST | /api/v1/auth/logout-all | Invalidate all sessions for current admin | session |
| GET | /api/v1/auth/sessions | List active sessions for current admin | session |
| DELETE | /api/v1/auth/sessions/{sessionID} | Invalidate a specific session | session |
| POST | /api/v1/auth/totp/setup | Begin TOTP enrolment (returns QR URI) | session |
| POST | /api/v1/auth/totp/verify | Confirm TOTP enrolment with first code | session |
| DELETE | /api/v1/auth/totp | Remove TOTP (requires current TOTP code) | session |
| DELETE | /api/v1/auth/oidc/disconnect | Unlink OIDC provider from admin | session |
| POST | /api/v1/auth/saml/disconnect | Unlink SAML provider from admin (refused if no password set) | session |

### Login flow

1. Client sends `POST /auth/login` with `{ email, password }`
2. If TOTP is enabled for the admin, API returns `{ requires_totp: true, totp_session: "temp_token" }`
3. Client sends `POST /auth/login` with `{ totp_session, totp_code }`
4. On success, API sets a signed session cookie and returns admin profile

A sign-in waiting for its TOTP code ends after 5 minutes, or when the admin's password changes.

### TOTP codes

An admin with TOTP enabled needs a code to sign in and to remove TOTP. The steps that decide who has access need one too, as `totp_code`: adding, editing or deleting an admin (A.7), and creating an API key (A.8) or a SCIM token. Without it they answer 400 `TOTP_REQUIRED`. If the request is made with an API key, it is the code of the key's owner. Revoking a key or a token needs no code. These rules hold for every code:

- A code works once. Using the code you signed in with for the next step returns 401 `TOTP_INVALID`; wait for the next code. A request refused for another reason, such as a weak password, doesn't use up its code.
- After 10 wrong codes, further codes are refused with 429 `RATE_LIMITED` until 15 minutes after the first of them. A right code starts the count again. Signing in has a count of its own.
- If the authenticator app is lost, `vectis admin reset-password --disable-totp` on the server turns TOTP off (Spec E).

### Session management

- Sessions stored in both Valkey (fast auth lookup) and Postgres (session inventory/revocation UI)
- Valkey is the authority for session validity
- Postgres is the authority for session inventory
- Session cookie: `HttpOnly`, `Secure`, `SameSite=Strict`
- Session expiry: configurable, default 24 hours
- Session token: 256-bit random, stored as SHA-256 hash in Postgres
- A new password, whether from `PATCH /admins/{adminID}`, a reset link or `vectis admin reset-password`, ends all of the admin's sessions and unused reset links. A browser in which admins change their own password stays signed in, with a new session. API keys keep working; `revoke_api_keys` (A.7) ends them too

---

## A.4 Domains

| Method | Endpoint | Purpose | Auth |
|--------|----------|---------|------|
| GET | /api/v1/domains | List domains | session (domain_admin scoped in handler) |
| GET | /api/v1/domains/{domainID} | Get domain details | session |
| GET | /api/v1/domains/{domainID}/dkim | DKIM public key as DNS TXT record | session |
| GET | /api/v1/domains/{domainID}/dns | The DNS records to publish for the domain: `server` (this server's hostname) and `records`, each with `id` (`mx`, `spf`, `dkim`, `dkim_next`, `dmarc`, `verification`, `server_spf`), `type`, `name`, `value`, `priority` (MX), `required`, and `host` and `zone`: the name split the way most DNS providers ask for it (`@` for the zone itself), left out when the zone isn't certain. `verification` only until the domain is verified, `dkim` only once it has a key, `dkim_next` only while a new key waits to replace it | session |
| GET | /api/v1/domains/{domainID}/deliverability | Run SPF/DKIM/DMARC/PTR/TLS checks | session |
| POST | /api/v1/domains | Create domain (triggers DKIM keygen) | admin+ |
| PATCH | /api/v1/domains/{domainID} | Update domain settings | admin+ |
| DELETE | /api/v1/domains/{domainID} | Remove domain (409 if mailboxes/aliases exist) | admin+ |
| POST | /api/v1/domains/{domainID}/dkim/generate | Create the first DKIM key of a domain without one and sign with it at once. 409 `DKIM_KEY_EXISTS` otherwise | admin+ |
| POST | /api/v1/domains/{domainID}/dkim/rotate | Start replacing the DKIM key: creates the next key under a new selector and returns its record. Mail stays signed with the current key. While a key is waiting, the same one is returned | admin+ |
| POST | /api/v1/domains/{domainID}/dkim/activate | Sign with the next key. 409 `DKIM_RECORD_NOT_FOUND` if its record isn't in the public DNS (`force: true` skips the check), 409 `NO_NEXT_DKIM_KEY` if none is waiting. Returns `selector`, `old_selector` and `old_dns_name`, whose record should stay for some days | admin+ |
| DELETE | /api/v1/domains/{domainID}/dkim/next | Cancel replacing the DKIM key. Signing doesn't change | admin+ |
| POST | /api/v1/domains/{domainID}/verify | Re-run DNS/PTR verification | admin+ |
| GET | /api/v1/domains/{domainID}/spam-lists | List per-domain allow/block list entries and DMARC exceptions (`?kind=allow\|block\|dmarc_exception`) | admin+, gated by `advanced_spam` |
| POST | /api/v1/domains/{domainID}/spam-lists | Add an allow/block list entry, or a DMARC exception (`kind: "dmarc_exception"`, `pattern` = header-From domain, `network` required: IP, CIDR no wider than /24 (v4) or /48 (v6), or an exact hostname; `.suffix` is refused as `NETWORK_TOO_BROAD` since a public suffix like `.com.au` would admit anyone under it). 400 `MISSING_NETWORK`, `INVALID_NETWORK`, `NETWORK_TOO_BROAD`; `network` on allow/block → 400 `INVALID_NETWORK`; 409 `ENTRY_EXISTS` | admin+, gated by `advanced_spam` |
| DELETE | /api/v1/domains/{domainID}/spam-lists/{entryID} | Remove an allow/block list entry or a DMARC exception | admin+, gated by `advanced_spam` |
| GET | /api/v1/domains/{domainID}/dmarc-rejections | Mail to this domain that DMARC enforcement rejected in the last `?days=N` (1–30, default 7), grouped by header-From domain then sending IP: `{domain, days, total, senders: [{from_domain, count, first_seen, last_seen, example_from, envelope_from_domains, spf, dkim, sources: [{ip, hostname, count, last_seen}]}]}`. Recorded by rspamd (`VECTIS_DMARC_REJECT_LOG`) in Valkey key `vectis_dmarc_rejects`, kept 30 days / 5000 entries; no message content. 400 `INVALID_DAYS`; 503 `VALKEY_UNAVAILABLE` | admin+ (not licence-gated) |

- **DMARC exceptions (#265).** With `rspamd.enforce_dmarc` on, mail failing DMARC for a `p=reject` domain is rejected. An exception lets one header-From domain through for this recipient domain, **only from its network**: the rspamd prefilter `VECTIS_DMARC_EXCEPTIONS` matches the client IP against an IP/CIDR, or the client's hostname against an exact hostname, which it trusts only after forward-confirming it itself (the name's A/AAAA records must include the client IP; reverse DNS alone is attacker-controlled). It applies only when **every** SMTP recipient domain has a matching exception, and then switches off `DMARC_CHECK` for that message and records `VECTIS_DMARC_EXCEPTION` (score 0). SPF, DKIM, antivirus and every other rule still run. Mail claiming the domain from any other network is still rejected. Rendered to `rspamd/maps/dmarc_exceptions.map` by every renderer that writes the spam-list maps.

Spam-list field-level extensions to `PATCH /domains/{domainID}` (`spam_threshold`, `reject_threshold`, `greylist_enabled`) are gated inside the handler; the core domain CRUD route stays open to Free for its ungated fields (`active`, `dkim_*`, `max_mailboxes`). Setting one of the three needs Pro; sending `null` clears the override back to the config.yaml default and is allowed on any tier. `spam_threshold` was ungated, and never applied, before v0.1.50. See [`internal/api/handle_domains.go`].

`active`, `dkim_enabled` and `dkim_selector` take effect at once. A new `dkim_selector` keeps the key, so it is refused while another key waits (409 `DKIM_KEY_WAITING`), if it belongs to another key of the domain (409 `DKIM_SELECTOR_IN_USE`), or if the current record is published and the new one isn't (409 `DKIM_RECORD_NOT_FOUND`). If the mail filter can't load a change, PATCH, `generate` and `activate` answer 500 `DKIM_NOT_APPLIED`: the change is saved, and mail is signed as before until Reload Config works.

`strip_submission_headers` (array of header names, #231) is gated the same way (`advanced_spam`): it sets the extra headers stripped from mail this domain sends, on top of the host-wide config.yaml list. A bad or DKIM-signed name is `400 INVALID_STRIP_HEADERS`; `null` or `[]` clears the list on any tier. PATCH only, not on create. See B (domains — strip_submission_headers).

### Domain creation flow

1. `POST /domains` with `{ name: "example.com" }`
2. API validates domain name format
3. API inserts domain into Postgres
4. API generates DKIM key pair (RSA-2048; see Section C)
5. API stores private key in `/var/vectis/dkim/<domain>/`
6. API triggers Rspamd config reload (DKIM signing config)
7. API returns domain object + DKIM DNS record to display
8. Postfix and Dovecot pick up the new domain via live SQL lookup — no reload needed

### Domain deletion constraints

- Cannot delete a domain that has mailboxes (409 with count)
- Cannot delete a domain that has aliases (409 with count)
- Admin must explicitly delete all mailboxes and aliases first

---

## A.5 Mailboxes + Sieve + impersonation

| Method | Endpoint | Purpose | Auth |
|--------|----------|---------|------|
| GET | /api/v1/mailboxes | List mailboxes | session (domain_admin scoped) |
| POST | /api/v1/mailboxes | Create mailbox (Argon2id password hash). 409 `ALIAS_EXISTS` if an active alias with the same address would take its mail; the same when PATCH switches a mailbox on again. 409 `OLD_MAIL_EXISTS` if an earlier mailbox with this address left mail, filter rules, or webmail contacts and settings: send `existing_mail` as `delete` or `keep`. 503 `WEBMAIL_UNAVAILABLE` if the webmail doesn't answer and `existing_mail` isn't `keep` | session |
| GET | /api/v1/mailboxes/{mailboxID} | Get mailbox details | session |
| PATCH | /api/v1/mailboxes/{mailboxID} | Update mailbox (quota / password / display / active). Passwords have 8 to 128 characters, as when creating one (400 `WEAK_PASSWORD`) | session |
| DELETE | /api/v1/mailboxes/{mailboxID} | Delete mailbox with its mail, filter rules, and webmail contacts and settings (`X-Confirm-Delete: true`). `warning` in the answer if the webmail can't be reached: its part is then deleted as soon as it can | session |
| GET | /api/v1/mailboxes/{mailboxID}/sieve | List Sieve scripts for mailbox | session |
| GET | /api/v1/mailboxes/{mailboxID}/sieve/{scriptName} | Get one Sieve script | session |
| PUT | /api/v1/mailboxes/{mailboxID}/sieve | Upsert Sieve script; `active: true` also puts it into use, in place of the script used so far. 422 `SIEVE_REFUSED` with the reason if Dovecot does not accept it; 500 if it was saved but could not be activated | session |
| DELETE | /api/v1/mailboxes/{mailboxID}/sieve/{scriptName} | Delete Sieve script; one that is in use is deactivated first | session |
| POST | /api/v1/mailboxes/{mailboxID}/impersonate | Begin admin impersonation of mailbox | admin+ |
| DELETE | /api/v1/mailboxes/{mailboxID}/impersonate | End impersonation | admin+ |

### Mailbox creation flow

1. `POST /mailboxes` with `{ domain_id, local_part, password, quota_mb?, display_name? }`
2. API validates domain exists and is active
3. API validates `local_part`: no `/`, `.` or `..` (it becomes a directory name), and unique within the domain
4. API hashes password with Argon2id
5. API inserts mailbox into Postgres
6. API creates Maildir: `/var/vectis/mail/<domain>/<local_part>/Maildir/{cur,new,tmp}`
7. Postfix and Dovecot pick up via live SQL lookup — no reload needed

### Mailbox deletion

- Requires `X-Confirm-Delete: true` header
- Removes from Postgres, then removes the mailbox's directory, so the mail can't be recovered
- There is no archive option. A body with `archive` set to anything but `false` or `null` is refused (400 `ARCHIVE_NOT_SUPPORTED`), as is one that can't be read (400 `INVALID_JSON`). Nothing is deleted in either case

### Free-tier caps (Pro lifts)

- Free: max 3 domains; max 25 mailboxes per domain (enforced in `handleCreateDomain` / `handleCreateMailbox`). The 25 is applied when a mailbox is created and never stored in the domain's `max_mailboxes`, so an upgrade lifts it.
- Pro: unlimited.
- Existing resources are NOT retroactively suspended on Pro→Free downgrade — only new creations past the cap are blocked.
- A server above the limits shows a notice on every admin page to `admin` and `super_admin`. It can't be closed and goes away once the server is within the limits or on Pro. `GET /license/limits` returns `over_limit`, `domains`, `domains_over_mailbox_limit`, `starter_max_domains` and `starter_max_mailboxes_per_domain`. `over_limit` is `false` on Pro and while the tier can't be determined. A saved license answer that says Starter is checked again once it is more than 5 minutes old, so the notice goes away soon after a customer pays again.

---

## A.6 Aliases

| Method | Endpoint | Purpose | Auth |
|--------|----------|---------|------|
| GET | /api/v1/aliases | List aliases | session (domain_admin scoped) |
| POST | /api/v1/aliases | Create alias. 409 `MAILBOX_EXISTS` if it would take all mail of an active mailbox with the same address, i.e. if that address isn't among its destinations; the same for a PATCH that causes this | session |
| GET | /api/v1/aliases/{aliasID} | Get alias details | session |
| PATCH | /api/v1/aliases/{aliasID} | Update alias destination(s) / active | session |
| DELETE | /api/v1/aliases/{aliasID} | Delete alias | session |

Domains, mailboxes and aliases are stored in lower case, whatever the request says, because Postfix and Dovecot look them up that way. Names with capitals from before v0.1.74 are changed when the API starts, unless the lower-case name exists already or an alias would take a mailbox's mail.

- `source_local_part` may be the empty string for catch-all aliases
- `destination` may be a single address or comma-separated list
- Aliases take effect immediately via Postfix SQL lookup — no reload needed

---

## A.7 Admins

| Method | Endpoint | Purpose | Auth |
|--------|----------|---------|------|
| GET | /api/v1/admins | List admins | session |
| POST | /api/v1/admins | Create admin (`email`, `password`, `role`, `domain_ids`, `totp_code`) | super |
| PATCH | /api/v1/admins/{adminID} | Update admin (`email`, `role`, `password`, `current_password`, `domain_ids`, `revoke_api_keys`, `totp_code`) | super |
| DELETE | /api/v1/admins/{adminID} | Delete admin (header `X-Confirm-Delete: true`; body `totp_code`) | super |

The Edit modal handles email + role + password + (when actor has TOTP enabled) a TOTP code in a single PATCH. There is no separate password-reset endpoint for admins — super_admin sets new password directly.

`totp_code` is the acting admin's own code, needed if they have TOTP enabled (A.3). The body of the DELETE may be left out otherwise.

`current_password` is needed when admins change their own `password` or `email`, also with an API key: 400 `CURRENT_PASSWORD_REQUIRED` or `CURRENT_PASSWORD_INVALID`, and after 10 wrong ones in 15 minutes 429 `RATE_LIMITED`. Changing another admin doesn't need it.

A new password signs the admin out everywhere (A.3). A new email address ends unused reset links, which went to the old one. `"revoke_api_keys": true` revokes all of the admin's API keys, with or without a new password; the response then has `revoked_api_keys`, the number of keys that were active.

---

## A.8 Sending API + Storage

| Method | Endpoint | Purpose | Auth |
|--------|----------|---------|------|
| POST | /api/v1/send | Send a single message | session or api-key |
| POST | /api/v1/send/batch | Send a batch of messages | session or api-key |
| GET | /api/v1/messages | List messages (storage API) | session or api-key |
| GET | /api/v1/messages/{messageID} | Get one message + delivery state | session or api-key |
| GET | /api/v1/api-keys | List API keys | session or api-key |
| POST | /api/v1/api-keys | Create API key (`name`, `scoped_domain_ids`, `rate_limit`, `expires_in_days`, `totp_code`) | session or api-key |
| DELETE | /api/v1/api-keys/{keyID} | Revoke API key | session or api-key |

- **Domain-scoped API keys.** A key created with `scoped_domain_ids` works only on routes about those domains, whatever its owner's role. Platform-wide routes (every super_admin route, `POST /domains`, `GET /admins`) and the owner's account routes (`/auth/sessions`, `/auth/totp*`, logout, SSO disconnect) return 403 `API_KEY_DOMAIN_SCOPE`. It can list and revoke only its owner's keys that are within its own scope.
- **IP warmup limit (#287).** While a warmup is active (A.13), each message's recipients outside this server are counted against today's limit, all or none. Over the limit, `POST /send` returns 429 `WARMUP_LIMIT` with `Retry-After` (seconds until the daily reset) and the message is not accepted; in `/send/batch` the message's result carries `code: "WARMUP_LIMIT"`. Recipients on domains hosted here don't count. A message that fails to send after being counted is given back. Authenticated SMTP submission (587/465) is held to the same limit by the Postfix policy server: recipients are counted at RCPT and reserved at DATA, and a message over the limit gets `452 4.5.3` (deferred, not bounced).

Domain scoping: handlers enforce that a session/api-key may only act on domains within the actor's authorised set.

---

## A.9 Webhooks + Audit + Engagement tracking

| Method | Endpoint | Purpose | Auth |
|--------|----------|---------|------|
| GET | /api/v1/webhooks | List webhook subscriptions | admin+ |
| POST | /api/v1/webhooks | Create webhook subscription | admin+ |
| DELETE | /api/v1/webhooks/{webhookID} | Delete webhook subscription | admin+ |
| GET | /api/v1/audit | List audit-log entries (platform-wide; handler returns unfiltered) | super |
| GET | /api/v1/audit/export | Export audit log (CSV) | super |
| GET | /api/v1/tracking/stats | Aggregate engagement stats | admin+ & Pro (FeatureAnalytics) |
| GET | /api/v1/tracking/messages/{messageID} | Per-message engagement summary | admin+ & Pro (FeatureAnalytics) |
| GET | /api/v1/tracking/messages/{messageID}/events | Per-message engagement event stream | admin+ & Pro (FeatureAnalytics) |

Webhook events emitted: `mail.sent`, `mail.delivered`, `mail.bounced` (refused for good by the receiving server), `mail.failed` (given up after 5 days without success; `status` in the payload is `expired`), `mail.complained`, `mail.received`, `mail.received.full`. The delivery events come once per recipient and result, and only for mail sent through the API. If the recipient is an alias, they don't show where it leads: `relay` is empty, and so is `response` for `mail.delivered`. `mail.spam` can be subscribed to, but isn't emitted yet.

---

## A.10 Abuse / suspension

| Method | Endpoint | Purpose | Auth |
|--------|----------|---------|------|
| GET | /api/v1/abuse/dashboard | Abuse-detection summary | admin+ |
| GET | /api/v1/abuse/events | List abuse events | admin+ |
| POST | /api/v1/abuse/events/{eventID}/resolve | Mark abuse event resolved | admin+ |
| POST | /api/v1/abuse/mailboxes/{mailboxID}/suspend | Suspend a mailbox for abuse | admin+ |
| POST | /api/v1/abuse/mailboxes/{mailboxID}/unsuspend | Restore a suspended mailbox. From the dashboard this also starts its count for this hour again (`count_reset` in the response); with an API key the count stays, so a mailbox that reached the limit is suspended again by its next message, until the next full hour | admin+ |

A mailbox that sends to more than 500 recipients within an hour (UTC clock hour, all To, Cc and Bcc recipients of every message), through the API and authenticated SMTP together, is suspended from sending. A single SMTP message to more than 500 recipients is refused with `554 5.5.3` without suspending the mailbox; the API takes at most 100 recipients per message (400 `TOO_MANY_RECIPIENTS`).

---

## A.11 Per-domain analytics (Pro feature)

| Method | Endpoint | Purpose | Auth |
|--------|----------|---------|------|
| GET | /api/v1/analytics | Per-domain analytics dashboard data | session, gated by `analytics` |

Behaviour at the gate:
- ValidonX unconfigured → pass-through (Free-everywhere mode for self-hosters)
- Active Pro license → 200
- Lapsed past 30-day grace → 403 `LICENSE_EXPIRED`
- Free tier with ValidonX configured → 403 `FEATURE_NOT_AVAILABLE`

---

## A.12 License management

| Method | Endpoint | Purpose | Auth |
|--------|----------|---------|------|
| GET | /api/v1/license | Current license status (tier / expiry / features) | super |
| POST | /api/v1/license | Activate / re-validate license against ValidonX | super |
| DELETE | /api/v1/license | Clear license (drops to Free) | super |
| GET | /api/v1/license/limits | Is a Starter server above the plan's limits? Drives the admin UI's notice | admin+ |

- POST runs a ValidonX probe; on success persists to `validonx_config` and atomically swaps the running gate client (no api restart).
- Beta1 (current) calls path-1 (`/api/v1/integration/entitlements/check`); v0.1.0 stable swaps to path-2 (`/v1/integration/licensing/resolve`). See [`docs/notes/deferred-items.md` §11](../notes/deferred-items.md).

---

## A.12a Customer account / billing portal

| Method | Endpoint | Purpose | Auth |
|--------|----------|---------|------|
| POST | /api/v1/account/billing-portal-session | Mint a Stripe Customer Portal session via ValidonX and return the redirect URL | super |

- Backs the admin-UI `/account/billing` page so the customer never sees the ValidonX brand.
- Unlike Pro-feature gates, this route does NOT require an active license — past_due / cancelled customers must be able to reach the portal to reactivate.
- Marketing-site counterpart at `vectismail.com/account/billing` proxies the same flow for welcome-email CTAs.

---

## A.12b Custom branding (Pro feature)

| Method | Endpoint | Purpose | Auth |
|--------|----------|---------|------|
| GET | /api/v1/branding | Get current branding config (logo URL, accent colour, login footer) | super |
| PUT | /api/v1/branding | Set / update branding config | super, gated by `custom_branding` |
| DELETE | /api/v1/branding | Clear branding overrides (revert to defaults) | super, gated by `custom_branding` |

- GET is ungated so Free installs can still fetch defaults on every page load.
- PUT and DELETE require the `custom_branding` Pro feature; Free installs return 403 `FEATURE_NOT_AVAILABLE`.

---

## A.13 Deliverability (advanced)

| Method | Endpoint | Purpose | Auth |
|--------|----------|---------|------|
| GET | /api/v1/deliverability/warmup | List IP-warmup schedules (active and finished): `warmup_day`, `days_total`, `daily_sent`, `daily_limit`, `schedule_limit`, `utilization_pct`, `next_reset_at` | super |
| POST | /api/v1/deliverability/warmup | Start a warmup for `ip_address` (+ optional `label`). 400 `INVALID_IP`; 409 `ALREADY_EXISTS` (that IP has an entry) or `WARMUP_ACTIVE` (another warmup is running: one at a time, as the limit applies to all outbound mail) | super |
| DELETE | /api/v1/deliverability/warmup/{warmupID} | Cancel a warmup; sending is no longer limited | super |
| GET | /api/v1/deliverability/rbl | Latest RBL result per list for each server IP: `status` (listed / clean / unknown), `list_name`, `delist_url`, `listed_count`, `unknown_count`; `clean` only when every list answered and none lists the IP. `status: "no_ips_yet"` before the first run | super |
| POST | /api/v1/deliverability/rbl/check | Run a check now; returns the results plus `listed` / `unknown` counts. 503 `RBL_DISCOVERY_FAILED` when the server's IP can't be determined and none is known from an earlier run (the background loop then retries in 5 minutes, not 6 hours); 500 `RBL_STORE_FAILED` when results ran but could not be saved | super |
| GET | /api/v1/deliverability/system-mail | Whether notification emails (`from`: `noreply@<hostname>`) would pass DMARC at an external receiver: `status` (pass / warn / fail), `detail`, and `record_name` / `record_value` when a DNS record would fix it | super |
| GET | /api/v1/deliverability/fbl | List feedback-loop reports | super |

- **Warmup schedule.** 30 days, starting at 50 external recipients a day (`repository.WarmupSchedule`). The daily count resets, and the next day's limit applies, 24 h after the previous reset, at the same time of day; the api checks every 5 minutes and also on a refused send that is due a reset. Days the api was down advance the schedule by one day, not several. After day 30 the warmup completes and stops limiting. Enforcement: A.8.
| POST | /api/v1/deliverability/fbl | Configure new FBL provider | super |

---

## A.14 Configuration

| Method | Endpoint | Purpose | Auth |
|--------|----------|---------|------|
| GET | /api/v1/config | Get current config (secrets redacted) | super |
| GET | /api/v1/config/diff | What `config/apply` would change | super |
| POST | /api/v1/config/validate | Validate config without applying | super |
| POST | /api/v1/config/apply | Bring the spam filter's files in line with `config.yaml` as it is now, the domains and their lists, and have Rspamd load them. 422 `CONFIG_INVALID`, and nothing changed, if `config.yaml` or `secrets.yaml` can't be used. `success` is false, with the reason in `results`, if it couldn't. No other files: the api container doesn't have them; they come from config.yaml through `vectis config apply` | super |

---

## A.15 Orchestrator (Updates page)

| Method | Endpoint | Purpose | Auth |
|--------|----------|---------|------|
| POST | /api/v1/orchestrator/plan | Generate update plan (read-only) | super |
| POST | /api/v1/orchestrator/apply | Execute the stored plan. 409 `NO_PLAN` if there is none, or if it has no changes | super |
| POST | /api/v1/orchestrator/rollback | Start rolling back the last update; the status endpoint shows the result. 409 `DATABASE_RESTORE` if the update changed the structure of the database, so that the database has to go back too: the message says to when and what gets lost, and `{"restore_database": true}` agrees to it. 409 `ROLLBACK_NOT_POSSIBLE` if there is no update to roll back, or while another operation runs | super |
| GET | /api/v1/orchestrator/status | Current orchestrator state machine state | super |
| GET | /api/v1/orchestrator/history | Past Apply / Rollback operations | super |

### Concurrency behaviour

If the orchestrator is busy (state ≠ idle), all mutating endpoints return `409 Conflict`:

```json
{
  "error": {
    "code": "ORCHESTRATOR_BUSY",
    "message": "Orchestrator is currently applying updates",
    "details": {
      "current_state": "applying",
      "started_at": "2026-04-27T12:00:00Z"
    }
  }
}
```

State transitions are documented in [Spec D — Orchestrator State Machine](D_Orchestrator_State_Machine.md).

---

## A.16 System (per-service health, logs, metrics)

| Method | Endpoint | Purpose | Auth |
|--------|----------|---------|------|
| GET | /api/v1/health/{service} | Detailed health for one service | super |
| GET | /api/v1/logs/{service} | Service logs (tail / since / until / follow) | super |
| GET | /api/v1/logs/search | Cross-service log search | super |
| GET | /api/v1/metrics | System metrics snapshot (CPU / mem / disk / mail queue) | super |
| GET | /api/v1/system/verify | Last `vectis verify` result recorded by the host timer (pass / fail / unverifiable / never / unreadable, plus `stale`); read from the read-only `/var/lib/vectis/verify` mount | super |

---

## A.17 Alerts

| Method | Endpoint | Purpose | Auth |
|--------|----------|---------|------|
| GET | /api/v1/alerts | List recent alerts | super |
| POST | /api/v1/alerts/check | Run a one-shot health check now | super |

---

## A.18 Backup / Restore

| Method | Endpoint | Purpose | Auth |
|--------|----------|---------|------|
| POST | /api/v1/backup/create | Trigger full backup (returns job ID) | super |
| POST | /api/v1/backup/incremental | Trigger incremental backup | super |
| GET | /api/v1/backup/status/{jobId} | Check backup-job progress | super |
| GET | /api/v1/backup/list | List available backups | super |
| POST | /api/v1/backup/restore/{id} | None. Answers 410 `RESTORE_ON_SERVER`: a restore stops the API itself, so it runs on the server with `vectis backup restore` (Spec E) | super |

### Backup as async job

Backup creation returns immediately with a job ID:

```json
{ "data": { "job_id": "uuid", "status": "pending" } }
```

Client polls `GET /backup/status/{jobId}` for progress.

---

## A.19 Cluster (HA / rolling updates)

| Method | Endpoint | Purpose | Auth |
|--------|----------|---------|------|
| GET | /api/v1/cluster/status | Cluster health summary | super |
| GET | /api/v1/cluster/nodes | List cluster nodes | super |
| DELETE | /api/v1/cluster/nodes/{nodeID} | Remove node from cluster | super |
| POST | /api/v1/cluster/rolling-update | Start rolling update across cluster | super |
| POST | /api/v1/cluster/rolling-rollback | Roll back rolling update | super |
| GET | /api/v1/cluster/operations | List rolling-operation history | super |
| GET | /api/v1/cluster/operations/{operationID} | Get one rolling-operation detail | super |

Cluster endpoints are present at v0.1.0 but full multi-node behaviour ships with the Enterprise tier (Phase 4).

---

## A.20 Static assets / SPA

The admin UI bundle is served from the same Go binary:

| Method | Endpoint | Purpose | Auth |
|--------|----------|---------|------|
| GET | /assets/* | SPA assets (JS / CSS / images) | none |
| GET | /* (non-API) | SPA fallback to `index.html` | none |

Non-`/api/`, non-`/assets/` routes that don't match a file fall back to `index.html` (SPA routing). API 404s return JSON: `{"error":{"code":"NOT_FOUND","message":"Endpoint not found"}}`.

---

## A.20a Data subject requests (Enterprise, `dsar` entitlement)

| Method | Path | Description | Auth |
|--------|------|-------------|------|
| GET | /api/v1/dsar/export?subject= | Zip with the subject's mail from all folders, mail filter rules (`filters/`), `account.json`, and `webmail.json` if there are webmail contacts or settings (above 16 MB they are left out, with a note in `account.json`). 503 `WEBMAIL_UNAVAILABLE`, and no zip, if the webmail doesn't answer. May take longer than 30 seconds; if it fails on the way, the connection is cut | super_admin |
| POST | /api/v1/dsar/erase | Erase the subject's mailbox, mail, webmail contacts and settings, message metadata and aliases (`{ subject, confirm: true }`). `webmail_pending: true` in the answer: the webmail can't be reached, and its part is deleted as soon as it can | super_admin |
| GET | /api/v1/dsar/erasures | List recorded erasures | super_admin |

---

## A.21 API Design Conventions

- **Pagination:** Cursor-based using `?cursor=xxx&limit=50` (default limit 50, max 200)
- **Filtering:** Query parameters per resource (e.g., `?domain_id=xxx&active=true`)
- **Sorting:** `?sort=created_at&order=desc`
- **Long-running operations:** Return job ID immediately; client polls for status
- **Audit trail:** All mutating endpoints log an entry in the `audit_log` table
- **API versioning:** URL prefix (`/api/v1`); breaking changes require a new version
- **Content type:** `application/json` for all requests and responses
- **Rate limiting:** Traefik middleware, configurable per endpoint group
- **CORS:** Disabled by default; configurable for custom UI integrations
- **Content negotiation:** Pro feature gates on browser-facing routes (e.g. OIDC) honour the `Accept` header — `text/html` (or `*/*`/missing) returns a 402 + HTML upgrade page; explicit `application/json` returns the 403 JSON envelope.

---

## Refresh procedure

When a route is added/removed/renamed:

```bash
# Canonical route list — handles single-line `.Get("/path", ...)` AND
# split-line `r.With(...).\n    Get("/path", ...)` cases.
grep -oE '(Get|Post|Put|Patch|Delete)\("/[^"]+"' internal/api/server.go \
  | awk -F'"' '{print $2}' | sort -u
```

Compare against the tables above and reconcile. Bump the "Last refreshed" date + commit hash at the top.
