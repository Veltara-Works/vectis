import { useState, useEffect } from 'react'
import { useSearchParams } from 'react-router'
import { api } from '../api/client.ts'
import { extractError } from '../lib/errors.ts'

// LicenseState mirrors the GET /api/v1/license response. The masked id is
// what we render — never the full subscription_id (that would leak per-
// customer credentials back through the UI).
interface LicenseState {
  configured: boolean
  from_db?: boolean
  tier: 'free' | 'pro' | 'enterprise'
  status?: string
  subscription_id_masked?: string
  tenant_id?: string
  server_id?: string
  base_url?: string
  last_check_at?: string
  expires_at?: string
  grace_remaining_days?: number
  // Offline JWT verifier snapshot (the resilience layer). The backend always
  // includes this object; `configured` is true only when a [license].token is
  // set in secrets.yaml. Optional here only to tolerate older API responses.
  offline?: OfflineState
}

// OfflineState mirrors the `offline` block of GET /api/v1/license — a
// read-only view of the offline JWT verifier for operator visibility. It does
// not drive entitlement (the HTTP-resolve path is primary); it just shows what
// the air-gap/outage resilience layer currently sees.
interface OfflineState {
  configured: boolean
  active: boolean
  accepted: boolean
  tier?: string
  grace_state?: string
  jwks_source?: string
  reason?: string
}

// Displayed Pro price — single source of truth for this page. $39 is the live
// Stripe price and matches vectismail.com (flipped $29 → $39 together across
// Vx/Stripe + marketing in 2026-06). Keep all three in lockstep on any change.
const PRO_PRICE = '$39 USD'

export default function LicensePage() {
  const [searchParams] = useSearchParams()
  // Set by /admin/license?checkout=success|cancel — Stripe Checkout redirects
  // here after the customer completes or abandons the in-product upgrade flow.
  // The banner naturally disappears once they paste their credentials and the
  // Free-tier branch unmounts.
  const checkoutStatus = searchParams.get('checkout')

  const [state, setState] = useState<LicenseState | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [success, setSuccess] = useState('')
  const [submitting, setSubmitting] = useState(false)
  const [removing, setRemoving] = useState(false)
  const [showForm, setShowForm] = useState(false)
  const [upgrading, setUpgrading] = useState(false)

  // Form fields. license_key + service_key + tenant_id are the three
  // required values customers paste from their welcome email.
  // tenant_id is required because ValidonX never returns it on the wire
  // (path-2 ADR-041 — tenant is bound to the API key on their side); the
  // server cannot derive it. Subscription ID, base URL, and server ID
  // are optional. Subsequent edits only need the fields they want to
  // change — backend merges with current runtime config.
  const [form, setForm] = useState({
    license_key: '',
    service_key: '',
    tenant_id: '',
    subscription_id: '',
    base_url: '',
    server_id: '',
  })

  const load = async () => {
    setLoading(true)
    try {
      const s = await api.getLicense()
      setState(s)
    } catch (e: unknown) {
      setError(extractError(e, 'Failed to load license state'))
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => { load() }, [])

  // Returning from a successful Stripe checkout: open the activation form
  // straight away so the "paste them below" banner has something below it —
  // one less click between paying and pasting the emailed credentials.
  useEffect(() => {
    if (checkoutStatus === 'success') setShowForm(true)
  }, [checkoutStatus])

  const handleActivate = async (e: React.FormEvent) => {
    e.preventDefault()
    setSubmitting(true)
    setError('')
    setSuccess('')
    try {
      await api.setLicense(form)
      setSuccess('License activated. Pro features are now unlocked.')
      setShowForm(false)
      setForm({ license_key: '', service_key: '', tenant_id: '', subscription_id: '', base_url: '', server_id: '' })
      await load()
    } catch (e: unknown) {
      setError(extractError(e, 'Failed to activate license'))
    } finally {
      setSubmitting(false)
    }
  }

  const handleRevalidate = async () => {
    // Re-running setLicense with empty body merges nothing; backend re-checks
    // against the existing config. Useful if the subscription was just
    // re-activated on ValidonX side and the operator wants to refresh
    // cached entitlements without waiting.
    setSubmitting(true)
    setError('')
    setSuccess('')
    try {
      await api.setLicense({})
      setSuccess('License re-validated against ValidonX.')
      await load()
    } catch (e: unknown) {
      setError(extractError(e, 'Re-validation failed'))
    } finally {
      setSubmitting(false)
    }
  }

  const handleStartCheckout = async () => {
    // Mint a Stripe Checkout session via the admin-side proxy, then redirect
    // the browser to Stripe-hosted checkout. The success/cancel return URLs are
    // server-set to vectismail.com/upgrade/{success,cancelled} (allowlisted by
    // Vx) — NOT back to this install — so after payment the buyer lands on the
    // marketing site, which guides them back here to paste the provisioning
    // credentials (license_key + service_key + tenant_id) that Vx emails them.
    setUpgrading(true)
    setError('')
    setSuccess('')
    try {
      const { url } = await api.createUpgradeCheckoutSession({})
      window.location.assign(url)
    } catch (e: unknown) {
      setError(extractError(e, 'Could not start checkout'))
      setUpgrading(false)
    }
  }

  const handleManageBilling = async () => {
    // Open the ValidonX-backed Stripe Customer Portal so a past_due customer
    // can update their card / renew. The portal handles the actual payment;
    // entitlements refresh on the next resolve once Stripe reports active.
    setError('')
    try {
      const { url } = await api.createBillingPortalSession()
      window.location.assign(url)
    } catch (e: unknown) {
      setError(extractError(e, 'Could not open billing portal'))
    }
  }

  const handleRemove = async () => {
    if (!confirm('Remove this license? Pro/Enterprise features will be locked. Existing data is preserved.')) return
    setRemoving(true)
    setError('')
    setSuccess('')
    try {
      const after = await api.removeLicense()
      // Only the keys saved on this page are removed: secrets.yaml may hold some too.
      setSuccess(after.configured
        ? 'The keys saved on this page were removed. This server now uses the keys in /etc/vectis/secrets.yaml.'
        : 'License removed. Server is now in Free tier.')
      await load()
    } catch (e: unknown) {
      setError(extractError(e, 'Failed to remove license'))
    } finally {
      setRemoving(false)
    }
  }

  const tierBadgeClass = (tier?: string) => {
    // badge-tier sizes up the primary entitlement indicator so FREE/PRO/
    // ENTERPRISE reads at a glance (was too small at the default .badge size).
    if (tier === 'enterprise') return 'badge badge-tier badge-success'
    if (tier === 'pro') return 'badge badge-tier badge-success'
    return 'badge badge-tier badge-muted'
  }

  if (loading) return <div><h2 className="page-title">License</h2><p className="text-muted">Loading...</p></div>

  return (
    <div>
      <h2 className="page-title">License</h2>

      {error && <div className="alert alert-error" role="alert">{error}</div>}
      {success && <div className="alert alert-success" role="status">{success}</div>}

      {state?.status === 'past_due' && (
        <div className="alert alert-error" role="alert">
          <strong>Subscription past due — renew now.</strong> Your Vectis Mail
          Pro subscription is past due.{' '}
          {state.tier === 'free'
            ? 'Pro features are locked until it is renewed. Update your billing to unlock Pro.'
            : "Pro features stay active during the grace window, but will be locked if it isn't renewed. Update your billing to keep Pro."}
          <div style={{ marginTop: '0.5rem' }}>
            <button className="btn btn-sm" onClick={handleManageBilling}>
              Renew now
            </button>
          </div>
        </div>
      )}

      <div className="card">
        <h3 className="mb-1">Current tier</h3>
        <p>
          <span className={tierBadgeClass(state?.tier)}>
            {state?.tier ? state.tier.toUpperCase() : 'FREE'}
          </span>
          {state?.status && (
            <>
              {' '}
              <span className="badge">{state.status}</span>
            </>
          )}
        </p>

        {state?.configured ? (
          <>
            <p className="text-muted">
              Subscription: <strong className="mono">{state.subscription_id_masked || '—'}</strong>
              {state.tenant_id && (<>{' · '}Tenant: <span className="mono">{state.tenant_id}</span></>)}
            </p>
            {state.expires_at && (
              <p className="text-muted">
                Cached entitlements expire: {new Date(state.expires_at).toLocaleString()}
                {state.grace_remaining_days !== undefined && state.grace_remaining_days > 0 && (
                  <> ({state.grace_remaining_days} day grace remaining if ValidonX is unreachable)</>
                )}
              </p>
            )}
            {state.last_check_at && (
              <p className="text-muted">
                Last verified with ValidonX: {new Date(state.last_check_at).toLocaleString()}
              </p>
            )}
            {/* Only for a license that is over. A paused or past-due subscription
                can still be resumed, which needs the keys that are here now. */}
            {state.tier === 'free' && (state.status === 'canceled' || state.status === 'expired') && (
              <div className="alert alert-info">
                {state.from_db ? (
                  <>
                    This license has ended. To subscribe again, or to paste the keys
                    from a new subscription, click <strong>Remove license</strong> first.
                  </>
                ) : (
                  <>
                    This license has ended. Its keys are set in{' '}
                    <span className="mono">/etc/vectis/secrets.yaml</span> on the server. To
                    use new keys, replace them there and restart the{' '}
                    <span className="mono">vectis-api</span> container.
                  </>
                )}
              </div>
            )}
            <div style={{ display: 'flex', gap: '0.5rem', marginTop: '1rem' }}>
              <button className="btn" onClick={handleRevalidate} disabled={submitting || removing}>
                {submitting ? 'Re-validating...' : 'Re-validate now'}
              </button>
              <button className="btn btn-danger" onClick={handleRemove} disabled={submitting || removing}>
                {removing ? 'Removing...' : 'Remove license'}
              </button>
            </div>
          </>
        ) : (
          <>
            {checkoutStatus === 'success' && (
              <div className="alert alert-success">
                Thanks for subscribing to Vectis Mail Pro! Check your email
                for your License Key, Service Key, and Tenant ID, then paste
                them below to activate Pro features on this install.
              </div>
            )}
            {checkoutStatus === 'cancel' && (
              <div className="alert">
                Checkout cancelled — no charge was made. Click "Subscribe to
                Vectis Mail Pro" below whenever you're ready.
              </div>
            )}

            <p className="text-muted">
              This server is running in Free tier. Pro features (per-domain
              analytics, advanced spam filtering — per-domain reject thresholds,
              greylisting, allow/block lists — OIDC SSO, custom branding,
              priority support) are not available.
            </p>
            <p className="text-muted">
              Subscribe to Vectis Mail Pro for {PRO_PRICE}/month to unlock Pro
              features. Checkout runs securely on Stripe; after payment your
              activation credentials are emailed to you — paste them on this
              page and Pro features unlock immediately, no restart required.
            </p>
            <div style={{ display: 'flex', gap: '0.5rem', marginTop: '1rem', flexWrap: 'wrap' }}>
              <button className="btn" onClick={handleStartCheckout} disabled={upgrading} aria-busy={upgrading}>
                {upgrading ? 'Starting checkout...' : `Subscribe to Vectis Mail Pro — ${PRO_PRICE}/mo`}
              </button>
              {!showForm && (
                <button className="btn btn-sm" onClick={() => setShowForm(true)} disabled={upgrading}>
                  Already purchased? Paste credentials
                </button>
              )}
            </div>
          </>
        )}
      </div>

      {state?.offline?.configured && (
        <div className="card">
          <h3 className="mb-1">Offline license token</h3>
          <p className="text-muted">
            The offline license token is a <strong>resilience layer</strong>: it
            keeps this install entitled if ValidonX is unreachable or
            air-gapped, verified locally against ValidonX's signing key with no
            network call. Your tier is normally resolved online — this is the
            fallback, so it not being active is not a problem while ValidonX is
            reachable.
          </p>
          <p>
            Status:{' '}
            {state.offline.active ? (
              <span className="badge badge-success">
                ACTIVE{state.offline.tier ? ` · ${state.offline.tier.toUpperCase()}` : ''}
              </span>
            ) : state.offline.accepted ? (
              <span className="badge badge-muted">EXPIRED (past grace)</span>
            ) : (
              <span className="badge badge-muted">NOT ACTIVE</span>
            )}
            {state.offline.grace_state && (
              <>{' '}<span className="badge">{state.offline.grace_state}</span></>
            )}
          </p>
          {state.offline.jwks_source && (
            <p className="text-muted">
              Signing key source: <span className="mono">{state.offline.jwks_source}</span>
              {state.offline.jwks_source === 'embedded' && ' (built-in fallback — no live key fetched yet)'}
            </p>
          )}
          {!state.offline.accepted && state.offline.reason && (
            <p className="text-muted">
              Token not accepted: <span className="mono">{state.offline.reason}</span>
            </p>
          )}
        </div>
      )}

      {showForm && (
        <div className="card">
          <h3 className="mb-1">Activate Pro</h3>
          <p className="text-muted mb-1">
            Paste the three keys from your <strong>welcome email</strong>{' '}
            (sent the moment checkout completes). Keep that email: the Service
            Key isn't shown anywhere else. Pro unlocks immediately — no restart.
          </p>
          <form onSubmit={handleActivate} autoComplete="off">
            <div className="form-group">
              <label htmlFor="license_key">License Key <span className="text-muted">(required)</span></label>
              <input
                id="license_key"
                name="vectis_license_key"
                value={form.license_key}
                onChange={e => setForm({ ...form, license_key: e.target.value })}
                placeholder="VLDX-..."
                aria-describedby="license_key_hint"
                aria-required="true"
                autoComplete="off"
                required
              />
              <div id="license_key_hint" className="field-hint">Labelled "License Key" in your email.</div>
            </div>

            <div className="form-group">
              <label htmlFor="service_key">Service Key <span className="text-muted">(required)</span></label>
              <input
                id="service_key"
                name="vectis_service_key"
                value={form.service_key}
                onChange={e => setForm({ ...form, service_key: e.target.value })}
                placeholder="vx_..."
                type="password"
                aria-describedby="service_key_hint"
                aria-required="true"
                autoComplete="off"
                required
              />
              <div id="service_key_hint" className="field-hint">Labelled "Service Key" in your email.</div>
            </div>

            <div className="form-group">
              <label htmlFor="tenant_id">Tenant ID <span className="text-muted">(required)</span></label>
              <input
                id="tenant_id"
                name="vectis_tenant_id"
                value={form.tenant_id}
                onChange={e => setForm({ ...form, tenant_id: e.target.value })}
                placeholder="your-tenant-code"
                aria-describedby="tenant_id_hint"
                aria-required="true"
                autoComplete="off"
                required
              />
              <div id="tenant_id_hint" className="field-hint">Labelled "Tenant ID" in your email.</div>
            </div>

            <details className="advanced-fields">
              <summary>Advanced (optional)</summary>
              <p className="field-hint mb-1">
                Most installs can leave these blank. Empty fields fall back to{' '}
                <span className="mono">secrets.yaml</span> if present.
              </p>
              <div className="form-group">
                <label htmlFor="subscription_id">Subscription ID</label>
                <input
                  id="subscription_id"
                  name="vectis_subscription_id"
                  value={form.subscription_id}
                  onChange={e => setForm({ ...form, subscription_id: e.target.value })}
                  placeholder="sub_..."
                  aria-describedby="subscription_id_hint"
                  autoComplete="off"
                />
                <div id="subscription_id_hint" className="field-hint">Audit/display only.</div>
              </div>
              <div className="form-group">
                <label htmlFor="base_url">Base URL</label>
                <input
                  id="base_url"
                  name="vectis_base_url"
                  value={form.base_url}
                  onChange={e => setForm({ ...form, base_url: e.target.value })}
                  placeholder="https://api.validonx.com"
                  aria-describedby="base_url_hint"
                  autoComplete="off"
                />
                <div id="base_url_hint" className="field-hint">Defaults to https://api.validonx.com.</div>
              </div>
              <div className="form-group">
                <label htmlFor="server_id">Server ID</label>
                <input
                  id="server_id"
                  name="vectis_server_id"
                  value={form.server_id}
                  onChange={e => setForm({ ...form, server_id: e.target.value })}
                  placeholder="server-name"
                  aria-describedby="server_id_hint"
                  autoComplete="off"
                />
                <div id="server_id_hint" className="field-hint">Optional label for this install (e.g. "mail-prod-syd"). Audit/display only — leave blank if unsure.</div>
              </div>
            </details>

            <div style={{ display: 'flex', gap: '0.5rem', marginTop: '0.5rem' }}>
              <button type="submit" className="btn" disabled={submitting} aria-busy={submitting}>
                {submitting ? 'Validating with ValidonX...' : 'Activate Pro'}
              </button>
              <button type="button" className="btn btn-secondary" onClick={() => setShowForm(false)} disabled={submitting}>
                Cancel
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  )
}
