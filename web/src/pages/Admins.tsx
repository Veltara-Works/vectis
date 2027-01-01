import { useState, useEffect, FormEvent } from 'react'
import { api } from '../api/client.ts'
import { extractError } from '../lib/errors.ts'
import { promptTotpCode } from '../lib/totp.ts'

interface Admin {
  id: string; email: string; role: string; totp_enabled: boolean;
  created_at: string; last_login_at?: string;
}

const PW_ALPHABET = 'abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789'
export function generatePassword(len = 20): string {
  const buf = new Uint32Array(len)
  crypto.getRandomValues(buf)
  let out = ''
  for (let i = 0; i < len; i++) out += PW_ALPHABET[buf[i] % PW_ALPHABET.length]
  return out
}

function PasswordInput({ value, onChange, placeholder, required, autoFocus }: {
  value: string
  onChange: (v: string) => void
  placeholder?: string
  required?: boolean
  autoFocus?: boolean
}) {
  const [show, setShow] = useState(false)
  const [copied, setCopied] = useState(false)

  const handleGenerate = () => {
    onChange(generatePassword())
    setShow(true)
  }
  const handleCopy = async () => {
    if (!value) return
    try {
      await navigator.clipboard.writeText(value)
    } catch {
      // clipboard API unavailable — no-op; user can still read the revealed value
    }
    setCopied(true)
    setTimeout(() => setCopied(false), 1800)
  }

  return (
    <>
      <input
        type={show ? 'text' : 'password'}
        value={value}
        onChange={e => onChange(e.target.value)}
        placeholder={placeholder}
        autoComplete="new-password"
        required={required}
        autoFocus={autoFocus}
      />
      <div style={{ display: 'flex', gap: '0.5rem', marginTop: '0.5rem' }}>
        <button type="button" className="btn btn-sm" onClick={handleGenerate}>Generate</button>
        <button type="button" className="btn btn-sm" onClick={handleCopy} disabled={!value}>
          {copied ? 'Copied!' : 'Copy'}
        </button>
        <button type="button" className="btn btn-sm" onClick={() => setShow(s => !s)} disabled={!value}>
          {show ? 'Hide' : 'Show'}
        </button>
      </div>
    </>
  )
}

function TotpCodeField({ value, onChange }: { value: string; onChange: (v: string) => void }) {
  return (
    <div className="form-group">
      <label>Your TOTP code</label>
      <input type="text" value={value} onChange={e => onChange(e.target.value)}
        placeholder="6-digit code" required maxLength={6} pattern="[0-9]{6}" inputMode="numeric"
        autoComplete="one-time-code" />
      <small className="text-muted">
        Required because you have TOTP enabled on your own account. A code works only once: if you
        have just signed in with this one, wait for the next.
      </small>
    </div>
  )
}

export default function AdminsPage() {
  const [admins, setAdmins] = useState<Admin[]>([])
  const [showAdd, setShowAdd] = useState(false)
  const [form, setForm] = useState({ email: '', password: '', role: 'admin', totp_code: '' })
  const [error, setError] = useState('')
  const [success, setSuccess] = useState('')
  const [totpURI, setTotpURI] = useState('')
  const [totpCode, setTotpCode] = useState('')
  const [editTarget, setEditTarget] = useState<Admin | null>(null)
  const [editForm, setEditForm] = useState({ email: '', role: 'admin', password: '', revoke_api_keys: false, totp_code: '', current_password: '' })
  const [currentAdminTotp, setCurrentAdminTotp] = useState(false)
  const [currentAdminId, setCurrentAdminId] = useState('')

  const load = () => {
    api.listAdmins().then(d => setAdmins(d || [])).catch(() => setError('Failed to load admins'))
    api.me().then(m => { setCurrentAdminTotp(m.totp_enabled); setCurrentAdminId(m.id) }).catch(() => {})
  }
  useEffect(() => { load() }, [])

  const openEdit = (a: Admin) => {
    setEditTarget(a)
    setEditForm({ email: a.email, role: a.role, password: '', revoke_api_keys: false, totp_code: '', current_password: '' })
    setError(''); setSuccess('')
  }

  const closeEdit = () => {
    setEditTarget(null)
    setEditForm({ email: '', role: 'admin', password: '', revoke_api_keys: false, totp_code: '', current_password: '' })
  }

  // Changing your own password or address takes your current password, as the server requires.
  const needsCurrentPassword = editTarget !== null && editTarget.id === currentAdminId
    && (editForm.password !== '' || editForm.email !== editTarget.email)

  const handleEdit = async (e: FormEvent) => {
    e.preventDefault()
    if (!editTarget) return
    setError(''); setSuccess('')

    const patch: { email?: string; password?: string; role?: string; revoke_api_keys?: boolean; totp_code?: string; current_password?: string } = {}
    if (editForm.email !== editTarget.email) patch.email = editForm.email
    if (editForm.role !== editTarget.role) patch.role = editForm.role
    if (editForm.password) {
      patch.password = editForm.password
      if (editForm.revoke_api_keys) patch.revoke_api_keys = true
    }

    if (Object.keys(patch).length === 0) {
      setError('No changes to save')
      return
    }
    if (currentAdminTotp && editForm.totp_code) patch.totp_code = editForm.totp_code
    if (needsCurrentPassword) patch.current_password = editForm.current_password

    try {
      const updated = await api.updateAdmin(editTarget.id, patch)
      let message = `Admin ${editTarget.email} updated`
      if (patch.password) {
        message = editTarget.id === currentAdminId
          ? 'Your password has been changed. You stay signed in here and have been signed out everywhere else.'
          : `The password of ${editTarget.email} has been changed, and they have been signed out everywhere.`
      }
      if (updated.revoked_api_keys !== undefined) message += ` API keys revoked: ${updated.revoked_api_keys}.`
      setSuccess(message)
      closeEdit()
      load()
    } catch (err: unknown) {
      setError(extractError(err, 'Failed to update admin'))
      load() // TOTP may have been turned on elsewhere: then ask for a code next time
    }
  }

  const handleAdd = async (e: FormEvent) => {
    e.preventDefault()
    setError(''); setSuccess('')
    try {
      await api.createAdmin(form.email, form.password, form.role, form.totp_code || undefined)
      setForm({ email: '', password: '', role: 'admin', totp_code: '' })
      setShowAdd(false)
      setSuccess(`Admin ${form.email} created`)
      load()
    } catch (err: unknown) {
      setError(extractError(err, 'Failed to create admin'))
      load()
    }
  }

  const handleDelete = async (id: string, email: string) => {
    const question = `Delete admin ${email}? This cannot be undone.`
    const code = currentAdminTotp ? promptTotpCode(question) : undefined
    if (currentAdminTotp ? !code : !confirm(question)) return
    setError(''); setSuccess('')
    try {
      await api.deleteAdmin(id, code)
      setSuccess(`Admin ${email} deleted`)
      load()
    } catch (err: unknown) {
      setError(extractError(err, 'Failed to delete admin'))
      load()
    }
  }

  const handleTotpSetup = async () => {
    setError(''); setSuccess(''); setTotpURI(''); setTotpCode('')
    try {
      const result = await api.totpSetup()
      setTotpURI(result.provisioning_uri)
    } catch (err: unknown) {
      setError(extractError(err, 'Failed to setup TOTP'))
    }
  }

  const handleTotpVerify = async (e: FormEvent) => {
    e.preventDefault()
    setError('')
    try {
      await api.totpVerify(totpCode)
      setSuccess('TOTP enabled successfully')
      setTotpURI('')
      setTotpCode('')
      load()
    } catch (err: unknown) {
      setError(extractError(err, 'Invalid TOTP code'))
    }
  }

  const handleTotpDisable = async () => {
    const code = prompt('Enter your current authenticator code to disable TOTP:')
    if (!code) return
    setError(''); setSuccess('')
    try {
      await api.totpDisable(code)
      setSuccess('TOTP disabled')
      load()
    } catch (err: unknown) {
      setError(extractError(err, 'Invalid code or failed to disable TOTP'))
    }
  }

  return (
    <div>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1.5rem' }}>
        <h2 className="page-title" style={{ margin: 0 }}>Admins</h2>
        <button className="btn" onClick={() => setShowAdd(!showAdd)}>
          {showAdd ? 'Cancel' : 'Add Admin'}
        </button>
      </div>

      {error && <div className="alert alert-error">{error}</div>}
      {success && <div className="alert alert-success">{success}</div>}

      {totpURI && (
        <div className="card">
          <h3 className="mb-1">Setup TOTP</h3>
          <p className="text-muted mb-1">Scan this URI in your authenticator app, then enter the 6-digit code to confirm:</p>
          <p className="mono" style={{ wordBreak: 'break-all', fontSize: '0.85rem' }}>{totpURI}</p>
          <form onSubmit={handleTotpVerify} style={{ marginTop: '1rem' }}>
            <div className="form-group">
              <label>Authenticator Code</label>
              <input type="text" value={totpCode} onChange={e => setTotpCode(e.target.value)}
                placeholder="6-digit code" required maxLength={6} pattern="[0-9]{6}" inputMode="numeric"
                autoComplete="one-time-code" autoFocus />
            </div>
            <button className="btn" type="submit">Verify &amp; Enable</button>
            <button type="button" className="btn btn-sm" style={{ marginLeft: '0.5rem' }}
              onClick={() => { setTotpURI(''); setTotpCode('') }}>Cancel</button>
          </form>
        </div>
      )}

      {editTarget && (
        <div className="card">
          <h3 className="mb-1" style={{ marginTop: 0 }}>Edit admin — {editTarget.email}</h3>
          <p className="text-muted mb-1">Update email, role, or set a new password. Leave the password field blank to keep the current one.</p>
          <form onSubmit={handleEdit}>
            <div className="form-group">
              <label>Email</label>
              <input type="email" value={editForm.email} onChange={e => setEditForm({ ...editForm, email: e.target.value })} required autoFocus />
            </div>
            <div className="form-group">
              <label>Role</label>
              <select value={editForm.role} onChange={e => setEditForm({ ...editForm, role: e.target.value })}>
                <option value="admin">admin</option>
                <option value="super_admin">super_admin</option>
                <option value="domain_admin">domain_admin</option>
              </select>
            </div>
            <div className="form-group">
              <label>New Password <span className="text-muted">(optional)</span></label>
              <PasswordInput
                value={editForm.password}
                onChange={v => setEditForm({ ...editForm, password: v })}
                placeholder="Leave blank to keep current password"
              />
            </div>
            {editForm.password && (
              <div className="form-group">
                <label style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                  <input type="checkbox" checked={editForm.revoke_api_keys} style={{ width: 'auto' }}
                    onChange={e => setEditForm({ ...editForm, revoke_api_keys: e.target.checked })} />
                  Also revoke all API keys of this admin
                </label>
                <small className="text-muted">
                  {editTarget.id === currentAdminId
                    ? 'A new password signs you out everywhere except here.'
                    : 'A new password signs this admin out everywhere.'}
                  {' '}API keys keep working unless you revoke them.
                </small>
              </div>
            )}
            {needsCurrentPassword && (
              <div className="form-group">
                <label htmlFor="current-password">Your current password</label>
                <input id="current-password" type="password" autoComplete="current-password" required
                  value={editForm.current_password} onChange={e => setEditForm({ ...editForm, current_password: e.target.value })} />
                <small className="text-muted">
                  If you don't know it, sign out and use the "Forgot password?" link on the sign-in page.
                </small>
              </div>
            )}
            {currentAdminTotp && (
              <TotpCodeField value={editForm.totp_code} onChange={v => setEditForm({ ...editForm, totp_code: v })} />
            )}
            <button className="btn" type="submit">Save Changes</button>
            <button type="button" className="btn btn-sm" style={{ marginLeft: '0.5rem' }} onClick={closeEdit}>Cancel</button>
          </form>
        </div>
      )}

      {showAdd && (
        <div className="card">
          <form onSubmit={handleAdd}>
            <div className="form-group">
              <label>Email</label>
              <input type="email" value={form.email} onChange={e => setForm({ ...form, email: e.target.value })}
                placeholder="admin@example.com" required autoFocus />
            </div>
            <div className="form-group">
              <label>Password</label>
              <input type="password" value={form.password} onChange={e => setForm({ ...form, password: e.target.value })}
                placeholder="Minimum 8 characters" required />
            </div>
            <div className="form-group">
              <label>Role</label>
              <select value={form.role} onChange={e => setForm({ ...form, role: e.target.value })}>
                <option value="admin">admin</option>
                <option value="super_admin">super_admin</option>
                <option value="domain_admin">domain_admin</option>
              </select>
            </div>
            {currentAdminTotp && (
              <TotpCodeField value={form.totp_code} onChange={v => setForm({ ...form, totp_code: v })} />
            )}
            <button className="btn" type="submit">Create Admin</button>
          </form>
        </div>
      )}

      <div className="card">
        <table>
          <thead>
            <tr><th>Email</th><th>Role</th><th>TOTP</th><th>Last Login</th><th>Created</th><th></th></tr>
          </thead>
          <tbody>
            {admins.map(a => (
              <tr key={a.id}>
                <td><strong>{a.email}</strong></td>
                <td><span className="badge">{a.role}</span></td>
                <td>
                  <span className={`badge ${a.totp_enabled ? 'badge-success' : 'badge-warning'}`}>
                    {a.totp_enabled ? 'enabled' : 'disabled'}
                  </span>
                </td>
                <td className="text-muted">{a.last_login_at ? new Date(a.last_login_at).toLocaleString() : 'never'}</td>
                <td className="text-muted">{new Date(a.created_at).toLocaleDateString()}</td>
                <td>
                  {/* These two always act on the account you are signed in with. */}
                  {a.id === currentAdminId && !a.totp_enabled && (
                    <button className="btn btn-sm" style={{ marginRight: '0.5rem' }} onClick={handleTotpSetup}>Setup TOTP</button>
                  )}
                  {a.id === currentAdminId && a.totp_enabled && (
                    <button className="btn btn-sm btn-danger" style={{ marginRight: '0.5rem' }} onClick={handleTotpDisable}>Disable TOTP</button>
                  )}
                  <button className="btn btn-sm" style={{ marginRight: '0.5rem' }} onClick={() => openEdit(a)}>Edit</button>
                  <button className="btn btn-sm btn-danger" onClick={() => handleDelete(a.id, a.email)}>Delete</button>
                </td>
              </tr>
            ))}
            {admins.length === 0 && <tr><td colSpan={6} className="text-muted">No admin accounts</td></tr>}
          </tbody>
        </table>
      </div>
    </div>
  )
}
