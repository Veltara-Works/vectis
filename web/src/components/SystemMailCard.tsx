import { useEffect, useState } from 'react'
import { api, ApiError, type SystemMailCheck } from '../api/client.ts'
import { extractError } from '../lib/errors.ts'

const badge = { pass: 'badge-success', warn: 'badge-warning', fail: 'badge-danger' }

// SystemMailCard shows whether the server's own emails (password resets,
// backup and certificate alerts) would be accepted by other mail providers.
// Hidden for admins without access (403).
export default function SystemMailCard() {
  const [data, setData] = useState<SystemMailCheck | null>(null)
  const [hidden, setHidden] = useState(false)
  const [error, setError] = useState('')
  const [checking, setChecking] = useState(true)

  const load = () =>
    api.systemMailCheck()
      .then(d => { setData(d); setError('') })
      .catch((err: unknown) => {
        if (err instanceof ApiError && err.status === 403) { setHidden(true); return }
        setData(null) // don't leave an old result next to the error
        setError(extractError(err, 'Could not check system emails'))
      })
      .finally(() => setChecking(false))

  useEffect(() => { load() }, [])

  if (hidden) return null

  return (
    <div className="card">
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.75rem' }}>
        <h3 style={{ margin: 0 }}>System emails</h3>
        <button className="btn btn-secondary" onClick={() => { setChecking(true); load() }} disabled={checking}>
          {checking ? 'Checking...' : 'Check again'}
        </button>
      </div>
      {error && <div className="alert alert-error">{error}</div>}
      {data && (
        <>
          <p style={{ marginBottom: '0.5rem' }}>
            <strong className="mono" style={{ wordBreak: 'break-all' }}>{data.from}</strong>{' '}
            <span className={`badge ${badge[data.status]}`}>{data.status}</span>
          </p>
          <p className="text-muted" style={{ margin: 0 }}>{data.detail}</p>
          {data.record_value && (
            <table style={{ marginTop: '0.75rem' }}>
              <tbody>
                <tr><td className="text-muted" style={{ width: '80px' }}>Type</td><td className="mono">TXT</td></tr>
                <tr><td className="text-muted">Name</td><td className="mono" style={{ wordBreak: 'break-all' }}>{data.record_name}</td></tr>
                <tr><td className="text-muted">Value</td><td className="mono" style={{ wordBreak: 'break-all' }}>{data.record_value}</td></tr>
              </tbody>
            </table>
          )}
        </>
      )}
    </div>
  )
}
