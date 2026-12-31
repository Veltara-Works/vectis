import { useEffect, useState } from 'react'
import { Link } from 'react-router'
import { api } from '../api/client.ts'
import { extractError } from '../lib/errors.ts'

const RETAIN_DAYS = 7

type Settings = Parameters<typeof api.backupUpdateSettings>[0]

// Automatic backups are off on a new server. This asks once: it goes away as soon as
// somebody has decided, here or on the Backups page. Only a super_admin may read the
// settings, so for everybody else nothing is shown.
export default function BackupNotice() {
  const [ask, setAsk] = useState(false)
  const [current, setCurrent] = useState<Settings | null>(null)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')
  const [done, setDone] = useState('')

  useEffect(() => {
    api.backupGetSettings().then(s => {
      setCurrent({ enabled: false, schedule: s.schedule || '0 2 * * *', timezone: s.timezone, retain_days: s.retain_days })
      setAsk(!s.enabled && !s.from_db)
    }).catch(() => {})
  }, [])

  const save = async (enabled: boolean) => {
    setSaving(true); setError('')
    try {
      const daily = {
        enabled: true, schedule: '0 2 * * *', retain_days: RETAIN_DAYS,
        timezone: Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC',
      }
      // A no keeps the other settings as they are.
      const s = await api.backupUpdateSettings(enabled ? daily : current!)
      setAsk(false)
      if (enabled) {
        setDone(s.next_run
          ? `Automatic backups are on. The first one runs on ${new Date(s.next_run).toLocaleString()}.`
          : 'Automatic backups are on.')
      }
    } catch (err: unknown) {
      setError(extractError(err, 'Failed to save the backup settings'))
    } finally {
      setSaving(false)
    }
  }

  if (done) {
    return (
      <div className="alert alert-success" role="status">
        {done} Also keep a copy of <code>/etc/vectis/secrets.yaml</code> away from this server: without it, no backup can
        be restored on a new one.
      </div>
    )
  }
  if (!ask) return null

  return (
    <div className="alert alert-warning" role="status">
      <strong>Automatic backups are off.</strong> Turn them on to back up all mail and settings every day. The backups
      stay on this server for {RETAIN_DAYS} days and need space on its disk. You can change this
      under <Link to="/admin/backups">Backups</Link>.
      {error && <p role="alert" style={{ color: 'var(--danger)', margin: '0.5rem 0 0' }}>{error}</p>}
      <div style={{ display: 'flex', gap: '0.5rem', marginTop: '0.75rem' }}>
        <button className="btn btn-sm" onClick={() => save(true)} disabled={saving}>{saving ? 'Saving...' : 'Turn on daily backups'}</button>
        <button className="btn btn-sm" style={{ background: 'var(--bg-input)' }} onClick={() => save(false)} disabled={saving}>Not now, don't ask again</button>
      </div>
    </div>
  )
}
