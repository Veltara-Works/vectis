import { useState, useEffect } from 'react'
import { api, type DNSRecord } from '../api/client.ts'
import { extractError } from '../lib/errors.ts'
import CopyButton from './CopyButton.tsx'

function Record({ record, what }: { record: DNSRecord; what: string }) {
  return (
    <>
      {([['Name', record.name], ['Value', record.value]] as const).map(([part, text]) => (
        <div key={part} style={{ display: 'flex', alignItems: 'flex-start', gap: '0.5rem', marginTop: '0.5rem' }}>
          <span className="mono" style={{ flex: 1, minWidth: 0, wordBreak: 'break-all' }}><strong>{part}:</strong> {text}</span>
          <CopyButton text={text} label={`${part.toLowerCase()} of the ${what}`} />
        </div>
      ))}
    </>
  )
}

// Shows a domain's DKIM record and replaces its key in two steps: publish the new
// record first, then switch. Mail stays signed with the old key in between.
export default function DkimPanel({ domain, onChanged, onClose }: {
  domain: { id: string; name: string }; onChanged: () => void; onClose: () => void
}) {
  const [records, setRecords] = useState<DNSRecord[] | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [notThere, setNotThere] = useState(false)
  const [oldName, setOldName] = useState('')

  const load = () => api.dnsRecords(domain.id).then(r => setRecords(r.records))
  useEffect(() => {
    load().catch(err => setError(extractError(err, 'Failed to load the DKIM record')))
  }, [domain.id])

  const run = async (action: () => Promise<unknown>, failed: string) => {
    setBusy(true); setError(''); setNotThere(false)
    try {
      await action()
    } catch (err: unknown) {
      setError(extractError(err, failed))
      setNotThere((err as { code?: string } | null)?.code === 'DKIM_RECORD_NOT_FOUND')
    }
    // Also after an error: the change may be saved all the same.
    await load().catch(() => {})
    onChanged()
    setBusy(false)
  }
  const activate = (force: boolean) => run(async () => {
    setOldName((await api.activateDKIM(domain.id, force)).old_dns_name)
  }, 'Failed to switch to the new key')

  const current = records?.find(r => r.id === 'dkim')
  const next = records?.find(r => r.id === 'dkim_next')

  return (
    <div className="card">
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        <h3 style={{ margin: 0 }}>DKIM key of {domain.name}</h3>
        <button className="btn btn-sm" onClick={onClose}>Close</button>
      </div>
      {error && <div className="alert alert-error" role="alert" style={{ marginTop: '1rem' }}>{error}</div>}
      {oldName && !next && (
        <div className="alert alert-success" style={{ marginTop: '1rem' }}>
          Mail is now signed with the new key. Keep the old record <span className="mono">{oldName}</span> for about a week, because
          mail signed with the old key may still be on its way. Then you can delete it.
        </div>
      )}

      {records && !current && !next && (
        <>
          <p className="text-muted">This domain has no DKIM key that can be read, so its mail isn't signed.</p>
          <button className="btn" disabled={busy} onClick={() => run(() => api.generateDKIM(domain.id), 'Failed to create the key')}>Create a key</button>
        </>
      )}
      {current && (
        <>
          <p className="text-muted" style={{ marginBottom: 0 }}>Mail is signed with this key. Its TXT record has to stay in your DNS:</p>
          <Record record={current} what="current record" />
        </>
      )}
      {current && !next && (
        <>
          <p className="text-muted">Replacing the key takes two steps, so that no mail is sent with a signature nobody can check.</p>
          <button className="btn" disabled={busy} onClick={() => { setOldName(''); run(() => api.rotateDKIM(domain.id), 'Failed to create the new key') }}>
            Replace the key
          </button>
        </>
      )}
      {next && (
        <>
          <h4 style={{ marginBottom: '0.25rem' }}>New key, not in use yet</h4>
          <p className="text-muted" style={{ marginBottom: 0 }}>1. Add this TXT record to your DNS. Leave the old one in place:</p>
          <Record record={next} what="new record" />
          <p className="text-muted">2. Then switch. Vectis looks for the new record first. It can take some hours to appear.</p>
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.5rem' }}>
            <button className="btn" disabled={busy} onClick={() => activate(false)}>{busy ? 'Checking...' : 'Switch to the new key'}</button>
            {notThere && (
              <button className="btn btn-danger" disabled={busy} onClick={() => {
                if (confirm('Switch without the record? Until it is in the DNS, receivers can\'t check the signature, and mail may go to spam or be rejected.')) activate(true)
              }}>Switch anyway</button>
            )}
            <button className="btn" style={{ background: 'var(--bg-input)' }} disabled={busy}
              onClick={() => run(() => api.cancelDKIM(domain.id), 'Failed to cancel')}>Keep the old key</button>
          </div>
        </>
      )}
    </div>
  )
}
