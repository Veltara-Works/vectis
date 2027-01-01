// The address of a new mailbox can still have mail, filter rules, and webmail contacts
// and settings from an earlier one. The server then refuses with this code until somebody decides.
export const isOldMail = (err: unknown): boolean => (err as { code?: string } | null)?.code === 'OLD_MAIL_EXISTS'

export default function OldMailChoice({ address, onChoose, onCancel }: {
  address: string; onChoose: (existing: 'keep' | 'delete') => void; onCancel: () => void
}) {
  return (
    <div className="alert alert-warning" role="alert">
      <strong>There is still data from an earlier mailbox {address}: mail, filter rules, or webmail contacts and settings.</strong>{' '}
      If the address goes to somebody else, delete it. Otherwise they get all of it, and forwarding rules stay active.
      <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.5rem', marginTop: '0.75rem' }}>
        <button type="button" className="btn btn-sm btn-danger" onClick={() => onChoose('delete')}>Delete it and create the mailbox</button>
        <button type="button" className="btn btn-sm" onClick={() => onChoose('keep')}>Same person: keep it</button>
        <button type="button" className="btn btn-sm" style={{ background: 'var(--bg-input)' }} onClick={onCancel}>Cancel</button>
      </div>
    </div>
  )
}
