// The address of a new mailbox can still have mail, filter rules, and webmail contacts
// and settings from an earlier one. The server then refuses until somebody decides. It
// also refuses while the webmail doesn't answer, because then it can't know.
export interface OldMail { address: string; unavailable: boolean }

export const oldMailOf = (err: unknown, address: string): OldMail | null => {
  const code = (err as { code?: string } | null)?.code
  return code === 'OLD_MAIL_EXISTS' || code === 'WEBMAIL_UNAVAILABLE' ? { address, unavailable: code === 'WEBMAIL_UNAVAILABLE' } : null
}

export default function OldMailChoice({ oldMail, onChoose, onCancel }: {
  oldMail: OldMail; onChoose: (existing?: 'keep' | 'delete') => void; onCancel: () => void
}) {
  return (
    <div className="alert alert-warning" role="alert">
      {oldMail.unavailable ? <>
        <strong>The webmail doesn't answer at the moment, so the mailbox isn't created yet.</strong>{' '}
        It may still have contacts and settings from an earlier mailbox {oldMail.address}, and only the same person should get them.
        After an update or a restart it can take a minute or two.
      </> : <>
        <strong>There is still data from an earlier mailbox {oldMail.address}: mail, filter rules, or webmail contacts and settings.</strong>{' '}
        If the address goes to somebody else, delete it. Otherwise they get all of it, and forwarding rules stay active.
      </>}
      <div style={{ display: 'flex', flexWrap: 'wrap', gap: '0.5rem', marginTop: '0.75rem' }}>
        {oldMail.unavailable
          ? <button type="button" className="btn btn-sm btn-primary" onClick={() => onChoose()}>Try again</button>
          : <button type="button" className="btn btn-sm btn-danger" onClick={() => onChoose('delete')}>Delete it and create the mailbox</button>}
        <button type="button" className="btn btn-sm" onClick={() => onChoose('keep')}>Same person: keep it</button>
        <button type="button" className="btn btn-sm" style={{ background: 'var(--bg-input)' }} onClick={onCancel}>Cancel</button>
      </div>
    </div>
  )
}
