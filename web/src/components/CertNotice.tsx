import type { CertHealth, Health } from '../api/client.ts'

const worstFirst: CertHealth['status'][] = ['expired', 'temporary', 'expiring']

// Shown on the dashboard while the certificate that web or mail presents has
// expired, is running out, or is only a temporary one (#430).
export default function CertNotice({ tls }: { tls: Health['tls'] }) {
  const certs = [{ name: 'web', cert: tls?.web }, { name: 'mail', cert: tls?.mail }]
    .filter((c): c is { name: string; cert: CertHealth } => c.cert !== undefined)
  const status = worstFirst.find(s => certs.some(c => c.cert.status === s))
  if (!status) return null

  const affected = certs.filter(c => c.cert.status === status)
  const what = affected.length === certs.length ? "This server's TLS certificate" : `The TLS certificate for ${affected[0].name}`
  const days = Math.min(...affected.map(c => c.cert.days_left ?? 0))
  const left = days < 1 ? 'less than a day' : days === 1 ? '1 day' : `${days} days`

  return (
    <div className={`alert ${status === 'expired' ? 'alert-error' : 'alert-warning'}`} role="status">
      {status === 'expired' && <><strong>{what} has expired.</strong> Browsers and mail apps refuse to connect.</>}
      {status === 'expiring' && <><strong>{what} expires in {left}</strong> and hasn't been renewed.</>}
      {status === 'temporary' && (
        <><strong>{what} is only a temporary one.</strong> Browsers and mail apps warn about it until the real one
          arrives, which takes a few minutes on a new server.</>
      )}{' '}
      Run <code>sudo vectis tls status</code> on the server for details.
    </div>
  )
}
