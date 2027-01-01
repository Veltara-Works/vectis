import type { DNSRecord } from '../api/client.ts'
import CopyButton from './CopyButton.tsx'

// One DNS record, ready to copy. Most DNS providers add the domain to the name
// themselves, so the short name comes first where the server knows it.
export default function DnsRecordTable({ record, what }: {
  record: Pick<DNSRecord, 'type' | 'name' | 'value' | 'priority' | 'host' | 'zone'>; what: string
}) {
  const row = (title: string, text: string, label: string, note?: React.ReactNode) => (
    <tr>
      <td className="text-muted" style={{ width: '80px', verticalAlign: 'top' }}>{title}</td>
      <td>
        <div style={{ display: 'flex', alignItems: 'flex-start', gap: '0.5rem' }}>
          <span className="mono" style={{ flex: 1, minWidth: 0, wordBreak: 'break-all' }}>{text}</span>
          <CopyButton text={text} label={`${label} of the ${what}`} />
        </div>
        {note && <div className="text-muted" style={{ fontSize: '0.85rem', wordBreak: 'break-all' }}>{note}</div>}
      </td>
    </tr>
  )
  return (
    <table style={{ marginTop: '0.5rem' }}>
      <tbody>
        <tr><td className="text-muted" style={{ width: '80px' }}>Type</td><td className="mono">{record.type}</td></tr>
        {record.host && record.zone
          ? row('Name', record.host, 'name', <>In the DNS of {record.zone}. The full name is <span className="mono">{record.name}</span></>)
          : row('Name', record.name, 'name')}
        {row('Value', record.value, 'value')}
        {record.priority !== undefined && <tr><td className="text-muted">Priority</td><td className="mono">{record.priority}</td></tr>}
      </tbody>
    </table>
  )
}
