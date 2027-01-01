import { useState } from 'react'

// label says what is copied, for screen readers: a page can have many of these.
export default function CopyButton({ text, label }: { text: string; label: string }) {
  const [copied, setCopied] = useState(false)
  const copy = () => navigator.clipboard.writeText(text).then(() => {
    setCopied(true)
    setTimeout(() => setCopied(false), 2000)
  }).catch(() => {})
  return (
    <button type="button" className="btn btn-sm" aria-label={`Copy ${label}`} onClick={copy} style={{ whiteSpace: 'nowrap' }}>
      {copied ? 'Copied!' : 'Copy'}
    </button>
  )
}
