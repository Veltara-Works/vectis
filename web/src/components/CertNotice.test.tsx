import { describe, it, expect } from 'vitest'
import { render, screen } from '@testing-library/react'
import type { CertHealth, Health } from '../api/client'
import CertNotice from './CertNotice'

const cert = (status: CertHealth['status'], days_left?: number): CertHealth => ({ status, subject: 'mail.example.com', days_left })

describe('CertNotice', () => {
  it.each<[string, Health['tls'], string, string]>([
    ['expired beats expiring, and says where', { web: cert('expiring', 9), mail: cert('expired', -2) },
      'The TLS certificate for mail has expired. Browsers and mail apps refuse to connect.', 'alert-error'],
    ['expiring everywhere', { web: cert('expiring', 9), mail: cert('expiring', 9) },
      "This server's TLS certificate expires in 9 days and hasn't been renewed.", 'alert-warning'],
    ['only mail kept the old one', { web: cert('valid', 88), mail: cert('expiring', 1) },
      "The TLS certificate for mail expires in 1 day and hasn't been renewed.", 'alert-warning'],
    ['the last day', { web: cert('expiring'), mail: cert('expiring') },
      "This server's TLS certificate expires in less than a day", 'alert-warning'],
    ['a new server', { web: cert('temporary', 364), mail: cert('temporary', 6) },
      "This server's TLS certificate is only a temporary one.", 'alert-warning'],
    ['one side did not answer', { mail: cert('expired', -1) },
      "This server's TLS certificate has expired.", 'alert-error'],
  ])('%s', (_, tls, text, className) => {
    render(<CertNotice tls={tls} />)
    const notice = screen.getByRole('status')
    expect(notice).toHaveTextContent(text)
    expect(notice).toHaveTextContent('Run sudo vectis tls status on the server for details.')
    expect(notice).toHaveClass(className)
  })

  it.each<[string, Health['tls']]>([
    ['valid certificates', { web: cert('valid', 62), mail: cert('valid', 62) }],
    ['no result yet, or an older server', undefined],
  ])('shows nothing for %s', (_, tls) => {
    const { container } = render(<CertNotice tls={tls} />)
    expect(container).toBeEmptyDOMElement()
  })
})
