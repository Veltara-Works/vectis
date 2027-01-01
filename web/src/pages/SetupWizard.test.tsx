import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render as renderPlain, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import SetupWizard from './SetupWizard'

vi.mock('../api/client', () => ({
  api: {
    listDomains: vi.fn(),
    listMailboxes: vi.fn(),
    createDomain: vi.fn(),
    dnsRecords: vi.fn(),
    backupGetSettings: vi.fn(),
    verifyDomain: vi.fn(),
    createMailbox: vi.fn(),
    deliverability: vi.fn(),
  },
}))

import { api } from '../api/client'
const mockApi = vi.mocked(api)

const render = (ui: React.ReactElement) => renderPlain(<MemoryRouter>{ui}</MemoryRouter>)

const dns: Awaited<ReturnType<typeof api.dnsRecords>> = {
  domain: 'test.com', server: 'box7.example.net',
  records: [
    { id: 'mx', type: 'MX', name: 'test.com', value: 'box7.example.net', priority: 10, required: true },
    { id: 'spf', type: 'TXT', name: 'test.com', value: 'v=spf1 mx a -all', required: true },
    { id: 'dkim', type: 'TXT', name: 'vectis._domainkey.test.com', value: 'v=DKIM1; k=rsa; p=abc', required: true, host: 'vectis._domainkey', zone: 'test.com' },
    { id: 'dmarc', type: 'TXT', name: '_dmarc.test.com', value: 'v=DMARC1; p=quarantine; rua=mailto:dmarc@test.com; fo=1', required: false },
    { id: 'verification', type: 'TXT', name: 'test.com', value: 'tok123', required: false },
    { id: 'server_spf', type: 'TXT', name: 'box7.example.net', value: 'v=spf1 a -all', required: false },
  ],
}

beforeEach(() => {
  vi.clearAllMocks()
  mockApi.dnsRecords.mockResolvedValue(dns)
  mockApi.backupGetSettings.mockResolvedValue({ enabled: false, schedule: '0 2 * * *', timezone: '', retain_days: 30, from_db: false })
})

describe('SetupWizard', () => {
  it('renders wizard title', async () => {
    mockApi.listDomains.mockResolvedValue([])

    render(<SetupWizard />)

    await waitFor(() => {
      expect(screen.getByText('Setup Wizard')).toBeInTheDocument()
    })
  })

  it('starts at step 1 when no domains exist', async () => {
    mockApi.listDomains.mockResolvedValue([])

    render(<SetupWizard />)

    await waitFor(() => {
      expect(screen.getByText('Add Your Domain')).toBeInTheDocument()
      expect(screen.getByPlaceholderText('example.com')).toBeInTheDocument()
    })
  })

  it('creates domain and advances to step 2', async () => {
    mockApi.listDomains
      .mockResolvedValueOnce([])
      .mockResolvedValue([{ id: '1', name: 'test.com', active: true, dkim_enabled: true, dkim_selector: 'vectis', verification_status: 'pending', verification_token: 'tok123', created_at: '2026-01-01', spam_threshold: 5 }] as never)
    mockApi.createDomain.mockResolvedValue({
      domain: { id: '1', name: 'test.com' },
      dkim: { dns_name: 'vectis._domainkey.test.com', dns_value: 'v=DKIM1; k=rsa; p=...' },
    })

    render(<SetupWizard />)

    await waitFor(() => expect(screen.getByPlaceholderText('example.com')).toBeInTheDocument())

    const user = userEvent.setup()
    await user.type(screen.getByPlaceholderText('example.com'), 'test.com')
    await user.click(screen.getByText('Create Domain'))

    await waitFor(() => {
      expect(screen.getByText('Configure DNS Records')).toBeInTheDocument()
      expect(screen.getByText('MX Record')).toBeInTheDocument()
      expect(screen.getByText('SPF Record')).toBeInTheDocument()
    })
    // The records are the server's, the same as on the Deliverability page.
    for (const r of dns.records) expect(screen.getAllByText(r.value)[0]).toBeInTheDocument()
    expect(screen.queryByText('mail.test.com')).not.toBeInTheDocument()
    // Step 3 says that verifying can wait, so this record isn't called required.
    expect(screen.getAllByText('required')).toHaveLength(3)
    expect(screen.getByText('optional').parentElement).toHaveTextContent('Verification')
    // The short name where the server knows it, otherwise the full one.
    const copied = vi.spyOn(navigator.clipboard, 'writeText')
    await user.click(screen.getByRole('button', { name: 'Copy name of the DKIM Record' }))
    expect(copied).toHaveBeenLastCalledWith('vectis._domainkey')
    await user.click(screen.getByRole('button', { name: 'Copy name of the DMARC Record' }))
    expect(copied).toHaveBeenLastCalledWith('_dmarc.test.com')
    // The server's own hostname needs SPF too, for system emails (#377).
    expect(screen.getByText('Server SPF Record')).toBeInTheDocument()
  })

  it('says so when the records cannot be loaded, and tries again', async () => {
    mockApi.listDomains.mockResolvedValue([
      { id: '1', name: 'test.com', active: true, dkim_enabled: true, dkim_selector: 'vectis', verification_status: 'pending', created_at: '2026-01-01', spam_threshold: 5 },
    ] as never)
    mockApi.dnsRecords.mockRejectedValueOnce(new Error('down'))
    render(<SetupWizard />)
    const user = userEvent.setup()
    await user.click(await screen.findByText('Back to DNS Records'))
    await user.click(screen.getByRole('button', { name: 'Try again' }))
    expect(await screen.findByText('MX Record')).toBeInTheDocument()
    expect(screen.queryByText(/could not be loaded/)).not.toBeInTheDocument()
  })

  it('resumes at step 3 when domain exists but is unverified', async () => {
    mockApi.listDomains.mockResolvedValue([
      { id: '1', name: 'test.com', active: true, dkim_enabled: true, dkim_selector: 'vectis', verification_status: 'pending', verification_token: 'tok123', created_at: '2026-01-01', spam_threshold: 5 },
    ] as never)

    render(<SetupWizard />)

    await waitFor(() => {
      expect(screen.getByText('Verify Domain Ownership')).toBeInTheDocument()
      expect(screen.getByText('Verify Now')).toBeInTheDocument()
    })
    // The record is there before the first try, and mail doesn't wait for it.
    expect(screen.getByText('tok123')).toBeInTheDocument()
    await userEvent.setup().click(screen.getByText('Continue without verifying'))
    expect(screen.getByText('Create Your First Mailbox')).toBeInTheDocument()
  })

  it('resumes at step 5 for an unverified domain with a mailbox', async () => {
    mockApi.listDomains.mockResolvedValue([
      { id: '1', name: 'test.com', active: true, dkim_enabled: true, dkim_selector: 'vectis', verification_status: 'pending', created_at: '2026-01-01' },
    ] as never)
    mockApi.listMailboxes.mockResolvedValue([
      { id: 'mb1', domain_id: '1', local_part: 'admin', quota_mb: 1024, active: true, created_at: '2026-01-01' },
    ] as never)
    mockApi.deliverability.mockResolvedValue({ domain: 'test.com', checks: [] })
    render(<SetupWizard />)
    expect(await screen.findByText('Deliverability Review')).toBeInTheDocument()
  })

  it('resumes at step 4 when domain is verified but no mailbox', async () => {
    mockApi.listDomains.mockResolvedValue([
      { id: '1', name: 'test.com', active: true, dkim_enabled: true, dkim_selector: 'vectis', verification_status: 'verified', created_at: '2026-01-01', spam_threshold: 5 },
    ] as never)
    mockApi.listMailboxes.mockResolvedValue([])

    render(<SetupWizard />)

    await waitFor(() => {
      expect(screen.getByText('Create Your First Mailbox')).toBeInTheDocument()
    })
  })

  it('resumes at step 5 when domain verified and mailbox exists', async () => {
    mockApi.listDomains.mockResolvedValue([
      { id: '1', name: 'test.com', active: true, dkim_enabled: true, dkim_selector: 'vectis', verification_status: 'verified', created_at: '2026-01-01', spam_threshold: 5 },
    ] as never)
    mockApi.listMailboxes.mockResolvedValue([
      { id: 'mb1', domain_id: '1', local_part: 'admin', quota_mb: 1024, active: true, created_at: '2026-01-01' },
    ] as never)
    mockApi.deliverability.mockResolvedValue({ domain: 'test.com', checks: [
      { name: 'mx', status: 'pass', value: 'mail.test.com' },
      { name: 'spf', status: 'pass', value: 'v=spf1 mx a ~all' },
    ] })

    render(<SetupWizard />)

    await waitFor(() => {
      expect(screen.getByText('Deliverability Review')).toBeInTheDocument()
      expect(screen.getByText('2/2 checks passed')).toBeInTheDocument()
    })
  })

  it('shows setup complete when all checks pass', async () => {
    mockApi.listDomains.mockResolvedValue([
      { id: '1', name: 'test.com', active: true, dkim_enabled: true, dkim_selector: 'vectis', verification_status: 'verified', created_at: '2026-01-01', spam_threshold: 5 },
    ] as never)
    mockApi.listMailboxes.mockResolvedValue([
      { id: 'mb1', domain_id: '1', local_part: 'admin', quota_mb: 1024, active: true, created_at: '2026-01-01' },
    ] as never)
    mockApi.deliverability.mockResolvedValue({ domain: 'test.com', checks: [
      { name: 'mx', status: 'pass' },
      { name: 'spf', status: 'pass' },
      { name: 'dkim', status: 'pass' },
      { name: 'dmarc', status: 'pass' },
    ] })

    render(<SetupWizard webmailURL="https://box7.example.net/webmail/" />)

    await waitFor(() => {
      expect(screen.getByRole('link', { name: /webmail/ })).toHaveAttribute('href', 'https://box7.example.net/webmail/')
      expect(screen.getByRole('button', { name: 'Turn on daily backups' })).toBeInTheDocument()
      expect(screen.getByText('Setup Complete!')).toBeInTheDocument()
      expect(screen.getByText('4/4 checks passed')).toBeInTheDocument()
    })
  })

  it('shows error on domain creation failure', async () => {
    mockApi.listDomains.mockResolvedValue([])
    mockApi.createDomain.mockRejectedValue(new Error('Invalid domain name'))

    render(<SetupWizard />)

    await waitFor(() => expect(screen.getByPlaceholderText('example.com')).toBeInTheDocument())

    const user = userEvent.setup()
    await user.type(screen.getByPlaceholderText('example.com'), 'bad')
    await user.click(screen.getByText('Create Domain'))

    await waitFor(() => {
      expect(screen.getByText('Invalid domain name')).toBeInTheDocument()
    })
  })
})
