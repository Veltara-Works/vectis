import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import DomainsPage from './Domains'

vi.mock('../api/client', () => ({
  api: {
    listDomains: vi.fn(),
    createDomain: vi.fn(),
    updateDomain: vi.fn(),
    deleteDomain: vi.fn(),
    verifyDomain: vi.fn(),
    dnsRecords: vi.fn(),
    generateDKIM: vi.fn(),
    rotateDKIM: vi.fn(),
    activateDKIM: vi.fn(),
    cancelDKIM: vi.fn(),
  },
}))

import { api } from '../api/client'
const mockApi = vi.mocked(api)

beforeEach(() => {
  vi.clearAllMocks()
})

describe('DomainsPage', () => {
  it('renders page title and add button', () => {
    mockApi.listDomains.mockResolvedValue([])
    render(<MemoryRouter><DomainsPage /></MemoryRouter>)
    expect(screen.getByText('Domains')).toBeInTheDocument()
    expect(screen.getByText('Add Domain')).toBeInTheDocument()
  })

  it('lists domains with verification badges', async () => {
    mockApi.listDomains.mockResolvedValue([
      { id: '1', name: 'example.com', active: true, dkim_enabled: true, dkim_selector: 'vectis', dkim_key_path: '/keys/example', verification_status: 'verified', created_at: '2026-01-01', spam_threshold: 5 },
      { id: '2', name: 'test.com', active: false, dkim_enabled: false, dkim_selector: 'vectis', verification_status: 'pending', created_at: '2026-02-01', spam_threshold: 5 },
    ] as never)

    render(<MemoryRouter><DomainsPage /></MemoryRouter>)

    await waitFor(() => {
      expect(screen.getByText('example.com')).toBeInTheDocument()
      expect(screen.getByText('test.com')).toBeInTheDocument()
      expect(screen.getByText('verified')).toBeInTheDocument()
      expect(screen.getByText('pending')).toBeInTheDocument()
    })
  })

  it('replaces a DKIM key in two steps', async () => {
    const record = (id: string, name: string, value: string) => ({ id, type: 'TXT', name, value, required: false })
    const old = record('dkim', '202601._domainkey.example.com', 'p=old')
    const fresh = record('dkim_next', '202701r._domainkey.example.com', 'p=new')
    const answer = (...records: unknown[]) => mockApi.dnsRecords.mockResolvedValue({ domain: 'example.com', server: 'mail.example.com', records } as never)
    mockApi.listDomains.mockResolvedValue([
      { id: '1', name: 'example.com', active: true, dkim_enabled: true, dkim_selector: '202601', dkim_key_path: '/k', created_at: '2026-01-01' },
    ] as never)
    const confirm = vi.spyOn(window, 'confirm').mockReturnValue(true)
    const user = userEvent.setup()
    answer(old)
    render(<MemoryRouter><DomainsPage /></MemoryRouter>)

    await user.click(await screen.findByRole('button', { name: 'DKIM key' }))
    await screen.findByText(/p=old/)
    expect(screen.queryByText(/New key, not in use yet/)).not.toBeInTheDocument()

    mockApi.rotateDKIM.mockResolvedValue({} as never)
    answer(old, fresh)
    await user.click(screen.getByRole('button', { name: 'Replace the key' }))
    await screen.findByText(/p=new/)
    expect(screen.getByText(/p=old/)).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Switch anyway' })).not.toBeInTheDocument()

    mockApi.activateDKIM.mockRejectedValueOnce(Object.assign(new Error("isn't in the DNS yet"), { code: 'DKIM_RECORD_NOT_FOUND' }))
    await user.click(screen.getByRole('button', { name: 'Switch to the new key' }))
    expect(await screen.findByRole('alert')).toHaveTextContent("isn't in the DNS yet")
    expect(mockApi.activateDKIM).toHaveBeenLastCalledWith('1', false)

    mockApi.activateDKIM.mockResolvedValueOnce({ selector: '202701r', old_selector: '202601', old_dns_name: old.name })
    answer({ ...fresh, id: 'dkim' })
    await user.click(await screen.findByRole('button', { name: 'Switch anyway' }))
    expect(await screen.findByText(/signed with the new key/)).toHaveTextContent(old.name)
    expect(mockApi.activateDKIM).toHaveBeenLastCalledWith('1', true)
    expect(screen.queryByText(/p=old/)).not.toBeInTheDocument()
    confirm.mockRestore()
  })

  it('shows empty state when no domains', async () => {
    mockApi.listDomains.mockResolvedValue([])
    render(<MemoryRouter><DomainsPage /></MemoryRouter>)

    await waitFor(() => {
      expect(screen.getByText('No domains yet')).toBeInTheDocument()
    })
  })

  it('toggles add domain form', async () => {
    mockApi.listDomains.mockResolvedValue([])
    render(<MemoryRouter><DomainsPage /></MemoryRouter>)

    const user = userEvent.setup()
    await user.click(screen.getByText('Add Domain'))

    expect(screen.getByPlaceholderText('example.com')).toBeInTheDocument()
    expect(screen.getByText('Create Domain')).toBeInTheDocument()

    await user.click(screen.getByText('Cancel'))
    expect(screen.queryByPlaceholderText('example.com')).not.toBeInTheDocument()
  })

  it('creates domain and shows DKIM info', async () => {
    mockApi.listDomains
      .mockResolvedValueOnce([])
      .mockResolvedValue([{ id: '1', name: 'new.com', active: true, dkim_enabled: true, dkim_selector: 'vectis', dkim_key_path: '/keys/new', verification_status: 'pending', created_at: '2026-01-01', spam_threshold: 5 }] as never)
    mockApi.createDomain.mockResolvedValue({
      domain: { id: '1', name: 'new.com' },
      dkim: { dns_name: 'vectis._domainkey.new.com', dns_value: 'v=DKIM1; k=rsa; p=MIIBIjAN...' },
    })

    render(<MemoryRouter><DomainsPage /></MemoryRouter>)
    const user = userEvent.setup()

    await user.click(screen.getByText('Add Domain'))
    await user.type(screen.getByPlaceholderText('example.com'), 'new.com')
    await user.click(screen.getByText('Create Domain'))

    await waitFor(() => {
      expect(screen.getByText('Domain new.com created')).toBeInTheDocument()
      expect(screen.getByText('DKIM DNS Record')).toBeInTheDocument()
    })
  })

  it('shows error on create failure', async () => {
    mockApi.listDomains.mockResolvedValue([])
    mockApi.createDomain.mockRejectedValue(new Error('Domain already exists'))

    render(<MemoryRouter><DomainsPage /></MemoryRouter>)
    const user = userEvent.setup()

    await user.click(screen.getByText('Add Domain'))
    await user.type(screen.getByPlaceholderText('example.com'), 'dup.com')
    await user.click(screen.getByText('Create Domain'))

    await waitFor(() => {
      expect(screen.getByText('Domain already exists')).toBeInTheDocument()
    })
  })

  it('verifies domain and shows success', async () => {
    mockApi.listDomains
      .mockResolvedValueOnce([{ id: '1', name: 'test.com', active: true, dkim_enabled: true, dkim_selector: 'vectis', verification_status: 'pending', created_at: '2026-01-01', spam_threshold: 5 }] as never)
      .mockResolvedValue([{ id: '1', name: 'test.com', active: true, dkim_enabled: true, dkim_selector: 'vectis', verification_status: 'verified', created_at: '2026-01-01', spam_threshold: 5 }] as never)
    mockApi.verifyDomain.mockResolvedValue({
      domain: 'test.com', verification_status: 'verified', verification_token: 'tok123',
      txt_record_name: 'test.com', txt_record_value: 'tok123', found: true,
    })

    render(<MemoryRouter><DomainsPage /></MemoryRouter>)

    await waitFor(() => expect(screen.getByText('Verify')).toBeInTheDocument())

    const user = userEvent.setup()
    await user.click(screen.getByText('Verify'))

    await waitFor(() => {
      expect(screen.getByText('Domain test.com verified successfully')).toBeInTheDocument()
    })
  })

  it('shows TXT record hint when verification fails', async () => {
    mockApi.listDomains.mockResolvedValue([{ id: '1', name: 'test.com', active: true, dkim_enabled: true, dkim_selector: 'vectis', verification_status: 'pending', created_at: '2026-01-01', spam_threshold: 5 }] as never)
    mockApi.verifyDomain.mockResolvedValue({
      domain: 'test.com', verification_status: 'pending', verification_token: 'tok123',
      txt_record_name: '_vectis.test.com', txt_record_value: 'vectis-verify=tok123', found: false,
    })

    render(<MemoryRouter><DomainsPage /></MemoryRouter>)

    await waitFor(() => expect(screen.getByText('Verify')).toBeInTheDocument())

    const user = userEvent.setup()
    await user.click(screen.getByText('Verify'))

    await waitFor(() => {
      expect(screen.getByText('Domain Verification (optional)')).toBeInTheDocument()
      expect(screen.getByText('_vectis.test.com')).toBeInTheDocument()
    })
  })

  it('links every domain to its DMARC rejections without Pro (#265)', async () => {
    mockApi.listDomains.mockResolvedValue([
      { id: '7', name: 'free.example', active: true, dkim_enabled: true, dkim_selector: 'vectis', verification_status: 'verified', created_at: '2026-01-01' },
    ] as never)
    render(<MemoryRouter><DomainsPage /></MemoryRouter>)
    const link = await screen.findByRole('link', { name: 'DMARC rejections' })
    expect(link).toHaveAttribute('href', '/admin/domains/7/spam-lists')
    expect(screen.queryByText('Edit spam')).not.toBeInTheDocument()
  })

  describe('per-domain spam overrides (Pro)', () => {
    const pro = ['advanced_spam']
    // Pro rows link to the spam-lists page, so they need a router.
    const renderPro = () => render(<MemoryRouter><DomainsPage features={pro} /></MemoryRouter>)
    const domain = (over: Record<string, unknown>) => ({
      id: '1', name: 'test.com', active: true, dkim_enabled: true, dkim_selector: 'vectis',
      verification_status: 'verified', created_at: '2026-01-01', ...over,
    })

    it('links to the spam lists page', async () => {
      mockApi.listDomains.mockResolvedValue([domain({})] as never)
      renderPro()
      expect(await screen.findByRole('link', { name: 'Spam lists' })).toHaveAttribute('href', '/admin/domains/1/spam-lists')
    })

    it('shows unset overrides as the system default', async () => {
      mockApi.listDomains.mockResolvedValue([domain({ reject_threshold: 12 })] as never)
      renderPro()
      await waitFor(() => expect(screen.getByText('12.0')).toBeInTheDocument())
      expect(screen.getByText('Spam')).toBeInTheDocument()
      expect(screen.getAllByText('default')).toHaveLength(2) // spam threshold + greylisting
    })

    it('saves a spam threshold without pinning the other overrides', async () => {
      mockApi.listDomains.mockResolvedValue([domain({})] as never)
      mockApi.updateDomain.mockResolvedValue({ id: '1', name: 'test.com' } as never)
      renderPro()
      const user = userEvent.setup()
      await user.click(await screen.findByText('Edit spam'))
      await user.type(screen.getByLabelText('Spam threshold for test.com'), '5.5')
      await user.click(screen.getByText('Save'))
      await waitFor(() => expect(mockApi.updateDomain).toHaveBeenCalledWith('1', {
        spam_threshold: 5.5, reject_threshold: null, greylist_enabled: null,
      }))
    })

    it('clears an override back to the default with an empty field', async () => {
      mockApi.listDomains.mockResolvedValue([domain({ spam_threshold: 4, greylist_enabled: false })] as never)
      mockApi.updateDomain.mockResolvedValue({ id: '1', name: 'test.com' } as never)
      renderPro()
      const user = userEvent.setup()
      await user.click(await screen.findByText('Edit spam'))
      await user.clear(screen.getByLabelText('Spam threshold for test.com'))
      await user.click(screen.getByText('Save'))
      await waitFor(() => expect(mockApi.updateDomain).toHaveBeenCalledWith('1', {
        spam_threshold: null, reject_threshold: null, greylist_enabled: false,
      }))
    })

    it('shows a domain\'s strip headers, or none', async () => {
      // DKIM configured on both, so the DKIM column doesn't also read "none".
      mockApi.listDomains.mockResolvedValue([
        domain({ dkim_key_path: '/k', strip_submission_headers: ['X-Mailer', 'User-Agent'] }),
        domain({ id: '2', name: 'other.com', dkim_key_path: '/k' }),
      ] as never)
      renderPro()
      expect(await screen.findByText('X-Mailer, User-Agent')).toBeInTheDocument()
      expect(screen.getByText('none')).toBeInTheDocument()
    })

    it('saves strip headers as a list', async () => {
      mockApi.listDomains.mockResolvedValue([domain({})] as never)
      mockApi.updateDomain.mockResolvedValue({ id: '1', name: 'test.com' } as never)
      renderPro()
      const user = userEvent.setup()
      await user.click(await screen.findByText('Edit spam'))
      await user.type(screen.getByLabelText('Strip headers for test.com'), 'X-Mailer, User-Agent')
      await user.click(screen.getByText('Save'))
      await waitFor(() => expect(mockApi.updateDomain).toHaveBeenCalledWith('1', {
        spam_threshold: null, reject_threshold: null, greylist_enabled: null,
        strip_submission_headers: ['X-Mailer', 'User-Agent'],
      }))
    })

    it('clears strip headers with an empty field', async () => {
      mockApi.listDomains.mockResolvedValue([domain({ strip_submission_headers: ['X-Mailer'] })] as never)
      mockApi.updateDomain.mockResolvedValue({ id: '1', name: 'test.com' } as never)
      renderPro()
      const user = userEvent.setup()
      await user.click(await screen.findByText('Edit spam'))
      await user.clear(screen.getByLabelText('Strip headers for test.com'))
      await user.click(screen.getByText('Save'))
      await waitFor(() => expect(mockApi.updateDomain).toHaveBeenCalledWith('1', {
        spam_threshold: null, reject_threshold: null, greylist_enabled: null,
        strip_submission_headers: [],
      }))
    })

    it('hides the spam columns without the Pro feature', async () => {
      mockApi.listDomains.mockResolvedValue([domain({ spam_threshold: 4 })] as never)
      render(<MemoryRouter><DomainsPage /></MemoryRouter>)
      await waitFor(() => expect(screen.getByText('test.com')).toBeInTheDocument())
      expect(screen.queryByText('Spam')).not.toBeInTheDocument()
      expect(screen.queryByText('Edit spam')).not.toBeInTheDocument()
    })
  })
})
