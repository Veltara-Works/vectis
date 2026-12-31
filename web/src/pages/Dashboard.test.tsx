import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import DashboardPage from './Dashboard'

vi.mock('../api/client', async () => ({
  ApiError: (await vi.importActual<typeof import('../api/client')>('../api/client')).ApiError,
  api: {
    health: vi.fn(),
    listDomains: vi.fn(),
    listMailboxes: vi.fn(),
    applyConfig: vi.fn(),
    orchestratorStatus: vi.fn(),
    verifyStatus: vi.fn(),
    updateStatus: vi.fn(),
    backupGetSettings: vi.fn(),
  },
}))

import { api, ApiError } from '../api/client'
const mockApi = vi.mocked(api)

const renderWithRouter = (ui: React.ReactElement) =>
  render(<MemoryRouter>{ui}</MemoryRouter>)

beforeEach(() => {
  vi.clearAllMocks()
  mockApi.listMailboxes.mockResolvedValue([])
  // Dashboard polls orchestrator status on mount + every 5s to surface the
  // rc36+ self-replace countdown banner. Tests aren't exercising that path,
  // so a plain idle response is fine — but the mock must exist or mount fails.
  mockApi.orchestratorStatus.mockResolvedValue({ state: 'idle' })
  // Non-super-admins get a 403 from /system/verify; that's the default here.
  mockApi.verifyStatus.mockRejectedValue(new ApiError('FORBIDDEN', 'forbidden', 403))
  // Same for the update check (super_admin only).
  mockApi.updateStatus.mockRejectedValue(new ApiError('FORBIDDEN', 'forbidden', 403))
  mockApi.backupGetSettings.mockRejectedValue(new ApiError('FORBIDDEN', 'forbidden', 403))
})

describe('DashboardPage', () => {
  it('asks for the mail-service probes and shows their results, with the reason on a failure (#264)', async () => {
    mockApi.health.mockResolvedValue({
      status: 'healthy',
      services: {
        postgres: { status: 'healthy', response_ms: 1 },
        postfix: { status: 'unhealthy', response_ms: 1000, error: 'no greeting: i/o timeout' },
        dovecot: { status: 'healthy', response_ms: 2 },
      },
    })
    mockApi.listDomains.mockResolvedValue([])
    renderWithRouter(<DashboardPage />)
    await waitFor(() => expect(screen.getByText('postfix')).toBeInTheDocument())
    expect(mockApi.health).toHaveBeenCalledWith(true)
    expect(screen.getByText('unhealthy')).toHaveAttribute('title', 'no greeting: i/o timeout')
    // Services the api reported aren't also shown as "unchecked"; ones it didn't are.
    expect(screen.getAllByText('unchecked')).toHaveLength(2) // rspamd, traefik
  })

  it('warns about the certificate the health check reports (#430)', async () => {
    mockApi.health.mockResolvedValue({
      status: 'healthy', services: {},
      tls: { web: { status: 'expiring', days_left: 9 }, mail: { status: 'expiring', days_left: 9 } },
    })
    mockApi.listDomains.mockResolvedValue([])
    renderWithRouter(<DashboardPage />)
    expect(await screen.findByText(/TLS certificate expires in 9 days/)).toBeInTheDocument()
  })

  it('shows the release-integrity card for a super_admin', async () => {
    mockApi.health.mockResolvedValue({ status: 'healthy', services: {} })
    mockApi.listDomains.mockResolvedValue([])
    mockApi.verifyStatus.mockResolvedValue({
      status: 'pass', version: 'v0.1.52', checked_at: new Date().toISOString(), stale: false,
    })
    renderWithRouter(<DashboardPage />)
    await waitFor(() => expect(screen.getByText('Release integrity')).toBeInTheDocument())
    expect(screen.getByText('verified')).toBeInTheDocument()
  })

  it('shows an unavailable card (not nothing) when verify status fails for another reason', async () => {
    mockApi.health.mockResolvedValue({ status: 'healthy', services: {} })
    mockApi.listDomains.mockResolvedValue([])
    mockApi.verifyStatus.mockRejectedValue(new ApiError('INTERNAL', 'boom', 500))
    renderWithRouter(<DashboardPage />)
    await waitFor(() => expect(screen.getByText('unavailable')).toBeInTheDocument())
    expect(screen.getByText('Release integrity')).toBeInTheDocument()
  })

  it('hides the release-integrity card when verify status is forbidden', async () => {
    mockApi.health.mockResolvedValue({ status: 'healthy', services: {} })
    mockApi.listDomains.mockResolvedValue([])
    renderWithRouter(<DashboardPage />)
    await waitFor(() => expect(mockApi.verifyStatus).toHaveBeenCalled())
    expect(screen.queryByText('Release integrity')).not.toBeInTheDocument()
  })

  it('shows an update banner when a newer release is available', async () => {
    mockApi.health.mockResolvedValue({ status: 'healthy', services: {} })
    mockApi.listDomains.mockResolvedValue([])
    mockApi.updateStatus.mockResolvedValue({
      enabled: true, email_enabled: true, running: 'v0.1.65',
      last: {
        checked_at: new Date().toISOString(), current: 'v0.1.65', latest: 'v0.1.66', update_available: true,
        release_notes_url: 'https://github.com/Veltara-Works/vectis/releases/tag/v0.1.66',
      },
    })
    renderWithRouter(<DashboardPage />)
    await waitFor(() => expect(screen.getByText(/Vectis v0\.1\.66 is available/)).toBeInTheDocument())
    expect(screen.getByRole('link', { name: /Review and apply the update/ })).toHaveAttribute('href', '/admin/updates')
    expect(screen.getByRole('link', { name: /What's new/ })).toHaveAttribute('href', 'https://github.com/Veltara-Works/vectis/releases/tag/v0.1.66')
  })

  it('shows no update banner when up to date', async () => {
    mockApi.health.mockResolvedValue({ status: 'healthy', services: {} })
    mockApi.listDomains.mockResolvedValue([])
    mockApi.updateStatus.mockResolvedValue({
      enabled: true, email_enabled: true, running: 'v0.1.66',
      last: { checked_at: new Date().toISOString(), current: 'v0.1.66', latest: 'v0.1.66', update_available: false },
    })
    renderWithRouter(<DashboardPage />)
    await waitFor(() => expect(mockApi.updateStatus).toHaveBeenCalled())
    expect(screen.queryByText(/is available/)).not.toBeInTheDocument()
  })

  it('renders page title', () => {
    mockApi.health.mockResolvedValue({ status: 'healthy', services: {} })
    mockApi.listDomains.mockResolvedValue([])

    renderWithRouter(<DashboardPage />)
    expect(screen.getByText('Dashboard')).toBeInTheDocument()
  })

  it('displays health status', async () => {
    mockApi.health.mockResolvedValue({
      status: 'healthy',
      services: {
        postfix: { status: 'healthy', response_ms: 5 },
        dovecot: { status: 'healthy', response_ms: 3 },
      },
    })
    mockApi.listDomains.mockResolvedValue([])

    renderWithRouter(<DashboardPage />)

    await waitFor(() => {
      expect(screen.getAllByText('healthy')).toHaveLength(3)
      expect(screen.getByText('postfix')).toBeInTheDocument()
      expect(screen.getByText('dovecot')).toBeInTheDocument()
    })
  })

  it('shows domain count', async () => {
    mockApi.health.mockResolvedValue({ status: 'healthy', services: {} })
    mockApi.listDomains.mockResolvedValue([
      { id: '1', name: 'a.com', active: true },
      { id: '2', name: 'b.com', active: false },
    ] as never)

    renderWithRouter(<DashboardPage />)

    await waitFor(() => {
      // Check that the stats section contains the domain counts
      const statValues = document.querySelectorAll('.stat-value')
      const texts = Array.from(statValues).map(el => el.textContent)
      expect(texts).toContain('2')  // total domains
      expect(texts).toContain('1')  // active domains
    })
  })

  it('shows error when health check fails', async () => {
    mockApi.health.mockRejectedValue(new Error('timeout'))
    mockApi.listDomains.mockResolvedValue([])

    renderWithRouter(<DashboardPage />)

    await waitFor(() => {
      expect(screen.getByText('Failed to load health')).toBeInTheDocument()
    })
  })

  it.each([
    ['files that changed', { success: true, diffs: [{ path: 'rspamd/dkim_signing.conf', status: 'modified' }] }, 'alert-success', 'The files were out of date'],
    ['files that did not change', { success: true, diffs: null }, 'alert-success', 'The files were up to date'],
    ['a reload that fails', { success: false, diffs: null, results: [{ service: 'rspamd', success: false, error: 'container is restarting' }] },
      'alert-error', '(container is restarting)'],
  ])('reports what Reload Config did: %s', async (_, answer, kind, text) => {
    mockApi.health.mockResolvedValue({ status: 'healthy', services: {} })
    mockApi.listDomains.mockResolvedValue([])
    mockApi.applyConfig.mockResolvedValue(answer)

    renderWithRouter(<DashboardPage />)
    await userEvent.setup().click(screen.getByText('Reload Config'))

    const message = await screen.findByText(text, { exact: false })
    expect(message).toHaveClass(kind)
    expect(document.querySelectorAll('.alert-success, .alert-error')).toHaveLength(1)
  })

  it('shows setup checklist when no domains exist', async () => {
    mockApi.health.mockResolvedValue({ status: 'healthy', services: {} })
    mockApi.listDomains.mockResolvedValue([])

    renderWithRouter(<DashboardPage />)

    await waitFor(() => {
      expect(screen.getByText('Getting Started')).toBeInTheDocument()
      expect(screen.getByText('Start Setup')).toBeInTheDocument()
    })
  })

  it('shows resume setup when domain exists but unverified', async () => {
    mockApi.health.mockResolvedValue({ status: 'healthy', services: {} })
    mockApi.listDomains.mockResolvedValue([
      { id: '1', name: 'test.com', active: true, verification_status: 'pending' },
    ] as never)

    renderWithRouter(<DashboardPage />)

    await waitFor(() => {
      expect(screen.getByText('Resume Setup')).toBeInTheDocument()
    })
  })

  it('hides setup checklist when domain verified and mailbox exists', async () => {
    mockApi.health.mockResolvedValue({ status: 'healthy', services: {} })
    mockApi.listDomains.mockResolvedValue([
      { id: '1', name: 'test.com', active: true, verification_status: 'verified' },
    ] as never)
    mockApi.listMailboxes.mockResolvedValue([
      { id: 'mb1', domain_id: '1', local_part: 'admin', quota_mb: 1024, active: true, created_at: '2026-01-01' },
    ] as never)

    renderWithRouter(<DashboardPage />)

    await waitFor(() => {
      expect(screen.queryByText('Getting Started')).not.toBeInTheDocument()
    })
  })
})
