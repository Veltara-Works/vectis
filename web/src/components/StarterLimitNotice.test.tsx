import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, waitFor, fireEvent } from '@testing-library/react'
import { MemoryRouter } from 'react-router'
import App from '../App'

// The whole app, with every page stuck on "loading": what matters is the notice
// around the pages. Only the calls each test sets up are answered.
vi.mock('../api/client', () => {
  const calls: Record<string, unknown> = {}
  return {
    DATA_CHANGED: 'vectis:data-changed',
    api: new Proxy(calls, { get: (t, name: string) => (t[name] ??= vi.fn(() => new Promise(() => {}))) }),
  }
})

import { api, DATA_CHANGED } from '../api/client'
const mockApi = vi.mocked(api)

const over = { over_limit: true, domains: 5, domains_over_mailbox_limit: 0, starter_max_domains: 3, starter_max_mailboxes_per_domain: 25 }
const within = { ...over, over_limit: false, domains: 3 }
const title = 'This server is above the Starter limits.'

function openAs(role: string, path = '/admin') {
  mockApi.me.mockResolvedValue({ id: '1', email: 'admin@example.com', role, totp_enabled: false, tier: 'free', features: [] })
  return render(<MemoryRouter initialEntries={[path]}><App /></MemoryRouter>)
}

beforeEach(() => {
  mockApi.starterLimits.mockReset()
  mockApi.starterLimits.mockResolvedValue(over)
})

describe('StarterLimitNotice', () => {
  it.each(['/admin', '/admin/domains', '/admin/mailboxes', '/admin/updates', '/admin/license', '/admin/sso'])(
    'is on %s and cannot be closed', async path => {
      openAs('super_admin', path)
      const notice = (await screen.findByText(title)).parentElement!
      expect(notice).toHaveClass('alert-limit')
      expect(notice.querySelector('button')).toBeNull()
      expect(screen.getByRole('link', { name: 'Upgrade to Pro' })).toHaveAttribute('href', '/admin/license')
    })

  it.each([
    [5, 0, 'It has 5 domains and Starter includes 3.', 'domains'],
    [3, 1, '1 domain has more than the 25 mailboxes Starter includes.', 'mailboxes to it'],
    [3, 2, '2 domains have more than the 25 mailboxes Starter includes.', 'mailboxes to them'],
    [5, 1, 'It has 5 domains (Starter includes 3), and 1 of them has more than 25 mailboxes.', 'domains, or mailboxes to that one,'],
    [5, 2, 'It has 5 domains (Starter includes 3), and 2 of them have more than 25 mailboxes.', 'domains, or mailboxes to those,'],
  ])('says what is above the limits: %i domains, %i with too many mailboxes', async (domains, crowded, facts, blocked) => {
    mockApi.starterLimits.mockResolvedValue({ ...over, domains, domains_over_mailbox_limit: crowded })
    openAs('super_admin')
    expect((await screen.findByText(title)).parentElement?.textContent).toBe(
      `${title} ${facts} Your email keeps working, but you can't add more ${blocked} on Starter. Upgrade to Pro for unlimited domains and mailboxes.`)
  })

  it('goes away as soon as a change brings the server within the limits', async () => {
    openAs('super_admin')
    await screen.findByText(title)
    mockApi.starterLimits.mockResolvedValue(within)
    window.dispatchEvent(new Event(DATA_CHANGED))
    await waitFor(() => expect(screen.queryByText(title)).toBeNull())
  })

  it('checks again on the next page, and stays when that check fails', async () => {
    openAs('super_admin')
    await screen.findByText(title)
    mockApi.starterLimits.mockRejectedValue(new Error('offline'))
    fireEvent.click(screen.getByRole('link', { name: 'Domains' }))
    await waitFor(() => expect(mockApi.starterLimits).toHaveBeenCalledTimes(2))
    expect(screen.getByText(title)).toBeInTheDocument()
  })

  it('has no license link for an admin who cannot open that page', async () => {
    openAs('admin')
    expect((await screen.findByText(title)).parentElement).toHaveTextContent('A super admin can upgrade to Pro for unlimited')
    expect(screen.queryByRole('link', { name: /upgrade to pro/i })).toBeNull()
  })

  it('is not shown within the limits, nor to a domain admin', async () => {
    mockApi.starterLimits.mockResolvedValue(within)
    const { unmount } = openAs('super_admin')
    await waitFor(() => expect(mockApi.starterLimits).toHaveBeenCalled())
    expect(screen.queryByText(title)).toBeNull()
    unmount()

    mockApi.starterLimits.mockClear()
    openAs('domain_admin')
    await screen.findByRole('link', { name: 'Domains' })
    expect(mockApi.starterLimits).not.toHaveBeenCalled()
  })
})
