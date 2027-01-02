import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import MailboxesPage from './Mailboxes'

vi.mock('../api/client', () => ({
  api: {
    listDomains: vi.fn(),
    listMailboxes: vi.fn(),
    createMailbox: vi.fn(),
    updateMailbox: vi.fn(),
    deleteMailbox: vi.fn(),
    impersonate: vi.fn(),
    suspendMailboxSend: vi.fn(),
    resumeMailboxSend: vi.fn(),
  },
}))

import { api } from '../api/client'
const mockApi = vi.mocked(api)

beforeEach(() => {
  vi.clearAllMocks()
})

const domain = { id: 'd1', name: 'test.com' }
const mailbox = { id: 'mb1', domain_id: 'd1', local_part: 'admin', display_name: 'Admin User', quota_mb: 1024, active: true, created_at: '2026-01-01' }

describe('MailboxesPage', () => {
  it('renders page title', () => {
    mockApi.listDomains.mockResolvedValue([domain] as never)
    mockApi.listMailboxes.mockResolvedValue([])
    render(<MailboxesPage />)
    expect(screen.getByText('Mailboxes')).toBeInTheDocument()
  })

  it('lists mailboxes for selected domain', async () => {
    mockApi.listDomains.mockResolvedValue([domain] as never)
    mockApi.listMailboxes.mockResolvedValue([mailbox] as never)

    render(<MailboxesPage />)

    await waitFor(() => {
      expect(screen.getByText('admin@test.com')).toBeInTheDocument()
      expect(screen.getByText('Admin User')).toBeInTheDocument()
      expect(screen.getByText('1024 MB')).toBeInTheDocument()
    })
  })

  it('deletes a mailbox after confirming, and shows why when it is refused', async () => {
    mockApi.listDomains.mockResolvedValue([domain] as never)
    mockApi.listMailboxes.mockResolvedValue([mailbox] as never)
    const confirm = vi.spyOn(window, 'confirm').mockReturnValue(false)
    render(<MailboxesPage />)
    const user = userEvent.setup()

    await user.click(await screen.findByRole('button', { name: 'Delete' }))
    expect(mockApi.deleteMailbox).not.toHaveBeenCalled()

    confirm.mockReturnValue(true)
    mockApi.deleteMailbox.mockRejectedValueOnce(new Error('Not allowed'))
    await user.click(screen.getByRole('button', { name: 'Delete' }))
    expect(await screen.findByText(/Not allowed/)).toBeInTheDocument()

    mockApi.deleteMailbox.mockResolvedValueOnce({ message: 'Mailbox deleted' })
    await user.click(screen.getByRole('button', { name: 'Delete' }))
    expect(await screen.findByText('Mailbox admin@test.com deleted')).toBeInTheDocument()
    expect(mockApi.deleteMailbox).toHaveBeenLastCalledWith('mb1')
    confirm.mockRestore()
  })

  it('shows empty state when no mailboxes', async () => {
    mockApi.listDomains.mockResolvedValue([domain] as never)
    mockApi.listMailboxes.mockResolvedValue([])

    render(<MailboxesPage />)

    await waitFor(() => {
      expect(screen.getByText('No mailboxes in this domain')).toBeInTheDocument()
    })
  })

  it('toggles add mailbox form', async () => {
    mockApi.listDomains.mockResolvedValue([domain] as never)
    mockApi.listMailboxes.mockResolvedValue([])

    render(<MailboxesPage />)
    const user = userEvent.setup()

    await waitFor(() => expect(screen.getByText('Add Mailbox')).toBeEnabled())
    await user.click(screen.getByText('Add Mailbox'))

    expect(screen.getByPlaceholderText('e.g. john')).toBeInTheDocument()
    expect(screen.getByText('@test.com')).toBeInTheDocument()
  })

  it('validates password on mailbox creation', async () => {
    mockApi.listDomains.mockResolvedValue([domain] as never)
    mockApi.listMailboxes.mockResolvedValue([])

    render(<MailboxesPage />)
    const user = userEvent.setup()

    await waitFor(() => expect(screen.getByText('Add Mailbox')).toBeEnabled())
    await user.click(screen.getByText('Add Mailbox'))

    await user.type(screen.getByPlaceholderText('e.g. john'), 'user')
    await user.type(screen.getByPlaceholderText('Min 12 characters, letters + numbers'), 'short')
    await user.click(screen.getByText('Create Mailbox'))

    await waitFor(() => {
      expect(screen.getByText('Password must be at least 12 characters')).toBeInTheDocument()
    })
  })

  it('creates mailbox successfully', async () => {
    mockApi.listDomains.mockResolvedValue([domain] as never)
    mockApi.listMailboxes
      .mockResolvedValueOnce([])
      .mockResolvedValue([mailbox] as never)
    mockApi.createMailbox.mockResolvedValue({ id: 'mb1', local_part: 'admin' })

    render(<MailboxesPage />)
    const user = userEvent.setup()

    await waitFor(() => expect(screen.getByText('Add Mailbox')).toBeEnabled())
    await user.click(screen.getByText('Add Mailbox'))

    await user.type(screen.getByPlaceholderText('e.g. john'), 'Admin')
    await user.type(screen.getByPlaceholderText('Min 12 characters, letters + numbers'), 'SecurePass123!')
    await user.click(screen.getByText('Create Mailbox'))

    await waitFor(() => {
      expect(screen.getByText('Mailbox admin@test.com created')).toBeInTheDocument()
    })
  })

  it('asks what happens to the mail of an earlier mailbox', async () => {
    mockApi.listDomains.mockResolvedValue([domain] as never)
    mockApi.listMailboxes.mockResolvedValue([])
    mockApi.createMailbox.mockRejectedValueOnce(Object.assign(new Error('There is still mail'), { code: 'OLD_MAIL_EXISTS' }))
      .mockResolvedValueOnce({ id: 'mb1', local_part: 'bob' })
    render(<MailboxesPage />)
    const user = userEvent.setup()
    await waitFor(() => expect(screen.getByText('Add Mailbox')).toBeEnabled())
    await user.click(screen.getByText('Add Mailbox'))
    const name = screen.getByPlaceholderText('e.g. john')
    await user.type(name, 'bob')
    await user.type(screen.getByPlaceholderText('Min 12 characters, letters + numbers'), 'SecurePass123!')
    await user.click(screen.getByText('Create Mailbox'))

    expect(await screen.findByRole('alert')).toHaveTextContent('earlier mailbox bob@test.com')
    expect(screen.getByRole('alert')).toHaveTextContent('webmail contacts')
    // The answer is for this address only.
    await user.type(name, 'by')
    expect(screen.queryByRole('alert')).not.toBeInTheDocument()
    await user.type(name, '{Backspace}{Backspace}')
    await user.click(screen.getByText('Delete it and create the mailbox'))

    expect(await screen.findByText('Mailbox bob@test.com created')).toBeInTheDocument()
    expect(mockApi.createMailbox).toHaveBeenLastCalledWith('d1', 'bob', 'SecurePass123!', undefined, 1024, 'delete')
  })

  it('offers to try again or keep the data when the webmail does not answer', async () => {
    mockApi.listDomains.mockResolvedValue([domain] as never)
    mockApi.listMailboxes.mockResolvedValue([])
    const down = Object.assign(new Error('no answer'), { code: 'WEBMAIL_UNAVAILABLE' })
    mockApi.createMailbox.mockRejectedValueOnce(down).mockRejectedValueOnce(down).mockResolvedValueOnce({ id: 'mb1', local_part: 'bob' })
    render(<MailboxesPage />)
    const user = userEvent.setup()
    await waitFor(() => expect(screen.getByText('Add Mailbox')).toBeEnabled())
    await user.click(screen.getByText('Add Mailbox'))
    await user.type(screen.getByPlaceholderText('e.g. john'), 'bob')
    await user.type(screen.getByPlaceholderText('Min 12 characters, letters + numbers'), 'SecurePass123!')
    await user.click(screen.getByText('Create Mailbox'))

    expect(await screen.findByRole('alert')).toHaveTextContent("isn't created yet")
    expect(screen.queryByText('Delete it and create the mailbox')).not.toBeInTheDocument()
    await user.click(screen.getByText('Try again'))
    await waitFor(() => expect(mockApi.createMailbox).toHaveBeenCalledTimes(2))
    expect(mockApi.createMailbox).toHaveBeenLastCalledWith('d1', 'bob', 'SecurePass123!', undefined, 1024, undefined)
    await user.click(await screen.findByText('Same person: keep it'))
    expect(await screen.findByText('Mailbox bob@test.com created')).toBeInTheDocument()
    expect(mockApi.createMailbox).toHaveBeenLastCalledWith('d1', 'bob', 'SecurePass123!', undefined, 1024, 'keep')
  })

  it('says so when the webmail contacts of a deleted mailbox are deleted later', async () => {
    mockApi.listDomains.mockResolvedValue([domain] as never)
    mockApi.listMailboxes.mockResolvedValue([mailbox] as never)
    mockApi.deleteMailbox.mockResolvedValue({ message: 'Mailbox deleted', warning: "The webmail didn't answer" })
    const confirmSpy = vi.spyOn(window, 'confirm').mockReturnValue(true)
    render(<MailboxesPage />)
    await userEvent.setup().click(await screen.findByText('Delete'))
    expect(await screen.findByText("The webmail didn't answer")).toBeInTheDocument()
    expect(screen.getByText('Mailbox admin@test.com deleted')).toBeInTheDocument()
    expect(confirmSpy.mock.calls[0][0]).toContain('webmail contacts and settings')
    confirmSpy.mockRestore()
  })

  it('suspends sending for an active mailbox', async () => {
    mockApi.listDomains.mockResolvedValue([domain] as never)
    mockApi.listMailboxes.mockResolvedValue([mailbox] as never)
    mockApi.suspendMailboxSend.mockResolvedValue({ message: 'ok' } as never)
    const confirmSpy = vi.spyOn(window, 'confirm').mockReturnValue(true)

    render(<MailboxesPage />)
    const user = userEvent.setup()

    await waitFor(() => expect(screen.getByText('admin@test.com')).toBeInTheDocument())
    // An allowed mailbox shows the "allowed" badge and a "Suspend Sending" action.
    expect(screen.getByText('allowed')).toBeInTheDocument()
    await user.click(screen.getByText('Suspend Sending'))

    await waitFor(() => {
      expect(mockApi.suspendMailboxSend).toHaveBeenCalledWith('mb1', expect.any(String))
    })
    confirmSpy.mockRestore()
  })

  it('resumes sending for a suspended mailbox', async () => {
    const suspended = { ...mailbox, send_suspended: true, send_suspended_reason: 'abuse' }
    mockApi.listDomains.mockResolvedValue([domain] as never)
    mockApi.listMailboxes.mockResolvedValue([suspended] as never)
    mockApi.resumeMailboxSend
      .mockResolvedValueOnce({ message: 'ok', count_reset: true })
      .mockResolvedValueOnce({ message: 'ok', count_reset: false })

    render(<MailboxesPage />)
    const user = userEvent.setup()

    await waitFor(() => expect(screen.getByText('suspended')).toBeInTheDocument())
    await user.click(screen.getByText('Resume Sending'))

    await waitFor(() => {
      expect(mockApi.resumeMailboxSend).toHaveBeenCalledWith('mb1')
    })
    expect(await screen.findByText('Sending re-enabled for admin@test.com')).toBeInTheDocument()

    await user.click(screen.getByText('Resume Sending'))
    expect(await screen.findByText(/could not be reset/)).toBeInTheDocument()
  })

  it('generates password with the Generate button', async () => {
    mockApi.listDomains.mockResolvedValue([domain] as never)
    mockApi.listMailboxes.mockResolvedValue([])

    render(<MailboxesPage />)
    const user = userEvent.setup()

    await waitFor(() => expect(screen.getByText('Add Mailbox')).toBeEnabled())
    await user.click(screen.getByText('Add Mailbox'))
    await user.click(screen.getByText('Generate'))

    const pwInput = screen.getByPlaceholderText('Min 12 characters, letters + numbers') as HTMLInputElement
    expect(pwInput.value.length).toBeGreaterThanOrEqual(12)
  })
})
