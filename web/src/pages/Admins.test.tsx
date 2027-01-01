import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { render, screen, waitFor, fireEvent } from '@testing-library/react'
import AdminsPage from './Admins'

vi.mock('../api/client', () => ({
  api: {
    listAdmins: vi.fn(),
    createAdmin: vi.fn(),
    updateAdmin: vi.fn(),
    deleteAdmin: vi.fn(),
    me: vi.fn(),
    totpSetup: vi.fn(),
    totpVerify: vi.fn(),
  },
}))

import { api } from '../api/client'
const mockApi = vi.mocked(api)

beforeEach(() => {
  vi.clearAllMocks()
  mockApi.me.mockResolvedValue({ id: 'self', email: 'me@test.com', role: 'super_admin', totp_enabled: false, tier: 'free', features: [] })
})

describe('AdminsPage', () => {
  it('renders page title', () => {
    mockApi.listAdmins.mockResolvedValue([])
    render(<AdminsPage />)
    expect(screen.getByText('Admins')).toBeInTheDocument()
  })

  it('lists administrators', async () => {
    mockApi.listAdmins.mockResolvedValue([
      { id: '1', email: 'admin@test.com', role: 'super_admin', totp_enabled: true, created_at: '2026-01-01', last_login_at: '2026-04-01' },
      { id: '2', email: 'user@test.com', role: 'domain_admin', totp_enabled: false, created_at: '2026-02-01' },
    ])

    render(<AdminsPage />)

    await waitFor(() => {
      expect(screen.getByText('admin@test.com')).toBeInTheDocument()
      expect(screen.getByText('user@test.com')).toBeInTheDocument()
      expect(screen.getByText('super_admin')).toBeInTheDocument()
      expect(screen.getByText('domain_admin')).toBeInTheDocument()
    })
  })

  it('edits an admin email without password', async () => {
    mockApi.listAdmins.mockResolvedValue([
      { id: '42', email: 'old@test.com', role: 'admin', totp_enabled: false, created_at: '2026-01-01' },
    ])
    mockApi.updateAdmin.mockResolvedValue({
      id: '42', email: 'new@test.com', role: 'admin', totp_enabled: false, created_at: '2026-01-01',
    })

    const { container } = render(<AdminsPage />)
    await waitFor(() => expect(screen.getByText('old@test.com')).toBeInTheDocument())

    fireEvent.click(screen.getByRole('button', { name: /^Edit$/ }))

    const emailInput = container.querySelector('input[type="email"]') as HTMLInputElement
    fireEvent.change(emailInput, { target: { value: 'new@test.com' } })

    fireEvent.click(screen.getByRole('button', { name: /Save Changes/ }))

    await waitFor(() => {
      expect(mockApi.updateAdmin).toHaveBeenCalledWith('42', { email: 'new@test.com' })
    })
  })

  it('edits admin password without changing email or role', async () => {
    mockApi.listAdmins.mockResolvedValue([
      { id: '42', email: 'admin@test.com', role: 'admin', totp_enabled: false, created_at: '2026-01-01' },
    ])
    mockApi.updateAdmin.mockResolvedValue({
      id: '42', email: 'admin@test.com', role: 'admin', totp_enabled: false, created_at: '2026-01-01',
    })

    const { container } = render(<AdminsPage />)
    await waitFor(() => expect(screen.getByText('admin@test.com')).toBeInTheDocument())

    fireEvent.click(screen.getByRole('button', { name: /^Edit$/ }))

    const pwInput = container.querySelector('input[placeholder*="Leave blank"]') as HTMLInputElement
    fireEvent.change(pwInput, { target: { value: 'brand-new-password-123' } })

    fireEvent.click(screen.getByRole('button', { name: /Save Changes/ }))

    await waitFor(() => {
      expect(mockApi.updateAdmin).toHaveBeenCalledWith('42', { password: 'brand-new-password-123' })
    })
  })

  const editPassword = async (admin: { id: string; email: string }) => {
    const row = { ...admin, role: 'admin', totp_enabled: false, created_at: '2026-01-01' }
    mockApi.listAdmins.mockResolvedValue([row])
    const { container } = render(<AdminsPage />)
    await waitFor(() => expect(screen.getByText(admin.email)).toBeInTheDocument())
    fireEvent.click(screen.getByRole('button', { name: /^Edit$/ }))
    expect(screen.queryByRole('checkbox')).not.toBeInTheDocument()
    fireEvent.change(container.querySelector('input[placeholder*="Leave blank"]')!, { target: { value: 'brand-new-password-123' } })
    return row
  }

  it('revokes the API keys along with a new password only when asked to', async () => {
    const row = await editPassword({ id: '42', email: 'other@test.com' })
    mockApi.updateAdmin.mockResolvedValue({ ...row, revoked_api_keys: 2 })

    fireEvent.click(screen.getByRole('checkbox', { name: /revoke all API keys/ }))
    fireEvent.click(screen.getByRole('button', { name: /Save Changes/ }))

    await waitFor(() => {
      expect(mockApi.updateAdmin).toHaveBeenCalledWith('42', { password: 'brand-new-password-123', revoke_api_keys: true })
    })
    expect(await screen.findByText(/signed out everywhere\. API keys revoked: 2\./)).toBeInTheDocument()
  })

  it('says that you stay signed in here when you change your own password', async () => {
    const row = await editPassword({ id: 'self', email: 'me@test.com' })
    mockApi.updateAdmin.mockResolvedValue(row)
    expect(screen.getByText(/signs you out everywhere except here/)).toBeInTheDocument()
    fireEvent.change(screen.getByLabelText('Your current password'), { target: { value: 'my-old-password' } })

    fireEvent.click(screen.getByRole('button', { name: /Save Changes/ }))

    expect(await screen.findByText(/You stay signed in here/)).toBeInTheDocument()
    expect(mockApi.updateAdmin).toHaveBeenCalledWith('self', { password: 'brand-new-password-123', current_password: 'my-old-password' })
  })

  it('asks for the current password only for your own password or address', async () => {
    mockApi.listAdmins.mockResolvedValue([
      { id: 'self', email: 'me@test.com', role: 'super_admin', totp_enabled: false, created_at: '2026-01-01' },
      { id: '42', email: 'other@test.com', role: 'admin', totp_enabled: false, created_at: '2026-01-01' },
    ])
    render(<AdminsPage />)
    await screen.findByText('other@test.com')

    fireEvent.click(screen.getAllByRole('button', { name: /^Edit$/ })[0])
    expect(screen.queryByLabelText('Your current password')).not.toBeInTheDocument()
    fireEvent.change(screen.getByDisplayValue('me@test.com'), { target: { value: 'new@test.com' } })
    expect(screen.getByLabelText('Your current password')).toBeRequired()

    fireEvent.click(screen.getAllByRole('button', { name: /^Edit$/ })[1])
    fireEvent.change(screen.getByDisplayValue('other@test.com'), { target: { value: 'new@test.com' } })
    expect(screen.queryByLabelText('Your current password')).not.toBeInTheDocument()
  })

  it('generates a password and puts it in the field', async () => {
    mockApi.listAdmins.mockResolvedValue([
      { id: '42', email: 'admin@test.com', role: 'admin', totp_enabled: false, created_at: '2026-01-01' },
    ])

    const { container } = render(<AdminsPage />)
    await waitFor(() => expect(screen.getByText('admin@test.com')).toBeInTheDocument())

    fireEvent.click(screen.getByRole('button', { name: /^Edit$/ }))

    const pwInput = container.querySelector('input[placeholder*="Leave blank"]') as HTMLInputElement
    expect(pwInput.value).toBe('')

    fireEvent.click(screen.getByRole('button', { name: /^Generate$/ }))

    expect(pwInput.value.length).toBeGreaterThanOrEqual(16)
    // generator reveals the value so the admin can verify/copy it
    expect(pwInput.type).toBe('text')
  })

  it('copy button writes password to clipboard and shows feedback', async () => {
    mockApi.listAdmins.mockResolvedValue([
      { id: '42', email: 'admin@test.com', role: 'admin', totp_enabled: false, created_at: '2026-01-01' },
    ])
    const writeText = vi.fn().mockResolvedValue(undefined)
    Object.assign(navigator, { clipboard: { writeText } })

    const { container } = render(<AdminsPage />)
    await waitFor(() => expect(screen.getByText('admin@test.com')).toBeInTheDocument())

    fireEvent.click(screen.getByRole('button', { name: /^Edit$/ }))
    fireEvent.click(screen.getByRole('button', { name: /^Generate$/ }))

    const pwInput = container.querySelector('input[placeholder*="Leave blank"]') as HTMLInputElement
    const generated = pwInput.value

    fireEvent.click(screen.getByRole('button', { name: /^Copy$/ }))

    await waitFor(() => {
      expect(writeText).toHaveBeenCalledWith(generated)
      expect(screen.getByRole('button', { name: /Copied!/ })).toBeInTheDocument()
    })
  })

  it('requires TOTP code when acting admin has TOTP enabled', async () => {
    mockApi.me.mockResolvedValue({ id: 'self', email: 'me@test.com', role: 'super_admin', totp_enabled: true, tier: 'free', features: [] })
    mockApi.listAdmins.mockResolvedValue([
      { id: '42', email: 'other@test.com', role: 'admin', totp_enabled: false, created_at: '2026-01-01' },
    ])

    render(<AdminsPage />)
    await waitFor(() => expect(screen.getByText('other@test.com')).toBeInTheDocument())

    fireEvent.click(screen.getByRole('button', { name: /^Edit$/ }))

    await waitFor(() => {
      expect(screen.getByText(/Your TOTP code/i)).toBeInTheDocument()
    })
  })

  describe('adding and deleting', () => {
    const other = { id: '42', email: 'other@test.com', role: 'admin', totp_enabled: false, created_at: '2026-01-01' }
    const actingAdmin = (totp_enabled: boolean) => {
      mockApi.me.mockResolvedValue({ id: 'self', email: 'me@test.com', role: 'super_admin', totp_enabled, tier: 'free', features: [] })
      mockApi.listAdmins.mockResolvedValue([other])
      mockApi.createAdmin.mockResolvedValue({ id: '43', email: 'new@test.com', role: 'admin' })
      mockApi.deleteAdmin.mockResolvedValue(undefined)
    }
    const fill = (container: HTMLElement, selector: string, value: string) =>
      fireEvent.change(container.querySelector(selector) as HTMLInputElement, { target: { value } })
    const codeField = 'input[autocomplete="one-time-code"]'
    afterEach(() => vi.unstubAllGlobals())

    it('adds an admin without a code when TOTP is off', async () => {
      actingAdmin(false)
      const { container } = render(<AdminsPage />)
      await screen.findByText('other@test.com')
      fireEvent.click(screen.getByRole('button', { name: 'Add Admin' }))
      expect(container.querySelector(codeField)).toBeNull()
      fill(container, 'input[type="email"]', 'new@test.com')
      fill(container, 'input[type="password"]', 'a-good-password')
      fireEvent.click(screen.getByRole('button', { name: 'Create Admin' }))
      await screen.findByText('Admin new@test.com created')
      expect(mockApi.createAdmin).toHaveBeenCalledWith('new@test.com', 'a-good-password', 'admin', undefined)
    })

    it('adds an admin with a code when TOTP is on', async () => {
      actingAdmin(true)
      const { container } = render(<AdminsPage />)
      await screen.findByText('other@test.com')
      fireEvent.click(screen.getByRole('button', { name: 'Add Admin' }))
      fill(container, 'input[type="email"]', 'new@test.com')
      fill(container, 'input[type="password"]', 'a-good-password')
      expect((container.querySelector(codeField) as HTMLInputElement).required).toBe(true)
      fill(container, codeField, '123456')
      fireEvent.click(screen.getByRole('button', { name: 'Create Admin' }))
      await screen.findByText('Admin new@test.com created')
      expect(mockApi.createAdmin).toHaveBeenCalledWith('new@test.com', 'a-good-password', 'admin', '123456')

      // The used code is gone from the form.
      fireEvent.click(screen.getByRole('button', { name: 'Add Admin' }))
      expect((container.querySelector(codeField) as HTMLInputElement).value).toBe('')
    })

    it('deletes an admin after a question when TOTP is off', async () => {
      actingAdmin(false)
      const confirm = vi.fn().mockReturnValueOnce(false).mockReturnValue(true)
      vi.stubGlobal('confirm', confirm)
      render(<AdminsPage />)
      await screen.findByText('other@test.com')
      fireEvent.click(screen.getByRole('button', { name: 'Delete' }))
      expect(mockApi.deleteAdmin).not.toHaveBeenCalled()
      fireEvent.click(screen.getByRole('button', { name: 'Delete' }))
      await screen.findByText('Admin other@test.com deleted')
      expect(mockApi.deleteAdmin).toHaveBeenCalledWith('42', undefined)
    })

    it('asks for the code in the same question when TOTP is on', async () => {
      actingAdmin(true)
      const confirm = vi.fn()
      const prompt = vi.fn().mockReturnValueOnce(null).mockReturnValueOnce(' ').mockReturnValue(' 123456 ')
      vi.stubGlobal('confirm', confirm)
      vi.stubGlobal('prompt', prompt)
      render(<AdminsPage />)
      await screen.findByText('other@test.com')
      // Wait until the page knows that TOTP is on.
      fireEvent.click(screen.getByRole('button', { name: 'Add Admin' }))
      await screen.findByText('Your TOTP code')

      for (let cancelled = 0; cancelled < 2; cancelled++) {
        fireEvent.click(screen.getByRole('button', { name: 'Delete' }))
        expect(mockApi.deleteAdmin).not.toHaveBeenCalled()
      }
      fireEvent.click(screen.getByRole('button', { name: 'Delete' }))
      await screen.findByText('Admin other@test.com deleted')
      expect(mockApi.deleteAdmin).toHaveBeenCalledWith('42', '123456')
      expect(prompt).toHaveBeenCalledWith(expect.stringMatching(/Delete admin other@test\.com\?.*code from your authenticator app/s))
      expect(confirm).not.toHaveBeenCalled()
    })

    it('asks for the code next time if TOTP was turned on elsewhere', async () => {
      actingAdmin(false)
      const prompt = vi.fn().mockReturnValue('123456')
      vi.stubGlobal('confirm', vi.fn().mockReturnValue(true))
      vi.stubGlobal('prompt', prompt)
      render(<AdminsPage />)
      await screen.findByText('other@test.com')
      actingAdmin(true)
      mockApi.deleteAdmin.mockRejectedValueOnce(new Error('TOTP code required for this action'))
      fireEvent.click(screen.getByRole('button', { name: 'Delete' }))
      await screen.findByText('TOTP code required for this action')
      expect(prompt).not.toHaveBeenCalled()
      fireEvent.click(screen.getByRole('button', { name: 'Add Admin' }))
      await screen.findByText('Your TOTP code')
      fireEvent.click(screen.getByRole('button', { name: 'Delete' }))
      await screen.findByText('Admin other@test.com deleted')
      expect(mockApi.deleteAdmin).toHaveBeenLastCalledWith('42', '123456')
    })

    it('offers the TOTP buttons only for your own account', async () => {
      actingAdmin(false)
      const self = { id: 'self', email: 'me@test.com', role: 'super_admin', totp_enabled: false, created_at: '2026-01-01' }
      mockApi.listAdmins.mockResolvedValue([{ ...other, totp_enabled: true }, self] as never)
      render(<AdminsPage />)
      const setup = await screen.findByRole('button', { name: 'Setup TOTP' })
      expect(setup.closest('tr')).toHaveTextContent('me@test.com')
      expect(screen.queryByRole('button', { name: 'Disable TOTP' })).not.toBeInTheDocument()
    })

    it('asks for codes as soon as TOTP has been set up on this page', async () => {
      actingAdmin(false)
      mockApi.listAdmins.mockResolvedValue([other, { ...other, id: 'self', email: 'me@test.com' }] as never)
      mockApi.totpSetup.mockResolvedValue({ provisioning_uri: 'otpauth://totp/test' })
      mockApi.totpVerify.mockResolvedValue(undefined as never)
      const { container } = render(<AdminsPage />)
      await screen.findByText('other@test.com')
      fireEvent.click(screen.getByRole('button', { name: 'Setup TOTP' }))
      await screen.findByText('otpauth://totp/test')
      fill(container, codeField, '123456')
      actingAdmin(true)
      fireEvent.click(screen.getByRole('button', { name: /Verify/ }))
      await screen.findByText('TOTP enabled successfully')
      fireEvent.click(screen.getByRole('button', { name: 'Add Admin' }))
      expect(await screen.findByText('Your TOTP code')).toBeInTheDocument()
    })
  })
})
