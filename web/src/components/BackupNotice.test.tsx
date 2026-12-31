import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import BackupNotice from './BackupNotice'

vi.mock('../api/client', () => ({ api: { backupGetSettings: vi.fn(), backupUpdateSettings: vi.fn() } }))

import { api } from '../api/client'
const mockApi = vi.mocked(api)

const undecided = { enabled: false, schedule: '0 2 * * *', timezone: '', retain_days: 30, from_db: false }
const show = () => render(<MemoryRouter><BackupNotice /></MemoryRouter>)

beforeEach(() => { vi.clearAllMocks() })

describe('BackupNotice', () => {
  it('turns daily backups on and says when the first one runs', async () => {
    mockApi.backupGetSettings.mockResolvedValue({ ...undecided, schedule: '0 2 * * 0' }) // weekly in config.yaml
    mockApi.backupUpdateSettings.mockResolvedValue({ ...undecided, enabled: true, from_db: true, next_run: '2027-01-02T02:00:00Z' })
    show()
    await userEvent.click(await screen.findByRole('button', { name: 'Turn on daily backups' }))
    expect(await screen.findByText(/Automatic backups are on\. The first one runs on/)).toHaveTextContent('/etc/vectis/secrets.yaml')
    expect(mockApi.backupUpdateSettings).toHaveBeenCalledWith({
      enabled: true, schedule: '0 2 * * *', retain_days: 7,
      timezone: Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC',
    })
  })

  it('remembers a no', async () => {
    mockApi.backupGetSettings.mockResolvedValue(undecided)
    mockApi.backupUpdateSettings.mockResolvedValue({ ...undecided, from_db: true })
    const { container } = show()
    await userEvent.click(await screen.findByRole('button', { name: /don't ask again/ }))
    await waitFor(() => expect(container).toBeEmptyDOMElement())
    expect(mockApi.backupUpdateSettings).toHaveBeenCalledWith({ enabled: false, schedule: '0 2 * * *', timezone: '', retain_days: 30 })
  })

  it('stays and says why if saving fails', async () => {
    mockApi.backupGetSettings.mockResolvedValue(undecided)
    mockApi.backupUpdateSettings.mockRejectedValue(new Error('unknown timezone'))
    show()
    await userEvent.click(await screen.findByRole('button', { name: 'Turn on daily backups' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('unknown timezone')
    expect(screen.getByRole('button', { name: 'Turn on daily backups' })).toBeEnabled()
  })

  it.each([
    ['backups are on', () => mockApi.backupGetSettings.mockResolvedValue({ ...undecided, enabled: true })],
    ['somebody has decided against them', () => mockApi.backupGetSettings.mockResolvedValue({ ...undecided, from_db: true })],
    ['the admin may not see the settings', () => mockApi.backupGetSettings.mockRejectedValue(new Error('forbidden'))],
  ])('shows nothing when %s', async (_, prepare) => {
    prepare()
    const { container } = show()
    await waitFor(() => expect(mockApi.backupGetSettings).toHaveBeenCalled())
    await new Promise(r => setTimeout(r, 0))
    expect(container).toBeEmptyDOMElement()
  })
})
