import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, fireEvent, waitFor } from '@testing-library/react'
import BackupsPage from './Backups'

vi.mock('../api/client', () => ({
  api: {
    backupList: vi.fn(),
    backupGetSettings: vi.fn(),
  },
}))

import { api } from '../api/client'
const mockApi = vi.mocked(api)

const older = 'vectis-20261227-020000.tar.gz.enc'
const newer = 'vectis-20261228-020000.tar.gz.enc'
const command = (name: string) => `sudo vectis backup restore /var/vectis/backups/${name} --confirm`

beforeEach(() => {
  vi.clearAllMocks()
  mockApi.backupList.mockResolvedValue([newer, older].map(name => (
    { path: `/var/vectis/backups/${name}`, name, size: 1024, created_at: '2026-12-28T02:00:00Z' })))
  mockApi.backupGetSettings.mockResolvedValue({ enabled: true, schedule: '0 2 * * *', timezone: 'UTC', retain_days: 30, from_db: true })
})

describe('BackupsPage', () => {
  it('shows the restore command of one backup at a time and copies it', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined)
    Object.assign(navigator, { clipboard: { writeText } })
    render(<BackupsPage />)
    const [first, second] = await screen.findAllByRole('button', { name: 'How to restore' })
    expect(screen.queryByText(/vectis backup restore/)).not.toBeInTheDocument()

    fireEvent.click(first)
    expect(screen.getByText(command(newer))).toBeInTheDocument()
    expect(first).toHaveAttribute('aria-expanded', 'true')

    fireEvent.click(second)
    expect(screen.queryByText(command(newer))).not.toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Copy' }))
    await waitFor(() => expect(screen.getByRole('button', { name: 'Copied!' })).toBeInTheDocument())
    expect(writeText).toHaveBeenCalledWith(command(older))

    fireEvent.click(second)
    expect(screen.queryByText(/vectis backup restore/)).not.toBeInTheDocument()
  })
})
