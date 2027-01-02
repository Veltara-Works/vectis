import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import FilterRulesPage from './FilterRules'

vi.mock('../api/client', () => ({ api: { listDomains: vi.fn(), listMailboxes: vi.fn(), listSieveScripts: vi.fn() } }))

import { api } from '../api/client'
const mockApi = vi.mocked(api)

beforeEach(() => {
  vi.clearAllMocks()
  mockApi.listDomains.mockResolvedValue([{ id: 'd1', name: 'example.com' }] as never)
  mockApi.listMailboxes.mockResolvedValue([{ id: 'm1', domain_id: 'd1', local_part: 'eve' }] as never)
})

const choose = async () => {
  render(<FilterRulesPage />)
  const option = await screen.findByRole('option', { name: 'eve@example.com' })
  await userEvent.selectOptions(option.closest('select')!, 'm1')
}

describe('FilterRules', () => {
  it('says so when the scripts cannot be loaded', async () => {
    mockApi.listSieveScripts.mockRejectedValue(new Error('Failed to list filter scripts'))
    await choose()
    expect(await screen.findByText('Failed to list filter scripts')).toBeInTheDocument()
    expect(screen.queryByText('No filter scripts configured.')).not.toBeInTheDocument()
  })

  it('says which script a new one replaces', async () => {
    mockApi.listSieveScripts.mockResolvedValue([{ name: 'roundcube', active: true }])
    await choose()
    await screen.findByText('roundcube')
    await userEvent.click(screen.getByRole('button', { name: 'Add Script' }))
    expect(screen.getByText(/This one will replace "roundcube"/)).toBeInTheDocument()
    await userEvent.click(screen.getByRole('checkbox'))
    expect(screen.queryByText(/This one will replace/)).not.toBeInTheDocument()
  })

  it('says when there are none', async () => {
    mockApi.listSieveScripts.mockResolvedValue([])
    await choose()
    expect(await screen.findByText('No filter scripts configured.')).toBeInTheDocument()
  })
})
