import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, waitFor, fireEvent } from '@testing-library/react'
import SystemMailCard from './SystemMailCard'

vi.mock('../api/client', async () => ({
  ApiError: (await vi.importActual<typeof import('../api/client')>('../api/client')).ApiError,
  api: { systemMailCheck: vi.fn() },
}))

import { api, ApiError } from '../api/client'
const mockApi = vi.mocked(api)

beforeEach(() => vi.clearAllMocks())

describe('SystemMailCard', () => {
  it('shows the record to add, then goes green on a re-check', async () => {
    mockApi.systemMailCheck.mockResolvedValueOnce({
      from: 'noreply@mail.example.com', status: 'fail', detail: 'will be rejected',
      record_name: 'mail.example.com', record_value: 'v=spf1 a -all',
    })
    render(<SystemMailCard />)
    expect(await screen.findByText('fail')).toBeInTheDocument()
    expect(screen.getByText('v=spf1 a -all')).toBeInTheDocument()

    mockApi.systemMailCheck.mockResolvedValueOnce({ from: 'noreply@mail.example.com', status: 'pass', detail: 'covered' })
    fireEvent.click(screen.getByText('Check again'))
    expect(await screen.findByText('pass')).toBeInTheDocument()
    expect(screen.queryByText('v=spf1 a -all')).not.toBeInTheDocument()
  })

  it('drops the old result when a re-check fails', async () => {
    mockApi.systemMailCheck.mockResolvedValueOnce({ from: 'noreply@mail.example.com', status: 'pass', detail: 'covered' })
    render(<SystemMailCard />)
    expect(await screen.findByText('pass')).toBeInTheDocument()

    mockApi.systemMailCheck.mockRejectedValueOnce(new ApiError('INTERNAL_ERROR', 'boom', 500))
    fireEvent.click(screen.getByText('Check again'))
    await waitFor(() => expect(screen.queryByText('pass')).not.toBeInTheDocument())
  })

  it('is hidden for admins without access', async () => {
    mockApi.systemMailCheck.mockRejectedValue(new ApiError('FORBIDDEN', 'no', 403))
    const { container } = render(<SystemMailCard />)
    await waitFor(() => expect(container).toBeEmptyDOMElement())
  })
})
