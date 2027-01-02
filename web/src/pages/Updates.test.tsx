import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import UpdatesPage from './Updates'
import type { UpdateStatus } from '../api/client'

vi.mock('../api/client', async () => ({
  ApiError: (await vi.importActual<typeof import('../api/client')>('../api/client')).ApiError,
  api: {
    orchestratorStatus: vi.fn(),
    orchestratorHistory: vi.fn(),
    orchestratorPlan: vi.fn(),
    orchestratorApply: vi.fn(),
    orchestratorRollback: vi.fn(),
    updateStatus: vi.fn(),
    updateCheckSettings: vi.fn(),
  },
}))

import { api, ApiError } from '../api/client'
const mockApi = vi.mocked(api)

const status = (over: Partial<NonNullable<UpdateStatus['settings']>> = {}): UpdateStatus => {
  const settings = {
    check_enabled: true, email_enabled: true, check_locked: false, email_locked: false, switchable: true, ...over,
  }
  return {
    enabled: settings.check_enabled, email_enabled: settings.email_enabled, settings, running: 'v0.1.66',
    last: { checked_at: new Date().toISOString(), latest: 'v0.1.66', update_available: false },
  }
}

beforeEach(() => {
  vi.clearAllMocks()
  mockApi.orchestratorStatus.mockResolvedValue({ state: 'idle' })
  mockApi.orchestratorHistory.mockResolvedValue([])
})

describe('Updates page release-check switches', () => {
  it('turns the daily check off with the switch', async () => {
    mockApi.updateStatus.mockResolvedValue(status())
    mockApi.updateCheckSettings.mockResolvedValue(status({ check_enabled: false, email_enabled: false }))
    render(<UpdatesPage />)

    const sw = await screen.findByRole('switch', { name: 'Check daily for new releases' })
    expect(sw).toHaveAttribute('aria-checked', 'true')
    await userEvent.click(sw)

    expect(mockApi.updateCheckSettings).toHaveBeenCalledWith({ check_enabled: false })
    await waitFor(() => expect(sw).toHaveAttribute('aria-checked', 'false'))
    // email can't be on without the check
    expect(screen.getByRole('switch', { name: 'Email me about new releases' })).toBeDisabled()
  })

  it('turns only the email off', async () => {
    mockApi.updateStatus.mockResolvedValue(status())
    mockApi.updateCheckSettings.mockResolvedValue(status({ email_enabled: false }))
    render(<UpdatesPage />)

    await userEvent.click(await screen.findByRole('switch', { name: 'Email me about new releases' }))
    expect(mockApi.updateCheckSettings).toHaveBeenCalledWith({ email_enabled: false })
  })

  it('shows a switch locked by config.yaml as disabled, with the reason', async () => {
    mockApi.updateStatus.mockResolvedValue(status({ check_enabled: false, email_enabled: false, check_locked: true, email_locked: true }))
    render(<UpdatesPage />)

    const sw = await screen.findByRole('switch', { name: 'Check daily for new releases' })
    expect(sw).toBeDisabled()
    expect(screen.getByText(/Locked off in \/etc\/vectis\/config\.yaml/)).toBeInTheDocument()
  })

  it('hides the switches until the migration has run', async () => {
    mockApi.updateStatus.mockResolvedValue(status({ switchable: false }))
    render(<UpdatesPage />)

    await screen.findByText('Release Check')
    expect(screen.queryByRole('switch')).not.toBeInTheDocument()
  })
})

describe('Updates page apply', () => {
  const plan = { id: 'p1', created_at: '', config_hash: '', changes: [], migrations_up: 0 }

  beforeEach(() => {
    vi.spyOn(window, 'confirm').mockReturnValue(true)
    mockApi.updateStatus.mockResolvedValue(status())
  })
  afterEach(() => { vi.restoreAllMocks() })

  it('offers nothing to apply when the plan has no changes', async () => {
    mockApi.orchestratorPlan.mockResolvedValue(plan)
    render(<UpdatesPage />)
    await userEvent.click(await screen.findByRole('button', { name: 'Plan Update' }))
    expect(await screen.findByText(/no changes needed, all services are up to date/)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Apply Update' })).toBeDisabled()
  })

  it('can apply a plan that only changes the database', async () => {
    mockApi.orchestratorPlan.mockResolvedValue({ ...plan, migrations_up: 1 })
    render(<UpdatesPage />)
    await userEvent.click(await screen.findByRole('button', { name: 'Plan Update' }))
    expect(await screen.findByText(/Plan generated successfully/)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Apply Update' })).toBeEnabled()
  })

  it('says so when there is no plan', async () => {
    mockApi.orchestratorApply.mockRejectedValue(new ApiError('NO_PLAN', 'There is nothing to install', 409))
    render(<UpdatesPage />)
    await userEvent.click(await screen.findByRole('button', { name: 'Apply Update' }))
    expect(await screen.findByText('There is nothing to install')).toBeInTheDocument()
  })
})

describe('Updates page rollback', () => {
  const clickRollback = async () => {
    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime })
    render(<UpdatesPage />)
    await user.click(await screen.findByRole('button', { name: 'Rollback' }))
  }

  beforeEach(() => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    vi.spyOn(window, 'confirm').mockReturnValue(true)
    mockApi.updateStatus.mockResolvedValue(status())
    mockApi.orchestratorRollback.mockResolvedValue({ status: 'running', job_id: 'j1' })
  })
  afterEach(() => { vi.useRealTimers(); vi.restoreAllMocks() })

  it('reports success only when the rollback is over, although the API is away meanwhile', async () => {
    await clickRollback()
    await waitFor(() => expect(screen.getByRole('button', { name: 'Rolling back...' })).toBeDisabled())
    expect(screen.queryByText(/Rollback completed/)).not.toBeInTheDocument()

    mockApi.orchestratorStatus.mockResolvedValue({ state: 'rolling_back' })
    await vi.advanceTimersByTimeAsync(2100)
    mockApi.orchestratorStatus.mockRejectedValue(new Error('Bad Gateway'))
    await vi.advanceTimersByTimeAsync(4100)
    expect(screen.queryByText(/Rollback completed/)).not.toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Plan Update' })).toBeDisabled()

    mockApi.orchestratorStatus.mockResolvedValue({ state: 'idle' })
    await vi.advanceTimersByTimeAsync(2100)
    expect(await screen.findByText('Rollback completed. The server runs the previous version again.')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Rollback' })).toBeEnabled()
  })

  it('shows why a rollback failed', async () => {
    await clickRollback()
    mockApi.orchestratorStatus.mockResolvedValue({ state: 'failed', error: 'rollback health check: api is not healthy' })
    await vi.advanceTimersByTimeAsync(2100)
    expect(await screen.findByText('Rollback failed: rollback health check: api is not healthy')).toBeInTheDocument()
    expect(screen.queryByText(/Rollback completed/)).not.toBeInTheDocument()
  })

  it('asks again if the database has to go back too', async () => {
    const lost = 'The update changed the structure of the database. Accounts that were changed since then are lost'
    mockApi.orchestratorRollback.mockImplementation(async restoreDatabase => {
      if (!restoreDatabase) throw new ApiError('DATABASE_RESTORE', lost, 409)
      return { status: 'running', job_id: 'j1' }
    })
    const confirm = vi.mocked(window.confirm).mockReturnValueOnce(true).mockReturnValueOnce(false)
    await clickRollback()
    await waitFor(() => expect(confirm).toHaveBeenCalledTimes(2))
    expect(confirm).toHaveBeenLastCalledWith(`${lost}.\n\nRoll back and restore the database?`)
    const button = await screen.findByRole('button', { name: 'Rollback' })
    expect(button).toBeEnabled()
    expect(mockApi.orchestratorRollback).toHaveBeenCalledTimes(1)
    expect(screen.queryByText(new RegExp(lost))).not.toBeInTheDocument()

    await userEvent.setup({ advanceTimers: vi.advanceTimersByTime }).click(button)
    expect(await screen.findByRole('button', { name: 'Rolling back...' })).toBeDisabled()
    expect(mockApi.orchestratorRollback).toHaveBeenLastCalledWith(true)
  })

  it('shows why a rollback could not start', async () => {
    mockApi.orchestratorRollback.mockRejectedValue(new ApiError('ROLLBACK_NOT_POSSIBLE', 'There is no update to roll back', 409))
    await clickRollback()
    expect(await screen.findByText('There is no update to roll back')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Rollback' })).toBeEnabled()
  })
})
