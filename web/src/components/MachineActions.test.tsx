import { describe, it, expect, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MachineActions } from './MachineActions'
import type { Machine } from '../lib/types'

const machine: Machine = {
  id: 'aaaabbbb',
  owner_email: 'a@example.com',
  class: 'rtx4090-24g',
  team: '',
  created_at: '',
  state: 'pending',
  node_name: 'scav-aaaabbbb-1',
}

function actions(overrides: Partial<Parameters<typeof MachineActions>[0]> = {}) {
  const props = {
    machine,
    admin: false,
    approve: vi.fn().mockResolvedValue(undefined),
    retire: vi.fn().mockResolvedValue(undefined),
    newToken: vi.fn().mockResolvedValue('scav_newtoken'),
    onToken: vi.fn(),
    onChanged: vi.fn(),
    ...overrides,
  }
  render(<MachineActions {...props} />)
  return props
}

describe('MachineActions', () => {
  it('gives the owner a new join token and nothing an admin does', async () => {
    const p = actions()
    expect(screen.queryByRole('button', { name: 'Retire' })).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Approve' })).not.toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'New join token' }))
    expect(p.newToken).toHaveBeenCalledWith('aaaabbbb')
    expect(p.onToken).toHaveBeenCalledWith('aaaabbbb', 'scav_newtoken')
  })

  it('retires only after the admin confirms', async () => {
    const p = actions({ admin: true })
    await userEvent.click(screen.getByRole('button', { name: 'Retire' }))
    expect(await screen.findByText('Retire machine aaaabbbb?')).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Cancel' }))
    expect(p.retire).not.toHaveBeenCalled()

    await userEvent.click(screen.getByRole('button', { name: 'Retire' }))
    await userEvent.click(await screen.findByRole('button', { name: 'Retire machine' }))
    expect(p.retire).toHaveBeenCalledWith('aaaabbbb')
    expect(p.onChanged).toHaveBeenCalled()
  })

  it('offers nothing for a retired machine', () => {
    actions({ admin: true, machine: { ...machine, retired_at: '2026-12-01T00:00:00Z', state: 'retired' } })
    expect(screen.queryAllByRole('button')).toHaveLength(0)
  })

  it('approves a pending machine for an admin', async () => {
    const p = actions({ admin: true })
    await userEvent.click(screen.getByRole('button', { name: 'Approve' }))
    expect(p.approve).toHaveBeenCalledWith('aaaabbbb')
  })
})
