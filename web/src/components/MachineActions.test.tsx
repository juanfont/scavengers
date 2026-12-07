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
  admin_hold: false,
  admin_note: '',
  desired_version: '',
}

function actions(overrides: Partial<Parameters<typeof MachineActions>[0]> = {}) {
  const props = {
    machine,
    admin: false,
    approve: vi.fn().mockResolvedValue(undefined),
    retire: vi.fn().mockResolvedValue(undefined),
    hold: vi.fn().mockResolvedValue(undefined),
    release: vi.fn().mockResolvedValue(undefined),
    update: vi.fn().mockResolvedValue(undefined),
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
    expect(screen.queryByRole('button', { name: 'Hold' })).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Release' })).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Update' })).not.toBeInTheDocument()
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

  it('holds with a note only after the admin confirms', async () => {
    const p = actions({ admin: true, machine: { ...machine, state: 'active' } })
    expect(screen.queryByRole('button', { name: 'Release' })).not.toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Hold' }))
    expect(await screen.findByText('Hold machine aaaabbbb?')).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Cancel' }))
    expect(p.hold).not.toHaveBeenCalled()

    await userEvent.click(screen.getByRole('button', { name: 'Hold' }))
    await userEvent.type(await screen.findByLabelText('Note'), 'disk swap')
    await userEvent.click(screen.getByRole('button', { name: 'Hold machine' }))
    expect(p.hold).toHaveBeenCalledWith('aaaabbbb', 'disk swap')
    expect(p.onChanged).toHaveBeenCalled()
  })

  it('releases a held machine only after the admin confirms', async () => {
    const p = actions({ admin: true, machine: { ...machine, state: 'active', admin_hold: true, admin_note: 'disk swap' } })
    expect(screen.queryByRole('button', { name: 'Hold' })).not.toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Release' }))
    expect(await screen.findByText('Release machine aaaabbbb?')).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Release machine' }))
    expect(p.release).toHaveBeenCalledWith('aaaabbbb')
    expect(p.onChanged).toHaveBeenCalled()
  })

  it('updates an active machine only after the admin confirms', async () => {
    const p = actions({ admin: true, machine: { ...machine, state: 'active' } })
    await userEvent.click(screen.getByRole('button', { name: 'Update' }))
    expect(await screen.findByText('Update machine aaaabbbb?')).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Cancel' }))
    expect(p.update).not.toHaveBeenCalled()

    await userEvent.click(screen.getByRole('button', { name: 'Update' }))
    await userEvent.click(await screen.findByRole('button', { name: 'Update machine' }))
    expect(p.update).toHaveBeenCalledWith('aaaabbbb')
    expect(p.onChanged).toHaveBeenCalled()
  })

  it('offers no update before the machine is active', () => {
    actions({ admin: true })
    expect(screen.queryByRole('button', { name: 'Update' })).not.toBeInTheDocument()
  })
})
