import { describe, it, expect, vi } from 'vitest'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { AddMachine } from './AddMachine'

const token = 'scav_abcdefghijklmnop'

describe('AddMachine', () => {
  it('shows the join token once, then forgets it', async () => {
    const create = vi.fn().mockResolvedValue({
      machine: { id: 'aaaabbbb', owner_email: 'a@example.com', class: 'rtx4090-24g', created_at: '', state: '', node_name: '' },
      token,
    })
    const onAdded = vi.fn()
    render(<AddMachine create={create} teams={['team-a', 'team-b']} onAdded={onAdded} />)

    await userEvent.type(screen.getByLabelText('Class'), 'rtx4090-24g')
    await userEvent.click(screen.getByRole('button', { name: 'Add machine' }))

    expect(create).toHaveBeenCalledWith('rtx4090-24g', '')
    expect(onAdded).toHaveBeenCalledOnce()
    expect(await screen.findByText(token)).toBeInTheDocument()
    expect(screen.getByText('Shown once. Valid for 15 minutes.')).toBeInTheDocument()

    await userEvent.click(screen.getByRole('button', { name: 'Done' }))
    expect(screen.queryByText(token)).not.toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Add machine' })).toBeInTheDocument()
  })

  it('sends the chosen team', async () => {
    const create = vi.fn().mockResolvedValue({ machine: {}, token })
    render(<AddMachine create={create} teams={['team-a', 'team-b']} onAdded={() => {}} />)

    await userEvent.type(screen.getByLabelText('Class'), 'rtx4090-24g')
    await userEvent.selectOptions(screen.getByLabelText('Team'), 'team-b')
    await userEvent.click(screen.getByRole('button', { name: 'Add machine' }))

    expect(create).toHaveBeenCalledWith('rtx4090-24g', 'team-b')
  })

  it('copies the token', async () => {
    const user = userEvent.setup()
    const writeText = vi.spyOn(navigator.clipboard, 'writeText').mockResolvedValue()
    const create = vi.fn().mockResolvedValue({ machine: {}, token })
    render(<AddMachine create={create} teams={['team-a']} onAdded={() => {}} />)

    await user.type(screen.getByLabelText('Class'), 'a100-80g')
    await user.click(screen.getByRole('button', { name: 'Add machine' }))
    await user.click(await screen.findByRole('button', { name: 'Copy' }))

    expect(writeText).toHaveBeenCalledWith(token)
  })

  it('says why the server refused', async () => {
    const create = vi.fn().mockRejectedValue(new Error('class must be a lowercase GPU class like rtx4090-24g'))
    render(<AddMachine create={create} teams={['team-a']} onAdded={() => {}} />)

    await userEvent.type(screen.getByLabelText('Class'), 'RTX')
    await userEvent.click(screen.getByRole('button', { name: 'Add machine' }))

    expect(await screen.findByText('class must be a lowercase GPU class like rtx4090-24g')).toBeInTheDocument()
  })
})
