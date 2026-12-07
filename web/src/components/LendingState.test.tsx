import { describe, it, expect } from 'vitest'
import { render, screen } from '@testing-library/react'
import { LendingState } from './LendingState'
import type { Machine } from '../lib/types'

const machine: Machine = {
  id: 'aaaabbbb',
  owner_email: 'a@example.com',
  class: 'rtx4090-24g',
  team: 'team-a',
  created_at: '',
  state: 'active',
  node_name: 'scav-aaaabbbb-1',
  admin_hold: false,
  admin_note: '',
  desired_version: '',
  phase: 'lending',
  holds: [],
  last_report: '2026-12-06T12:00:05Z',
  lending: true,
  lending_reason: '',
}

describe('LendingState', () => {
  it('says a lending machine lends', () => {
    render(<LendingState machine={machine} />)
    expect(screen.getByText('lending')).toBeInTheDocument()
  })

  it("shows a held machine's reason and the admin's note", () => {
    render(
      <LendingState
        machine={{
          ...machine,
          admin_hold: true,
          admin_note: 'disk swap',
          phase: 'held',
          holds: ['admin'],
          lending: false,
          lending_reason: 'admin hold',
        }}
      />,
    )
    expect(screen.getByText('admin hold')).toBeInTheDocument()
    expect(screen.getByText('disk swap')).toBeInTheDocument()
    expect(screen.getByText('holds admin')).toBeInTheDocument()
  })

  it('says why a machine that never reported does not lend', () => {
    render(<LendingState machine={{ ...machine, phase: '', last_report: null, lending: false, lending_reason: 'not joined' }} />)
    expect(screen.getByText('not joined')).toBeInTheDocument()
    expect(screen.queryByText(/last report/)).not.toBeInTheDocument()
  })
})
