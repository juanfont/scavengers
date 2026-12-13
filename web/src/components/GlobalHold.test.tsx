import { describe, it, expect, vi } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import { GlobalHold } from './GlobalHold'

describe('GlobalHold', () => {
  it('says lending is paused while the hold is on', async () => {
    render(<GlobalHold read={vi.fn().mockResolvedValue({ hold: true })} />)
    expect(
      await screen.findByText('Lending is paused on every machine. An admin ran scav-server hold --all.'),
    ).toBeInTheDocument()
  })

  it('shows nothing while the hold is off', async () => {
    const read = vi.fn().mockResolvedValue({ hold: false })
    const { container } = render(<GlobalHold read={read} />)
    await waitFor(() => expect(read).toHaveBeenCalled())
    expect(container).toBeEmptyDOMElement()
  })

  it('shows an error when the hold cannot be read', async () => {
    render(<GlobalHold read={vi.fn().mockRejectedValue(new Error('500'))} />)
    expect(await screen.findByText('Could not read the global hold.')).toBeInTheDocument()
  })
})
