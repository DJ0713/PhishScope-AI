import { describe, it, expect } from 'vitest'
import { render, screen } from '@testing-library/react'
import VerdictBadge from '../components/VerdictBadge'
import type { Verdict } from '../types'

describe('VerdictBadge (Task 30.4)', () => {
  const verdicts: Verdict[] = ['benign', 'suspicious', 'malicious', 'inconclusive']

  it.each(verdicts)('renders distinct badge for verdict %s without anchor tags', (v) => {
    const { container } = render(<VerdictBadge verdict={v} />)

    // Check textual presence
    expect(screen.getByText(new RegExp(v, 'i'))).toBeInTheDocument()

    // Assert strictly no anchor tags exist
    const anchors = container.querySelectorAll('a')
    expect(anchors.length).toBe(0)
  })

  it('applies appropriate semantic color styling for malicious', () => {
    render(<VerdictBadge verdict="malicious" />)
    const textNode = screen.getByText(/malicious/i)
    const badge = textNode.parentElement
    expect(badge).toHaveClass('text-red-300')
  })

  it('applies appropriate semantic color styling for benign', () => {
    render(<VerdictBadge verdict="benign" />)
    const textNode = screen.getByText(/benign/i)
    const badge = textNode.parentElement
    expect(badge).toHaveClass('text-emerald-400')
  })

  it('applies appropriate semantic color styling for suspicious', () => {
    render(<VerdictBadge verdict="suspicious" />)
    const textNode = screen.getByText(/suspicious/i)
    const badge = textNode.parentElement
    expect(badge).toHaveClass('text-amber-300')
  })
})
