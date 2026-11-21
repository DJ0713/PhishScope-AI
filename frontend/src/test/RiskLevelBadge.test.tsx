import { describe, it, expect } from 'vitest'
import { render, screen } from '@testing-library/react'
import RiskLevelBadge from '../components/RiskLevelBadge'
import type { RiskLevel } from '../types'

describe('RiskLevelBadge (Task 30.5)', () => {
  const levels: RiskLevel[] = ['low', 'medium', 'high', 'critical']

  it.each(levels)('renders distinct badge for risk level %s', (level) => {
    render(<RiskLevelBadge level={level} />)
    expect(screen.getByText(new RegExp(`${level} risk`, 'i'))).toBeInTheDocument()
  })

  it('renders critical risk with red styling', () => {
    render(<RiskLevelBadge level="critical" />)
    const badge = screen.getByText(/critical risk/i)
    expect(badge).toHaveClass('text-red-400')
  })

  it('renders low risk with green styling', () => {
    render(<RiskLevelBadge level="low" />)
    const badge = screen.getByText(/low risk/i)
    expect(badge).toHaveClass('text-emerald-400')
  })
})
