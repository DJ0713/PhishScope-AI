import { describe, it, expect } from 'vitest'
import { render, screen } from '@testing-library/react'
import RiskScoreGauge from '../components/RiskScoreGauge'

describe('RiskScoreGauge (Task 30.3)', () => {
  it('renders score of 0 without error and displays severity label', () => {
    render(<RiskScoreGauge score={0} />)
    expect(screen.getByText('0')).toBeInTheDocument()
    expect(screen.getByText(/LOW SEVERITY/i)).toBeInTheDocument()
  })

  it('renders score of 100 without error and displays critical severity label', () => {
    render(<RiskScoreGauge score={100} />)
    expect(screen.getByText('100')).toBeInTheDocument()
    expect(screen.getByText(/CRITICAL SEVERITY/i)).toBeInTheDocument()
  })

  it('clamps values above 100 to 100', () => {
    render(<RiskScoreGauge score={150} />)
    expect(screen.getByText('100')).toBeInTheDocument()
    expect(screen.queryByText('150')).not.toBeInTheDocument()
  })

  it('clamps values below 0 to 0', () => {
    render(<RiskScoreGauge score={-25} />)
    expect(screen.getByText('0')).toBeInTheDocument()
    expect(screen.queryByText('-25')).not.toBeInTheDocument()
  })

  it('displays medium severity for score 35', () => {
    render(<RiskScoreGauge score={35} />)
    expect(screen.getByText('35')).toBeInTheDocument()
    expect(screen.getByText(/MEDIUM SEVERITY/i)).toBeInTheDocument()
  })
})
