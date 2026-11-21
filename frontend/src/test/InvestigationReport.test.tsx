import { describe, it, expect } from 'vitest'
import { render, screen } from '@testing-library/react'
import InvestigationReport from '../features/investigate/InvestigationReport'
import type { InvestigationResult } from '../types'

describe('InvestigationReport (Task 30)', () => {
  const fullResult: InvestigationResult = {
    id: 'test-inv-001',
    analyzed_at: '2024-03-15T12:00:00Z',
    verdict: 'malicious',
    risk_level: 'critical',
    confidence: 'high',
    risk_score: 85,
    signals: [
      {
        id: 'SIG_HOMOGLYPH',
        label: 'Homoglyph domain',
        weight: 30,
        evidence: 'Target contains Cyrillic a',
      },
      {
        id: 'SIG_URGENT',
        label: 'Urgent language',
        weight: 15,
        evidence: 'Suspension imminent',
      },
    ],
    mitre_mappings: [
      {
        technique_id: 'T1566.002',
        technique_name: 'Spearphishing Link',
        tactic: 'Initial Access',
        evidence: 'SIG_HOMOGLYPH',
      },
    ],
    iocs: [
      { type: 'domain', value: 'paypa1.com' },
      { type: 'url', value: 'https://paypa1.com/login' },
    ],
    summary: 'Executive investigation summary text describing critical attack indicators.',
    recommended_actions: [
      'Quarantine email immediately',
      'Block sender domain',
      'Report incident to CERT',
    ],
  }

  it('renders all sections and sub-components accurately', () => {
    const { container } = render(<InvestigationReport result={fullResult} />)

    // Badges and metadata
    expect(screen.getByText(/malicious/i)).toBeInTheDocument()
    expect(screen.getByText(/critical risk/i)).toBeInTheDocument()
    expect(screen.getByText(/Confidence: high/i)).toBeInTheDocument()
    expect(screen.getByText(/ID: test-inv-001/i)).toBeInTheDocument()

    // Gauge score
    expect(screen.getByText('85')).toBeInTheDocument()

    // Summary & Actions
    expect(screen.getByText(fullResult.summary)).toBeInTheDocument()
    expect(screen.getByText('Quarantine email immediately')).toBeInTheDocument()
    expect(screen.getByText('Block sender domain')).toBeInTheDocument()

    // Signals
    expect(screen.getByText('Homoglyph domain')).toBeInTheDocument()
    expect(screen.getByText('+30 pts')).toBeInTheDocument()

    // MITRE
    expect(screen.getByText('T1566.002')).toBeInTheDocument()
    expect(screen.getByText('Spearphishing Link')).toBeInTheDocument()

    // IOCs
    expect(screen.getByText('paypa1.com')).toBeInTheDocument()
    expect(screen.getByText('https://paypa1.com/login')).toBeInTheDocument()

    // Assert strictly no anchors in report body (all IOCs/evidence are safe plaintext)
    expect(container.querySelectorAll('a').length).toBe(0)
  })
})
