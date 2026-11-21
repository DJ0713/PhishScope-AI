import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import ReportPage from '../pages/ReportPage'
import * as api from '../services/api'
import type { InvestigationResult } from '../types'

describe('ReportPage (Task 30)', () => {
  beforeEach(() => {
    vi.clearAllMocks()
  })

  it('renders loading state and then full report on successful API response', async () => {
    const mockReport: InvestigationResult = {
      id: 'target-uuid-999',
      analyzed_at: '2024-03-01T12:00:00Z',
      verdict: 'malicious',
      risk_level: 'critical',
      confidence: 'high',
      risk_score: 80,
      signals: [],
      mitre_mappings: [],
      iocs: [],
      summary: 'Report successfully loaded from database.',
      recommended_actions: ['Block domain'],
    }

    vi.spyOn(api, 'getAnalysisById').mockResolvedValue(mockReport)

    render(
      <MemoryRouter initialEntries={['/history/target-uuid-999']}>
        <Routes>
          <Route path="/history/:id" element={<ReportPage />} />
        </Routes>
      </MemoryRouter>
    )

    expect(screen.getByText(/Retrieving investigation report/i)).toBeInTheDocument()

    await waitFor(() => {
      expect(screen.getByText('Report successfully loaded from database.')).toBeInTheDocument()
      expect(screen.getByText(/target-uuid-999/i)).toBeInTheDocument()
      expect(screen.getByText(/malicious/i)).toBeInTheDocument()
    })
  })

  it('renders 404 Not Found card when investigation ID does not exist', async () => {
    vi.spyOn(api, 'getAnalysisById').mockRejectedValue(
      new Error("Investigation with ID 'missing-uuid' was not found (404).")
    )

    render(
      <MemoryRouter initialEntries={['/history/missing-uuid']}>
        <Routes>
          <Route path="/history/:id" element={<ReportPage />} />
        </Routes>
      </MemoryRouter>
    )

    await waitFor(() => {
      expect(screen.getByText(/Investigation Not Found/i)).toBeInTheDocument()
      expect(screen.getByText(/missing-uuid/i)).toBeInTheDocument()
      expect(screen.getByRole('link', { name: /return to history/i })).toBeInTheDocument()
    })
  })

  it('renders generic error state when API call encounters server error', async () => {
    vi.spyOn(api, 'getAnalysisById').mockRejectedValue(new Error('Internal server error 500'))

    render(
      <MemoryRouter initialEntries={['/history/err-uuid']}>
        <Routes>
          <Route path="/history/:id" element={<ReportPage />} />
        </Routes>
      </MemoryRouter>
    )

    await waitFor(() => {
      expect(screen.getByText(/Failed to Load Investigation Report/i)).toBeInTheDocument()
      expect(screen.getByText(/Internal server error 500/i)).toBeInTheDocument()
    })
  })
})
