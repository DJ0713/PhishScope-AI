import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, waitFor, fireEvent } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import HistoryTable from '../features/history/HistoryTable'
import * as api from '../services/api'
import type { HistoryEntry } from '../types'

describe('HistoryTable (Task 30)', () => {
  beforeEach(() => {
    vi.clearAllMocks()
  })

  it('renders loading state then empty state when no history records exist', async () => {
    vi.spyOn(api, 'getHistory').mockResolvedValue([])

    render(
      <MemoryRouter>
        <HistoryTable />
      </MemoryRouter>
    )

    expect(screen.getByText(/Loading audit history/i)).toBeInTheDocument()

    await waitFor(() => {
      expect(screen.getByText(/No investigations recorded/i)).toBeInTheDocument()
    })
  })

  it('renders records in table with verdict, risk level, score, and report links', async () => {
    const mockEntries: HistoryEntry[] = [
      {
        id: 'uuid-1',
        analyzed_at: '2024-03-01T10:00:00Z',
        verdict: 'malicious',
        risk_level: 'critical',
        risk_score: 95,
        subject: 'URGENT: Verify account',
      },
      {
        id: 'uuid-2',
        analyzed_at: '2024-03-02T10:00:00Z',
        verdict: 'benign',
        risk_level: 'low',
        risk_score: 5,
        subject: 'Newsletter from Acme',
      },
    ]

    vi.spyOn(api, 'getHistory').mockResolvedValue(mockEntries)

    render(
      <MemoryRouter>
        <HistoryTable />
      </MemoryRouter>
    )

    await waitFor(() => {
      expect(screen.getByText('URGENT: Verify account')).toBeInTheDocument()
      expect(screen.getByText('Newsletter from Acme')).toBeInTheDocument()
      expect(screen.getByText(/^95 \/ 100$/)).toBeInTheDocument()
      expect(screen.getByText(/^5 \/ 100$/)).toBeInTheDocument()
    })

    const viewLinks = screen.getAllByRole('link', { name: /view report/i })
    expect(viewLinks.length).toBe(2)
    expect(viewLinks[0]).toHaveAttribute('href', '/history/uuid-1')
    expect(viewLinks[1]).toHaveAttribute('href', '/history/uuid-2')
  })

  it('handles API error state gracefully', async () => {
    vi.spyOn(api, 'getHistory').mockRejectedValue(new Error('Database query failure'))

    render(
      <MemoryRouter>
        <HistoryTable />
      </MemoryRouter>
    )

    await waitFor(() => {
      expect(screen.getByText(/Error Loading History/i)).toBeInTheDocument()
      expect(screen.getByText(/Database query failure/i)).toBeInTheDocument()
    })
  })

  it('triggers pagination when Next is clicked', async () => {
    const fullPageEntries: HistoryEntry[] = Array.from({ length: 25 }, (_, i) => ({
      id: `uuid-${i}`,
      analyzed_at: '2024-03-01T10:00:00Z',
      verdict: 'suspicious',
      risk_level: 'medium',
      risk_score: 40,
      subject: `Subject ${i}`,
    }))

    const getHistorySpy = vi.spyOn(api, 'getHistory').mockResolvedValue(fullPageEntries)

    render(
      <MemoryRouter>
        <HistoryTable />
      </MemoryRouter>
    )

    await waitFor(() => {
      expect(screen.getByText('Subject 0')).toBeInTheDocument()
    })

    const nextBtn = screen.getByRole('button', { name: /next/i })
    expect(nextBtn).toBeEnabled()
    fireEvent.click(nextBtn)

    await waitFor(() => {
      // Second page call: limit=25, offset=25
      expect(getHistorySpy).toHaveBeenCalledWith(25, 25)
    })
  })
})
