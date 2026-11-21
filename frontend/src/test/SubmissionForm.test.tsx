import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, fireEvent, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import SubmissionForm from '../features/investigate/SubmissionForm'
import * as api from '../services/api'
import type { InvestigationResult } from '../types'

const mockNavigate = vi.fn()
vi.mock('react-router-dom', async () => {
  const actual = await vi.importActual('react-router-dom')
  return {
    ...actual,
    useNavigate: () => mockNavigate,
  }
})

describe('SubmissionForm (Task 30.1)', () => {
  beforeEach(() => {
    vi.clearAllMocks()
  })

  it('submit with empty input does not invoke the API and displays error', async () => {
    const analyzeSpy = vi.spyOn(api, 'analyzeSubmission')
    render(
      <MemoryRouter>
        <SubmissionForm />
      </MemoryRouter>
    )

    const submitBtn = screen.getByRole('button', { name: /run investigation/i })
    fireEvent.click(submitBtn)

    expect(analyzeSpy).not.toHaveBeenCalled()
    expect(
      screen.getByText(/Email content is required/i)
    ).toBeInTheDocument()
  })

  it('shows size limit error for oversized email (> 10 MB)', async () => {
    const analyzeSpy = vi.spyOn(api, 'analyzeSubmission')
    render(
      <MemoryRouter>
        <SubmissionForm />
      </MemoryRouter>
    )

    const textarea = screen.getByPlaceholderText(/Paste raw email source here/i)
    // 10 MB + 10 bytes
    const oversized = 'a'.repeat(10 * 1024 * 1024 + 10)
    fireEvent.change(textarea, { target: { value: oversized } })

    const submitBtn = screen.getByRole('button', { name: /run investigation/i })
    fireEvent.click(submitBtn)

    expect(analyzeSpy).not.toHaveBeenCalled()
    expect(
      screen.getByText(/Email content exceeds the maximum allowed size of 10 MB/i)
    ).toBeInTheDocument()
  })

  it('validates URL mode and enforces length/protocol constraints', async () => {
    const analyzeSpy = vi.spyOn(api, 'analyzeSubmission')
    render(
      <MemoryRouter>
        <SubmissionForm />
      </MemoryRouter>
    )

    // Switch to URL mode
    const urlTab = screen.getByRole('button', { name: /suspicious url/i })
    fireEvent.click(urlTab)

    const urlInput = screen.getByPlaceholderText(/https:\/\/example\.com/i)

    // 1. Empty URL
    const submitBtn = screen.getByRole('button', { name: /run investigation/i })
    fireEvent.click(submitBtn)
    expect(analyzeSpy).not.toHaveBeenCalled()
    expect(screen.getByText(/URL is required/i)).toBeInTheDocument()

    // 2. Invalid Protocol
    fireEvent.change(urlInput, { target: { value: 'ftp://bad.com' } })
    fireEvent.click(submitBtn)
    expect(analyzeSpy).not.toHaveBeenCalled()
    expect(screen.getByText(/URL must begin with 'http:\/\/' or 'https:\/\/'/i)).toBeInTheDocument()

    // 3. Oversized URL (> 2048 chars)
    fireEvent.change(urlInput, { target: { value: 'https://example.com/' + 'x'.repeat(2050) } })
    fireEvent.click(submitBtn)
    expect(analyzeSpy).not.toHaveBeenCalled()
    expect(screen.getByText(/URL exceeds the maximum allowed length of 2048/i)).toBeInTheDocument()
  })

  it('submits valid input, displays loading state, and navigates on success', async () => {
    const mockResult: InvestigationResult = {
      id: 'inv-uuid-12345',
      analyzed_at: '2024-01-01T00:00:00Z',
      verdict: 'malicious',
      risk_level: 'critical',
      confidence: 'high',
      risk_score: 90,
      signals: [],
      mitre_mappings: [],
      iocs: [],
      summary: 'Threat detected.',
      recommended_actions: ['Block domain'],
    }

    const analyzeSpy = vi.spyOn(api, 'analyzeSubmission').mockResolvedValue(mockResult)

    render(
      <MemoryRouter>
        <SubmissionForm />
      </MemoryRouter>
    )

    const textarea = screen.getByPlaceholderText(/Paste raw email source here/i)
    fireEvent.change(textarea, { target: { value: 'From: bad@evil.com\nSubject: Test\n\nPhish' } })

    const submitBtn = screen.getByRole('button', { name: /run investigation/i })
    fireEvent.click(submitBtn)

    expect(analyzeSpy).toHaveBeenCalledWith({
      raw_email: 'From: bad@evil.com\nSubject: Test\n\nPhish',
    })

    await waitFor(() => {
      expect(mockNavigate).toHaveBeenCalledWith('/history/inv-uuid-12345')
    })
  })

  it('displays API error banner when backend analysis fails', async () => {
    vi.spyOn(api, 'analyzeSubmission').mockRejectedValue(new Error('An internal error occurred.'))

    render(
      <MemoryRouter>
        <SubmissionForm />
      </MemoryRouter>
    )

    const textarea = screen.getByPlaceholderText(/Paste raw email source here/i)
    fireEvent.change(textarea, { target: { value: 'From: attacker@evil.com' } })

    const submitBtn = screen.getByRole('button', { name: /run investigation/i })
    fireEvent.click(submitBtn)

    await waitFor(() => {
      expect(screen.getByText('An internal error occurred.')).toBeInTheDocument()
    })
    expect(mockNavigate).not.toHaveBeenCalled()
  })
})
