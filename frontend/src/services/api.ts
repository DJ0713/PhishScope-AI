/**
 * Centralised Axios instance for PhishScope AI.
 *
 * All HTTP requests to the backend must go through this module.
 * Never construct or call backend URLs directly in components or hooks.
 *
 * The base URL is intentionally left as an empty string so that the Vite dev
 * proxy handles /api → http://127.0.0.1:8000 rewrites.  In production, set
 * VITE_API_BASE_URL to the full backend origin.
 */

import axios, { type AxiosResponse } from 'axios'
import type {
  AnalysisRequest,
  InvestigationResult,
  ApiError,
  HistoryEntry,
} from '../types'

// ── Axios instance ────────────────────────────────────────────────────────────

const client = axios.create({
  baseURL: import.meta.env.VITE_API_BASE_URL ?? '',
  headers: {
    'Content-Type': 'application/json',
    Accept: 'application/json',
  },
  // Align with backend SAFE_FETCH_TIMEOUT_SECONDS default; give a bit of room
  // for the full analysis pipeline on top.
  timeout: 30_000,
})

// ── Response interceptor — normalise errors ───────────────────────────────────

client.interceptors.response.use(
  (response) => response,
  (error: unknown) => {
    if (axios.isAxiosError(error) && error.response) {
      // Surface the backend detail string when available.
      const data = error.response.data as Partial<ApiError>
      const message = data.detail ?? error.message
      return Promise.reject(new Error(message))
    }
    return Promise.reject(error)
  },
)

// ── Health ────────────────────────────────────────────────────────────────────

export async function getHealth(): Promise<{ status: string; version: string }> {
  const res: AxiosResponse<{ status: string; version: string }> =
    await client.get('/health')
  return res.data
}

// ── Analysis ──────────────────────────────────────────────────────────────────

/**
 * Submit an email or URL for analysis.
 *
 * Security note: the caller must never pre-process or visit a URL before
 * passing it here. The backend SafeFetchProxy is the only code allowed to
 * make outbound connections to untrusted URLs.
 */
export async function analyzeSubmission(request: AnalysisRequest): Promise<InvestigationResult> {
  if (!request.raw_email && !request.url) {
    throw new Error('Provide either raw_email or url.')
  }
  if (request.raw_email && request.url) {
    throw new Error('Provide raw_email or url — not both.')
  }
  const res: AxiosResponse<InvestigationResult> = await client.post(
    '/api/v1/analyze',
    request,
  )
  return res.data
}

// ── History ───────────────────────────────────────────────────────────────────

/**
 * Retrieve past analysis summaries, newest first.
 * @param limit  Maximum number of rows (default 50).
 * @param offset Pagination offset (default 0).
 */
export async function getHistory(limit = 50, offset = 0): Promise<HistoryEntry[]> {
  const res: AxiosResponse<HistoryEntry[]> = await client.get('/api/v1/history', {
    params: { limit, offset },
  })
  return res.data
}

/**
 * Retrieve the full analysis report for a single past run.
 */
export async function getAnalysisById(id: string): Promise<InvestigationResult> {
  const res: AxiosResponse<InvestigationResult> = await client.get(
    `/api/v1/history/${encodeURIComponent(id)}`,
  )
  return res.data
}

export default client
