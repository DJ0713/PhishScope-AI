import React, { useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { Mail, Globe, ArrowRight, Loader2, AlertCircle, ShieldAlert } from 'lucide-react'
import { analyzeSubmission } from '../../services/api'
import type { AnalysisRequest } from '../../types'

const MAX_EMAIL_BYTES = 10 * 1024 * 1024 // 10 MB
const MAX_URL_CHARS = 2048

type FormMode = 'email' | 'url'

export const SubmissionForm: React.FC = () => {
  const navigate = useNavigate()
  const [mode, setMode] = useState<FormMode>('email')
  const [emailContent, setEmailContent] = useState('')
  const [urlContent, setUrlContent] = useState('')
  const [validationError, setValidationError] = useState<string | null>(null)
  const [apiError, setApiError] = useState<string | null>(null)
  const [isLoading, setIsLoading] = useState(false)

  const handleModeChange = (newMode: FormMode) => {
    if (isLoading) return
    setMode(newMode)
    setValidationError(null)
    setApiError(null)
  }

  const validate = (): AnalysisRequest | null => {
    setValidationError(null)
    setApiError(null)

    if (mode === 'email') {
      const trimmed = emailContent.trim()
      if (!trimmed) {
        setValidationError('Email content is required. Paste raw headers and body or an .eml sample.')
        return null
      }

      // Check byte size in UTF-8
      const byteSize = new TextEncoder().encode(trimmed).length
      if (byteSize > MAX_EMAIL_BYTES) {
        setValidationError(
          `Email content exceeds the maximum allowed size of 10 MB (current size: ${(
            byteSize /
            (1024 * 1024)
          ).toFixed(2)} MB).`
        )
        return null
      }

      return { raw_email: trimmed }
    } else {
      const trimmed = urlContent.trim()
      if (!trimmed) {
        setValidationError('URL is required. Enter the suspicious target link.')
        return null
      }

      if (trimmed.length > MAX_URL_CHARS) {
        setValidationError(
          `URL exceeds the maximum allowed length of ${MAX_URL_CHARS} characters (current length: ${trimmed.length}).`
        )
        return null
      }

      // Basic protocol check (does not browse or visit)
      if (!trimmed.startsWith('http://') && !trimmed.startsWith('https://')) {
        setValidationError("URL must begin with 'http://' or 'https://'.")
        return null
      }

      return { url: trimmed }
    }
  }

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (isLoading) return

    const requestPayload = validate()
    if (!requestPayload) return

    setIsLoading(true)
    setApiError(null)

    try {
      const result = await analyzeSubmission(requestPayload)
      // Navigate to the individual report view using the returned ID
      navigate(`/history/${result.id}`)
    } catch (err: unknown) {
      if (err instanceof Error) {
        setApiError(err.message || 'An error occurred during analysis. Check server logs.')
      } else {
        setApiError('An unexpected error occurred during analysis.')
      }
    } finally {
      setIsLoading(false)
    }
  }

  return (
    <div className="bg-[#111827] border border-gray-800 rounded-xl shadow-2xl p-6 md:p-8 max-w-3xl mx-auto space-y-6">
      {/* Mode Switcher Tabs */}
      <div className="flex border-b border-gray-800">
        <button
          type="button"
          onClick={() => handleModeChange('email')}
          disabled={isLoading}
          className={`flex items-center space-x-2.5 pb-3 px-4 text-sm font-medium transition-colors border-b-2 -mb-px ${
            mode === 'email'
              ? 'border-cyan-500 text-cyan-400'
              : 'border-transparent text-gray-400 hover:text-gray-200 hover:border-gray-700'
          } ${isLoading ? 'cursor-not-allowed opacity-60' : 'cursor-pointer'}`}
        >
          <Mail className="w-4 h-4" />
          <span>Raw Email (.eml / headers + body)</span>
        </button>

        <button
          type="button"
          onClick={() => handleModeChange('url')}
          disabled={isLoading}
          className={`flex items-center space-x-2.5 pb-3 px-4 text-sm font-medium transition-colors border-b-2 -mb-px ${
            mode === 'url'
              ? 'border-cyan-500 text-cyan-400'
              : 'border-transparent text-gray-400 hover:text-gray-200 hover:border-gray-700'
          } ${isLoading ? 'cursor-not-allowed opacity-60' : 'cursor-pointer'}`}
        >
          <Globe className="w-4 h-4" />
          <span>Suspicious URL</span>
        </button>
      </div>

      <form onSubmit={handleSubmit} className="space-y-6">
        {mode === 'email' ? (
          <div className="space-y-2">
            <div className="flex items-center justify-between text-xs text-gray-400">
              <label htmlFor="email-input" className="font-mono uppercase tracking-wider text-gray-300">
                Email Content
              </label>
              <span>Max 10 MB</span>
            </div>
            <textarea
              id="email-input"
              value={emailContent}
              onChange={(e) => setEmailContent(e.target.value)}
              disabled={isLoading}
              rows={12}
              placeholder="Paste raw email source here (headers, MIME parts, and body text)..."
              className="w-full bg-[#0a0e17] border border-gray-800 rounded-lg p-3.5 text-sm font-mono text-gray-200 placeholder-gray-600 focus:outline-none focus:border-cyan-500/80 focus:ring-1 focus:ring-cyan-500/80 disabled:opacity-50 resize-y"
            />
            <p className="text-xs text-gray-500">
              Include Received, From, Reply-To, Authentication-Results, and MIME body for full multi-agent triage.
            </p>
          </div>
        ) : (
          <div className="space-y-2">
            <div className="flex items-center justify-between text-xs text-gray-400">
              <label htmlFor="url-input" className="font-mono uppercase tracking-wider text-gray-300">
                Target URL
              </label>
              <span>Max 2048 chars</span>
            </div>
            <div className="relative">
              <input
                id="url-input"
                type="text"
                value={urlContent}
                onChange={(e) => setUrlContent(e.target.value)}
                disabled={isLoading}
                placeholder="https://example.com/login?suspicious=1"
                className="w-full bg-[#0a0e17] border border-gray-800 rounded-lg py-3 px-4 text-sm font-mono text-gray-200 placeholder-gray-600 focus:outline-none focus:border-cyan-500/80 focus:ring-1 focus:ring-cyan-500/80 disabled:opacity-50"
              />
            </div>
            <div className="flex items-center space-x-1.5 text-xs text-gray-500">
              <ShieldAlert className="w-3.5 h-3.5 text-cyan-500" />
              <span>Safe analysis: PhishScope parses URL structure statically without connecting directly.</span>
            </div>
          </div>
        )}

        {/* Validation or API Errors */}
        {validationError && (
          <div className="flex items-start space-x-3 p-3.5 rounded-lg bg-red-950/40 border border-red-800/60 text-red-300 text-sm">
            <AlertCircle className="w-5 h-5 flex-shrink-0 mt-0.5 text-red-400" />
            <span>{validationError}</span>
          </div>
        )}

        {apiError && (
          <div className="flex items-start space-x-3 p-3.5 rounded-lg bg-red-950/40 border border-red-800/60 text-red-300 text-sm">
            <AlertCircle className="w-5 h-5 flex-shrink-0 mt-0.5 text-red-400" />
            <span>{apiError}</span>
          </div>
        )}

        {/* Submit Actions */}
        <div className="flex items-center justify-between pt-2">
          <div className="text-xs text-gray-500 font-mono">
            {isLoading ? 'Running multi-agent pipeline...' : 'Ready for analysis'}
          </div>

          <button
            type="submit"
            disabled={isLoading}
            className="flex items-center space-x-2 px-5 py-2.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white font-medium text-sm transition-all focus:outline-none focus:ring-2 focus:ring-cyan-400 focus:ring-offset-2 focus:ring-offset-[#111827] disabled:opacity-50 disabled:cursor-not-allowed shadow-lg shadow-cyan-950/50"
          >
            {isLoading ? (
              <>
                <Loader2 className="w-4 h-4 animate-spin text-white" />
                <span>Analyzing Evidence...</span>
              </>
            ) : (
              <>
                <span>Run Investigation</span>
                <ArrowRight className="w-4 h-4" />
              </>
            )}
          </button>
        </div>
      </form>
    </div>
  )
}

export default SubmissionForm
