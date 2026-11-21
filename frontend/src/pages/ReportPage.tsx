import React, { useEffect, useState } from 'react'
import { useParams, Link } from 'react-router-dom'
import { ArrowLeft, PlusCircle, AlertCircle, Loader2, FileQuestion } from 'lucide-react'
import { getAnalysisById } from '../services/api'
import type { InvestigationResult } from '../types'
import InvestigationReport from '../features/investigate/InvestigationReport'

export const ReportPage: React.FC = () => {
  const { id } = useParams<{ id: string }>()
  const [result, setResult] = useState<InvestigationResult | null>(null)
  const [isLoading, setIsLoading] = useState(Boolean(id))
  const [isNotFound, setIsNotFound] = useState(!id)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    if (!id) return

    let isMounted = true

    getAnalysisById(id)
      .then((data) => {
        if (isMounted) {
          setResult(data)
          setIsNotFound(false)
          setError(null)
          setIsLoading(false)
        }
      })
      .catch((err: unknown) => {
        if (isMounted) {
          if (err instanceof Error) {
            if (err.message.includes('404') || err.message.toLowerCase().includes('not found')) {
              setIsNotFound(true)
            } else {
              setError(err.message)
            }
          } else {
            setError('An error occurred while loading the report.')
          }
          setIsLoading(false)
        }
      })

    return () => {
      isMounted = false
    }
  }, [id])

  return (
    <div className="space-y-6">
      {/* Top Actions: Back to History and New Investigation */}
      <div className="flex items-center justify-between border-b border-gray-800 pb-4">
        <Link
          to="/history"
          className="inline-flex items-center space-x-1.5 text-xs font-mono text-cyan-400 hover:text-cyan-300 transition-colors"
        >
          <ArrowLeft className="w-3.5 h-3.5" />
          <span>Back to Investigation History</span>
        </Link>

        <Link
          to="/"
          className="inline-flex items-center space-x-1.5 px-3 py-1.5 rounded-lg bg-cyan-600/90 hover:bg-cyan-500 text-white text-xs font-medium transition-colors shadow-sm"
        >
          <PlusCircle className="w-3.5 h-3.5" />
          <span>New Investigation</span>
        </Link>
      </div>

      {/* Loading State */}
      {isLoading && (
        <div className="p-16 rounded-xl border border-gray-800 bg-[#111827] text-center space-y-3">
          <Loader2 className="w-8 h-8 animate-spin text-cyan-400 mx-auto" />
          <p className="text-sm font-mono text-gray-300">Retrieving investigation report from database...</p>
          <p className="text-xs font-mono text-gray-500">ID: {id}</p>
        </div>
      )}

      {/* 404 Not Found State */}
      {!isLoading && isNotFound && (
        <div className="p-16 rounded-xl border border-gray-800 bg-[#111827] text-center space-y-4 max-w-xl mx-auto">
          <div className="w-12 h-12 rounded-full bg-amber-950/60 border border-amber-800 flex items-center justify-center mx-auto text-amber-400">
            <FileQuestion className="w-6 h-6" />
          </div>
          <div>
            <h2 className="text-lg font-bold text-gray-200">Investigation Not Found</h2>
            <p className="text-xs font-mono text-gray-400 mt-1">
              No investigation with ID <code className="text-gray-300">{id}</code> exists in the database.
            </p>
          </div>
          <div className="pt-2">
            <Link
              to="/history"
              className="inline-flex items-center space-x-2 px-4 py-2 rounded-lg bg-gray-800 hover:bg-gray-700 text-gray-200 text-xs font-mono border border-gray-700"
            >
              <span>Return to History</span>
            </Link>
          </div>
        </div>
      )}

      {/* Generic Error State */}
      {!isLoading && !isNotFound && error && (
        <div className="p-12 rounded-xl border border-red-800/60 bg-red-950/20 text-center space-y-4 max-w-xl mx-auto">
          <div className="w-12 h-12 rounded-full bg-red-950 border border-red-800 flex items-center justify-center mx-auto text-red-400">
            <AlertCircle className="w-6 h-6" />
          </div>
          <div>
            <h2 className="text-lg font-bold text-red-300">Failed to Load Investigation Report</h2>
            <p className="text-xs font-mono text-red-400/80 mt-1">{error}</p>
          </div>
          <div className="pt-2">
            <Link
              to="/history"
              className="inline-flex items-center space-x-2 px-4 py-2 rounded-lg bg-gray-800 hover:bg-gray-700 text-gray-200 text-xs font-mono border border-gray-700"
            >
              <span>Back to History</span>
            </Link>
          </div>
        </div>
      )}

      {/* Success Report State */}
      {!isLoading && !isNotFound && !error && result && (
        <InvestigationReport result={result} />
      )}
    </div>
  )
}

export default ReportPage
