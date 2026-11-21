import React, { useEffect, useState } from 'react'
import type { HistoryEntry } from '../../types'
import { getHistory } from '../../services/api'
import HistoryRow from './HistoryRow'
import { RotateCcw, ChevronLeft, ChevronRight, Loader2, AlertCircle, Database } from 'lucide-react'

const PAGE_SIZE = 25

export const HistoryTable: React.FC = () => {
  const [entries, setEntries] = useState<HistoryEntry[]>([])
  const [page, setPage] = useState(0)
  const [loadingState, setLoadingState] = useState<{ isLoading: boolean; error: string | null }>({
    isLoading: true,
    error: null,
  })
  const [refreshTrigger, setRefreshTrigger] = useState(0)

  useEffect(() => {
    let isCancelled = false

    getHistory(PAGE_SIZE, page * PAGE_SIZE)
      .then((data) => {
        if (!isCancelled) {
          setEntries(data)
          setLoadingState({ isLoading: false, error: null })
        }
      })
      .catch((err: unknown) => {
        if (!isCancelled) {
          const errMsg = err instanceof Error ? err.message : 'An unexpected error occurred.'
          setLoadingState({ isLoading: false, error: errMsg })
        }
      })

    return () => {
      isCancelled = true
    }
  }, [page, refreshTrigger])

  const handleNextPage = () => {
    setLoadingState((prev) => ({ ...prev, isLoading: true }))
    setPage((prev) => prev + 1)
  }

  const handlePrevPage = () => {
    setLoadingState((prev) => ({ ...prev, isLoading: true }))
    setPage((prev) => Math.max(0, prev - 1))
  }

  const handleRefresh = () => {
    setLoadingState((prev) => ({ ...prev, isLoading: true }))
    setRefreshTrigger((prev) => prev + 1)
  }

  return (
    <div className="space-y-4">
      {/* Table Toolbar */}
      <div className="flex items-center justify-between">
        <div className="flex items-center space-x-2 text-xs font-mono text-gray-400">
          <Database className="w-3.5 h-3.5 text-cyan-400" />
          <span>Page {page + 1} ({entries.length} items on page)</span>
        </div>

        <button
          type="button"
          onClick={handleRefresh}
          disabled={loadingState.isLoading}
          className="flex items-center space-x-1.5 px-3 py-1.5 rounded bg-gray-800 hover:bg-gray-700 text-gray-200 text-xs font-mono transition-colors border border-gray-700 disabled:opacity-50 cursor-pointer"
        >
          <RotateCcw className={`w-3.5 h-3.5 ${loadingState.isLoading ? 'animate-spin' : ''}`} />
          <span>Refresh</span>
        </button>
      </div>

      {/* Error Banner */}
      {loadingState.error && (
        <div className="flex items-start space-x-3 p-4 rounded-lg bg-red-950/40 border border-red-800/60 text-red-300 text-sm">
          <AlertCircle className="w-5 h-5 flex-shrink-0 mt-0.5 text-red-400" />
          <div>
            <p className="font-semibold">Error Loading History</p>
            <p className="text-xs mt-1 text-red-300/80">{loadingState.error}</p>
          </div>
        </div>
      )}

      {/* Table Container */}
      <div className="bg-[#111827] border border-gray-800 rounded-xl overflow-hidden shadow-xl">
        {loadingState.isLoading && entries.length === 0 ? (
          <div className="p-12 text-center space-y-3">
            <Loader2 className="w-6 h-6 animate-spin text-cyan-400 mx-auto" />
            <p className="text-sm font-mono text-gray-400">Loading audit history from database...</p>
          </div>
        ) : entries.length === 0 ? (
          <div className="p-12 text-center space-y-3">
            <Database className="w-8 h-8 text-gray-600 mx-auto" />
            <p className="text-sm font-medium text-gray-300">No investigations recorded</p>
            <p className="text-xs text-gray-500 font-mono">
              Completed email and URL analyses will automatically appear in this audit log.
            </p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-gray-800 bg-[#0c101c] text-[11px] font-mono text-gray-400 uppercase tracking-wider">
                  <th className="px-4 py-3">Timestamp</th>
                  <th className="px-4 py-3">Subject / Target</th>
                  <th className="px-4 py-3">Verdict</th>
                  <th className="px-4 py-3">Risk Level</th>
                  <th className="px-4 py-3">Risk Score</th>
                  <th className="px-4 py-3 text-right">Action</th>
                </tr>
              </thead>
              <tbody>
                {entries.map((entry) => (
                  <HistoryRow key={entry.id} entry={entry} />
                ))}
              </tbody>
            </table>
          </div>
        )}

        {/* Pagination Footer */}
        {entries.length > 0 && (
          <div className="border-t border-gray-800 bg-[#0c101c] px-4 py-3 flex items-center justify-between text-xs font-mono text-gray-400">
            <div>Offset: {page * PAGE_SIZE}</div>
            <div className="flex items-center space-x-2">
              <button
                type="button"
                onClick={handlePrevPage}
                disabled={page === 0 || loadingState.isLoading}
                className="px-2.5 py-1 rounded bg-gray-800 hover:bg-gray-700 disabled:opacity-40 disabled:hover:bg-gray-800 text-gray-200 flex items-center space-x-1 cursor-pointer disabled:cursor-not-allowed"
              >
                <ChevronLeft className="w-3.5 h-3.5" />
                <span>Prev</span>
              </button>
              <button
                type="button"
                onClick={handleNextPage}
                disabled={entries.length < PAGE_SIZE || loadingState.isLoading}
                className="px-2.5 py-1 rounded bg-gray-800 hover:bg-gray-700 disabled:opacity-40 disabled:hover:bg-gray-800 text-gray-200 flex items-center space-x-1 cursor-pointer disabled:cursor-not-allowed"
              >
                <span>Next</span>
                <ChevronRight className="w-3.5 h-3.5" />
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  )
}

export default HistoryTable
