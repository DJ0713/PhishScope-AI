import React from 'react'
import type { Signal } from '../types'
import { sanitizeText } from '../utils/sanitize'

interface SignalRowProps {
  signal: Signal
}

export const SignalRow: React.FC<SignalRowProps> = ({ signal }) => {
  const getWeightBadge = (weight: number) => {
    if (weight >= 25) {
      return 'bg-red-950/60 text-red-300 border-red-800'
    }
    if (weight >= 15) {
      return 'bg-amber-950/60 text-amber-300 border-amber-800'
    }
    return 'bg-blue-950/60 text-blue-300 border-blue-800'
  }

  return (
    <div className="p-4 rounded-lg bg-[#0d1322] border border-gray-800/90 space-y-2.5 hover:border-gray-700 transition-colors">
      <div className="flex items-center justify-between gap-4">
        <div className="flex items-center space-x-2.5">
          <span className="text-sm font-semibold text-gray-200">
            {sanitizeText(signal.label)}
          </span>
          <span className="text-[10px] font-mono text-gray-500 uppercase">
            ID: {sanitizeText(signal.id)}
          </span>
        </div>
        <span
          className={`px-2 py-0.5 rounded text-xs font-mono font-medium border ${getWeightBadge(
            signal.weight
          )}`}
        >
          +{signal.weight} pts
        </span>
      </div>

      <div className="bg-[#080c14] border border-gray-800/60 rounded p-2.5 text-xs font-mono text-gray-300 break-all select-text">
        <span className="text-gray-500 mr-2 select-none">Evidence:</span>
        {sanitizeText(signal.evidence)}
      </div>
    </div>
  )
}

export default SignalRow
