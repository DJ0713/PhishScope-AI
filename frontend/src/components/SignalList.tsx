import React from 'react'
import type { Signal } from '../types'
import SignalRow from './SignalRow'
import { Activity } from 'lucide-react'

interface SignalListProps {
  signals: Signal[]
  className?: string
}

export const SignalList: React.FC<SignalListProps> = ({ signals, className = '' }) => {
  if (!signals || signals.length === 0) {
    return (
      <div className={`p-6 rounded-xl border border-gray-800 bg-[#0f172a] text-center ${className}`}>
        <p className="text-sm text-gray-400 font-mono">No suspicious indicator signals detected.</p>
      </div>
    )
  }

  // Sort descending by weight
  const sortedSignals = [...signals].sort((a, b) => b.weight - a.weight)

  return (
    <div className={`space-y-3.5 ${className}`}>
      <div className="flex items-center justify-between">
        <h3 className="text-sm font-semibold text-gray-200 uppercase tracking-wider font-mono flex items-center space-x-2">
          <Activity className="w-4 h-4 text-cyan-400" />
          <span>Indicator Signals ({signals.length})</span>
        </h3>
        <span className="text-xs text-gray-400 font-mono">Ranked by risk weight</span>
      </div>

      <div className="space-y-2.5">
        {sortedSignals.map((sig, idx) => (
          <SignalRow key={`${sig.id}-${idx}`} signal={sig} />
        ))}
      </div>
    </div>
  )
}

export default SignalList
