import React from 'react'
import { ShieldCheck, AlertTriangle, Skull, HelpCircle } from 'lucide-react'
import type { Verdict } from '../types'

interface VerdictBadgeProps {
  verdict: Verdict
  className?: string
}

export const VerdictBadge: React.FC<VerdictBadgeProps> = ({ verdict, className = '' }) => {
  switch (verdict) {
    case 'benign':
      return (
        <span
          className={`inline-flex items-center space-x-1.5 px-3 py-1 rounded-md text-xs font-semibold tracking-wider uppercase bg-emerald-950/80 text-emerald-400 border border-emerald-800 ${className}`}
        >
          <ShieldCheck className="w-3.5 h-3.5" />
          <span>Benign</span>
        </span>
      )
    case 'suspicious':
      return (
        <span
          className={`inline-flex items-center space-x-1.5 px-3 py-1 rounded-md text-xs font-semibold tracking-wider uppercase bg-amber-950/80 text-amber-300 border border-amber-800 ${className}`}
        >
          <AlertTriangle className="w-3.5 h-3.5" />
          <span>Suspicious</span>
        </span>
      )
    case 'malicious':
      return (
        <span
          className={`inline-flex items-center space-x-1.5 px-3 py-1 rounded-md text-xs font-semibold tracking-wider uppercase bg-red-950/80 text-red-300 border border-red-800 shadow-sm shadow-red-950 ${className}`}
        >
          <Skull className="w-3.5 h-3.5" />
          <span>Malicious</span>
        </span>
      )
    case 'inconclusive':
    default:
      return (
        <span
          className={`inline-flex items-center space-x-1.5 px-3 py-1 rounded-md text-xs font-semibold tracking-wider uppercase bg-gray-800/80 text-gray-300 border border-gray-700 ${className}`}
        >
          <HelpCircle className="w-3.5 h-3.5" />
          <span>Inconclusive</span>
        </span>
      )
  }
}

export default VerdictBadge
