import React from 'react'
import type { RiskLevel } from '../types'

interface RiskLevelBadgeProps {
  level: RiskLevel
  className?: string
}

export const RiskLevelBadge: React.FC<RiskLevelBadgeProps> = ({ level, className = '' }) => {
  switch (level) {
    case 'low':
      return (
        <span
          className={`inline-flex items-center px-2.5 py-0.5 rounded text-[11px] font-mono uppercase font-medium bg-emerald-950/60 text-emerald-400 border border-emerald-800/80 ${className}`}
        >
          Low Risk
        </span>
      )
    case 'medium':
      return (
        <span
          className={`inline-flex items-center px-2.5 py-0.5 rounded text-[11px] font-mono uppercase font-medium bg-amber-950/60 text-amber-300 border border-amber-800/80 ${className}`}
        >
          Medium Risk
        </span>
      )
    case 'high':
      return (
        <span
          className={`inline-flex items-center px-2.5 py-0.5 rounded text-[11px] font-mono uppercase font-medium bg-orange-950/60 text-orange-400 border border-orange-800/80 ${className}`}
        >
          High Risk
        </span>
      )
    case 'critical':
      return (
        <span
          className={`inline-flex items-center px-2.5 py-0.5 rounded text-[11px] font-mono uppercase font-medium bg-red-950/60 text-red-400 border border-red-800/80 ${className}`}
        >
          Critical Risk
        </span>
      )
    default:
      return (
        <span
          className={`inline-flex items-center px-2.5 py-0.5 rounded text-[11px] font-mono uppercase font-medium bg-gray-800/60 text-gray-400 border border-gray-700 ${className}`}
        >
          Unknown
        </span>
      )
  }
}

export default RiskLevelBadge
