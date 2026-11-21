import React from 'react'
import { Link } from 'react-router-dom'
import type { HistoryEntry } from '../../types'
import VerdictBadge from '../../components/VerdictBadge'
import RiskLevelBadge from '../../components/RiskLevelBadge'
import { sanitizeText } from '../../utils/sanitize'
import { ChevronRight } from 'lucide-react'

interface HistoryRowProps {
  entry: HistoryEntry
}

export const HistoryRow: React.FC<HistoryRowProps> = ({ entry }) => {
  const formattedDate = new Date(entry.analyzed_at).toLocaleString()

  return (
    <tr className="border-b border-gray-800/80 hover:bg-gray-800/40 transition-colors group">
      {/* Timestamp */}
      <td className="px-4 py-3.5 text-xs font-mono text-gray-400 whitespace-nowrap">
        {formattedDate}
      </td>

      {/* Subject / Target */}
      <td className="px-4 py-3.5 text-xs font-mono text-gray-200 max-w-xs md:max-w-md truncate">
        <span className="select-all">{sanitizeText(entry.subject)}</span>
      </td>

      {/* Verdict Badge */}
      <td className="px-4 py-3.5 whitespace-nowrap">
        <VerdictBadge verdict={entry.verdict} />
      </td>

      {/* Risk Level Badge */}
      <td className="px-4 py-3.5 whitespace-nowrap">
        <RiskLevelBadge level={entry.risk_level} />
      </td>

      {/* Risk Score */}
      <td className="px-4 py-3.5 text-xs font-mono font-bold whitespace-nowrap">
        <span
          className={
            entry.risk_score >= 75
              ? 'text-red-400'
              : entry.risk_score >= 50
              ? 'text-orange-400'
              : entry.risk_score >= 25
              ? 'text-amber-400'
              : 'text-emerald-400'
          }
        >
          {entry.risk_score} / 100
        </span>
      </td>

      {/* Action Link */}
      <td className="px-4 py-3.5 text-right whitespace-nowrap">
        <Link
          to={`/history/${entry.id}`}
          className="inline-flex items-center space-x-1 text-xs font-mono text-cyan-400 hover:text-cyan-300 transition-colors py-1 px-2 rounded hover:bg-cyan-950/60 border border-transparent hover:border-cyan-800/60"
        >
          <span>View Report</span>
          <ChevronRight className="w-3.5 h-3.5 group-hover:translate-x-0.5 transition-transform" />
        </Link>
      </td>
    </tr>
  )
}

export default HistoryRow
