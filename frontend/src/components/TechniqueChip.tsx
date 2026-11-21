import React from 'react'
import type { MitreMapping } from '../types'
import { sanitizeText } from '../utils/sanitize'

interface TechniqueChipProps {
  mapping: MitreMapping
}

export const TechniqueChip: React.FC<TechniqueChipProps> = ({ mapping }) => {
  return (
    <div className="p-4 rounded-lg bg-[#0d1322] border border-cyan-900/40 space-y-2 hover:border-cyan-700/60 transition-colors">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center space-x-2">
          <span className="px-2 py-0.5 rounded font-mono text-xs font-bold bg-cyan-950 text-cyan-300 border border-cyan-700">
            {sanitizeText(mapping.technique_id)}
          </span>
          <span className="text-sm font-semibold text-gray-200">
            {sanitizeText(mapping.technique_name)}
          </span>
        </div>
        <span className="text-[11px] font-mono uppercase px-2 py-0.5 rounded bg-gray-800 text-gray-300 border border-gray-700">
          Tactic: {sanitizeText(mapping.tactic)}
        </span>
      </div>

      <div className="bg-[#080c14] border border-gray-800/60 rounded p-2.5 text-xs font-mono text-gray-300 break-all select-text">
        <span className="text-gray-500 mr-2 select-none">Mapped Evidence:</span>
        {sanitizeText(mapping.evidence)}
      </div>
    </div>
  )
}

export default TechniqueChip
