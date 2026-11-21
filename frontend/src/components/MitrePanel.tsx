import React from 'react'
import type { MitreMapping } from '../types'
import TechniqueChip from './TechniqueChip'
import { Crosshair } from 'lucide-react'

interface MitrePanelProps {
  mappings: MitreMapping[]
  className?: string
}

export const MitrePanel: React.FC<MitrePanelProps> = ({ mappings, className = '' }) => {
  if (!mappings || mappings.length === 0) {
    return (
      <div className={`p-6 rounded-xl border border-gray-800 bg-[#0f172a] text-center ${className}`}>
        <p className="text-sm text-gray-400 font-mono">
          No MITRE ATT&CK techniques mapped for this investigation.
        </p>
      </div>
    )
  }

  return (
    <div className={`space-y-3.5 ${className}`}>
      <div className="flex items-center justify-between">
        <h3 className="text-sm font-semibold text-gray-200 uppercase tracking-wider font-mono flex items-center space-x-2">
          <Crosshair className="w-4 h-4 text-cyan-400" />
          <span>MITRE ATT&CK Mappings ({mappings.length})</span>
        </h3>
        <span className="text-xs text-gray-400 font-mono">Enterprise Framework Aligned</span>
      </div>

      <div className="space-y-2.5">
        {mappings.map((m, idx) => (
          <TechniqueChip key={`${m.technique_id}-${idx}`} mapping={m} />
        ))}
      </div>
    </div>
  )
}

export default MitrePanel
