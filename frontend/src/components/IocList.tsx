import React from 'react'
import type { Ioc } from '../types'
import IocRow from './IocRow'
import { Database } from 'lucide-react'

interface IocListProps {
  iocs: Ioc[]
  className?: string
}

export const IocList: React.FC<IocListProps> = ({ iocs, className = '' }) => {
  if (!iocs || iocs.length === 0) {
    return (
      <div className={`p-6 rounded-xl border border-gray-800 bg-[#0f172a] text-center ${className}`}>
        <p className="text-sm text-gray-400 font-mono">No indicators of compromise extracted.</p>
      </div>
    )
  }

  return (
    <div className={`space-y-3.5 ${className}`}>
      <div className="flex items-center justify-between">
        <h3 className="text-sm font-semibold text-gray-200 uppercase tracking-wider font-mono flex items-center space-x-2">
          <Database className="w-4 h-4 text-cyan-400" />
          <span>Extracted IOCs ({iocs.length})</span>
        </h3>
        <span className="text-xs text-gray-400 font-mono">Plaintext Only (Safe)</span>
      </div>

      <div className="space-y-2">
        {iocs.map((ioc, idx) => (
          <IocRow key={`${ioc.type}-${ioc.value}-${idx}`} ioc={ioc} />
        ))}
      </div>
    </div>
  )
}

export default IocList
