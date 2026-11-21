import React from 'react'
import type { Ioc } from '../types'
import { sanitizeText } from '../utils/sanitize'

interface IocRowProps {
  ioc: Ioc
}

export const IocRow: React.FC<IocRowProps> = ({ ioc }) => {
  const getTypeBadge = (type: string) => {
    switch (type) {
      case 'url':
        return 'bg-blue-950 text-blue-300 border-blue-800'
      case 'domain':
        return 'bg-purple-950 text-purple-300 border-purple-800'
      case 'ip_address':
        return 'bg-cyan-950 text-cyan-300 border-cyan-800'
      case 'email_address':
        return 'bg-emerald-950 text-emerald-300 border-emerald-800'
      case 'hash':
        return 'bg-amber-950 text-amber-300 border-amber-800'
      default:
        return 'bg-gray-800 text-gray-300 border-gray-700'
    }
  }

  return (
    <div className="flex items-center justify-between p-3 rounded-lg bg-[#0d1322] border border-gray-800/80 hover:border-gray-700 transition-colors gap-3">
      <span
        className={`px-2 py-0.5 rounded text-[11px] font-mono uppercase font-medium border flex-shrink-0 ${getTypeBadge(
          ioc.type
        )}`}
      >
        {sanitizeText(ioc.type)}
      </span>

      {/* Render IOC inside code tags as untrusted text, NEVER <a href> */}
      <code className="text-xs font-mono text-gray-200 break-all select-all text-right overflow-hidden text-ellipsis">
        {sanitizeText(ioc.value)}
      </code>
    </div>
  )
}

export default IocRow
