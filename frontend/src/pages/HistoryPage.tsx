import React from 'react'
import { History } from 'lucide-react'
import HistoryTable from '../features/history/HistoryTable'

export const HistoryPage: React.FC = () => {
  return (
    <div className="space-y-6">
      <div className="border-b border-gray-800 pb-4">
        <h1 className="text-xl font-bold text-gray-100 flex items-center space-x-2">
          <History className="w-5 h-5 text-cyan-400" />
          <span>Investigation History</span>
        </h1>
        <p className="text-sm text-gray-400 mt-1 font-mono">
          Audit log of previously triaged phishing submissions and recorded threat scores from SQLite.
        </p>
      </div>

      <HistoryTable />
    </div>
  )
}

export default HistoryPage
