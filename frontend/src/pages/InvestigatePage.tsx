import React from 'react'
import { Search } from 'lucide-react'
import SubmissionForm from '../features/investigate/SubmissionForm'

export const InvestigatePage: React.FC = () => {
  return (
    <div className="space-y-8">
      <div className="border-b border-gray-800 pb-5">
        <h1 className="text-2xl font-bold text-gray-100 flex items-center space-x-2.5">
          <Search className="w-6 h-6 text-cyan-400" />
          <span>New Phishing Investigation</span>
        </h1>
        <p className="text-sm text-gray-400 mt-1 font-mono">
          Submit raw email headers/body or a suspicious target URL for automated multi-agent triage and MITRE ATT&CK mapping.
        </p>
      </div>

      <SubmissionForm />
    </div>
  )
}

export default InvestigatePage
