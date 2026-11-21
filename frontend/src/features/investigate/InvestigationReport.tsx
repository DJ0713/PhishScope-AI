import React from 'react'
import type { InvestigationResult } from '../../types'
import VerdictBadge from '../../components/VerdictBadge'
import RiskLevelBadge from '../../components/RiskLevelBadge'
import RiskScoreGauge from '../../components/RiskScoreGauge'
import SignalList from '../../components/SignalList'
import MitrePanel from '../../components/MitrePanel'
import IocList from '../../components/IocList'
import { sanitizeText } from '../../utils/sanitize'
import { CheckCircle2, Shield, Clock, FileText } from 'lucide-react'

interface InvestigationReportProps {
  result: InvestigationResult
  className?: string
}

export const InvestigationReport: React.FC<InvestigationReportProps> = ({
  result,
  className = '',
}) => {
  return (
    <div className={`space-y-8 ${className}`}>
      {/* Header Banner: Verdict, Level, and Core Metadata */}
      <div className="bg-[#111827] border border-gray-800 rounded-xl p-6 lg:p-8 flex flex-col md:flex-row items-start md:items-center justify-between gap-6 shadow-xl">
        <div className="space-y-3">
          <div className="flex flex-wrap items-center gap-3">
            <VerdictBadge verdict={result.verdict} />
            <RiskLevelBadge level={result.risk_level} />
            <span className="px-2.5 py-0.5 rounded text-[11px] font-mono text-cyan-400 bg-cyan-950/40 border border-cyan-800/60 uppercase">
              Confidence: {sanitizeText(result.confidence)}
            </span>
          </div>

          <div className="flex flex-wrap items-center gap-4 text-xs font-mono text-gray-400">
            <div className="flex items-center space-x-1.5">
              <FileText className="w-3.5 h-3.5 text-gray-500" />
              <span>ID: {sanitizeText(result.id)}</span>
            </div>
            <div className="flex items-center space-x-1.5">
              <Clock className="w-3.5 h-3.5 text-gray-500" />
              <span>Analyzed: {new Date(result.analyzed_at).toLocaleString()}</span>
            </div>
          </div>
        </div>

        {/* Risk Gauge */}
        <div className="w-full md:w-auto flex justify-center md:justify-end">
          <RiskScoreGauge score={result.risk_score} />
        </div>
      </div>

      {/* Investigation Summary & Recommended Actions Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Executive Summary */}
        <div className="bg-[#111827] border border-gray-800 rounded-xl p-6 space-y-3.5">
          <h3 className="text-sm font-semibold text-gray-200 uppercase tracking-wider font-mono flex items-center space-x-2">
            <Shield className="w-4 h-4 text-cyan-400" />
            <span>Investigation Summary</span>
          </h3>
          <p className="text-sm text-gray-300 leading-relaxed font-sans bg-[#0d1322] border border-gray-800/80 rounded-lg p-4">
            {sanitizeText(result.summary)}
          </p>
        </div>

        {/* Recommended Actions */}
        <div className="bg-[#111827] border border-gray-800 rounded-xl p-6 space-y-3.5">
          <h3 className="text-sm font-semibold text-gray-200 uppercase tracking-wider font-mono flex items-center space-x-2">
            <CheckCircle2 className="w-4 h-4 text-emerald-400" />
            <span>Recommended Actions</span>
          </h3>
          <div className="space-y-2">
            {result.recommended_actions.map((action, idx) => (
              <div
                key={idx}
                className="flex items-start space-x-2.5 p-3 rounded-lg bg-[#0d1322] border border-gray-800/80 text-xs font-mono text-gray-200"
              >
                <span className="text-cyan-400 font-bold select-none">{idx + 1}.</span>
                <span>{sanitizeText(action)}</span>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Detection Signals & MITRE Techniques */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-[#111827] border border-gray-800 rounded-xl p-6">
          <SignalList signals={result.signals} />
        </div>

        <div className="bg-[#111827] border border-gray-800 rounded-xl p-6">
          <MitrePanel mappings={result.mitre_mappings} />
        </div>
      </div>

      {/* Extracted IOCs */}
      <div className="bg-[#111827] border border-gray-800 rounded-xl p-6">
        <IocList iocs={result.iocs} />
      </div>
    </div>
  )
}

export default InvestigationReport
