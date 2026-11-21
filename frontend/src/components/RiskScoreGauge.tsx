import React from 'react'
import { RadialBarChart, RadialBar, PolarAngleAxis, ResponsiveContainer } from 'recharts'

interface RiskScoreGaugeProps {
  score: number
  className?: string
}

export const RiskScoreGauge: React.FC<RiskScoreGaugeProps> = ({ score, className = '' }) => {
  const clampedScore = Math.max(0, Math.min(100, Math.round(score)))

  const getScoreColor = (val: number) => {
    if (val >= 75) return '#ef4444' // red-500
    if (val >= 50) return '#f97316' // orange-500
    if (val >= 25) return '#f59e0b' // amber-500
    return '#10b981' // emerald-500
  }

  const getScoreSeverity = (val: number) => {
    if (val >= 75) return 'CRITICAL SEVERITY'
    if (val >= 50) return 'HIGH SEVERITY'
    if (val >= 25) return 'MEDIUM SEVERITY'
    return 'LOW SEVERITY'
  }

  const fillColor = getScoreColor(clampedScore)
  const severityText = getScoreSeverity(clampedScore)

  const data = [
    {
      name: 'Score',
      value: clampedScore,
      fill: fillColor,
    },
  ]

  return (
    <div
      className={`flex flex-col items-center justify-center p-6 bg-[#0f172a] border border-gray-800 rounded-xl ${className}`}
      role="region"
      aria-label={`Risk score gauge: ${clampedScore} out of 100 (${severityText})`}
    >
      <div className="relative w-44 h-44 flex items-center justify-center">
        <ResponsiveContainer width="100%" height="100%">
          <RadialBarChart
            cx="50%"
            cy="50%"
            innerRadius="72%"
            outerRadius="100%"
            barSize={10}
            data={data}
            startAngle={210}
            endAngle={-30}
          >
            <PolarAngleAxis
              type="number"
              domain={[0, 100]}
              angleAxisId={0}
              tick={false}
            />
            <RadialBar
              background={{ fill: '#1e293b' }}
              dataKey="value"
              cornerRadius={6}
            />
          </RadialBarChart>
        </ResponsiveContainer>

        <div className="absolute inset-0 flex flex-col items-center justify-center text-center select-none pointer-events-none">
          <span className="text-4xl font-extrabold tracking-tight font-mono" style={{ color: fillColor }}>
            {clampedScore}
          </span>
          <span className="text-[10px] font-mono text-gray-400 uppercase tracking-widest mt-0.5">
            / 100
          </span>
        </div>
      </div>

      <div className="text-center mt-2">
        <span
          className="text-xs font-mono font-bold tracking-wider px-2 py-0.5 rounded border"
          style={{
            color: fillColor,
            borderColor: `${fillColor}55`,
            backgroundColor: `${fillColor}15`,
          }}
        >
          {severityText}
        </span>
      </div>
    </div>
  )
}

export default RiskScoreGauge
