/**
 * Shared TypeScript types for PhishScope AI.
 *
 * These interfaces mirror the Pydantic response schemas defined in the backend.
 * Keep them in sync whenever backend schemas change.
 */

// ── Verdict ───────────────────────────────────────────────────────────────────

/** Four-level verdict returned with every analysis. */
export type Verdict = 'benign' | 'suspicious' | 'malicious' | 'inconclusive'

/** Risk level derived from the numeric risk score. */
export type RiskLevel = 'low' | 'medium' | 'high' | 'critical'

/** Confidence level accompanying a verdict. */
export type Confidence = 'low' | 'medium' | 'high'

// ── Signals ───────────────────────────────────────────────────────────────────

/**
 * A single observable signal that contributed to the risk score.
 * Every signal must have a non-empty description of the evidence that triggered it.
 */
export interface Signal {
  /** Machine-readable signal identifier (e.g. "spf_fail", "homoglyph_detected"). */
  id: string
  /** Human-readable label shown in the UI. */
  label: string
  /** Weight applied to the total score (0–100 scale). */
  weight: number
  /** The specific evidence from the input that triggered this signal. */
  evidence: string
}

// ── MITRE ATT&CK ─────────────────────────────────────────────────────────────

/** A single MITRE ATT&CK technique mapping with supporting evidence. */
export interface MitreMapping {
  /** ATT&CK technique ID (e.g. "T1566.001"). */
  technique_id: string
  /** Full technique name. */
  technique_name: string
  /** Tactic the technique belongs to (e.g. "initial-access"). */
  tactic: string
  /** The specific signal/evidence from the input that triggered this mapping. */
  evidence: string
}

// ── IOCs ──────────────────────────────────────────────────────────────────────

/** Type of indicator of compromise. */
export type IocType = 'url' | 'domain' | 'email_address' | 'ip_address' | 'hash'

/** A single indicator of compromise extracted from the submission. */
export interface Ioc {
  type: IocType
  value: string
}

// ── Investigation result ──────────────────────────────────────────────────────

/** Full analysis report returned by POST /api/v1/analyze. */
export interface InvestigationResult {
  /** Unique identifier for this analysis run (UUID). */
  id: string
  /** ISO-8601 timestamp of when the analysis completed. */
  analyzed_at: string
  /** Overall verdict. */
  verdict: Verdict
  /** Risk level derived from the numeric risk score. */
  risk_level: RiskLevel
  /** Confidence in the verdict. */
  confidence: Confidence
  /** Numeric risk score 0–100. Higher = more likely malicious. */
  risk_score: number
  /** Ordered list of signals that contributed to the score. */
  signals: Signal[]
  /** MITRE ATT&CK technique mappings. Empty array if no matches. */
  mitre_mappings: MitreMapping[]
  /** Indicators of compromise extracted from the submission. */
  iocs: Ioc[]
  /** Free-text summary suitable for display in the UI. */
  summary: string
  /** Recommended actions for the analyst. */
  recommended_actions: string[]
}

// ── Submission ────────────────────────────────────────────────────────────────

/**
 * Request body for POST /api/v1/analyze.
 * Either raw_email or url must be provided; not both.
 */
export interface AnalysisRequest {
  /** Raw email text (.eml format or pasted headers + body). */
  raw_email?: string
  /** A single URL to analyse (without visiting it). */
  url?: string
}

// ── History ───────────────────────────────────────────────────────────────────

/** Summary row returned by GET /api/v1/history. */
export interface HistoryEntry {
  id: string
  analyzed_at: string
  verdict: Verdict
  risk_level: RiskLevel
  risk_score: number
  /** Short description of what was submitted (truncated subject line or URL). */
  subject: string
}

// ── API envelope ─────────────────────────────────────────────────────────────

/** Standard error response shape from the backend. */
export interface ApiError {
  detail: string
}
