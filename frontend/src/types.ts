// Shapes returned by the QuantumShield API (backend/quantumshield/assessment.py).

export type Status = 'yes' | 'no' | 'untestable' | 'inconclusive'
export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info'
export type Grade = 'A' | 'B' | 'C' | 'D' | 'F'
export type PqReadiness = 'ready' | 'partial' | 'not_ready' | 'unknown'

export interface Finding {
  id: string
  severity: Severity
  category: string
  title: string
  detail: string
  recommendation: string
}

export interface CertSummary {
  unreadable?: boolean
  subject?: string
  issuer?: string
  organization?: string | null
  key_type?: string
  key_bits?: number | null
  curve?: string | null
  key_label?: string
  signature_algorithm?: string
  signature_family?: string
  signature_hash?: string | null
  self_signed?: boolean
  is_ca?: boolean
  not_before?: string
  not_after?: string
  fingerprint_sha256?: string
  alt_names?: string[]
}

export interface InventoryItem {
  component: string
  algorithm: string
  family: string
  quantum_risk: 'high' | 'medium' | 'low'
  threat: string
  note: string
}

export interface Assessment {
  score: number
  grade: Grade
  pq_readiness: PqReadiness
  risk_level: 'critical' | 'high' | 'medium' | 'low'
  categories: { id: string; label: string; score: number; max: number }[]
  summary: {
    protocol: string | null
    cipher: string | null
    key_exchange: string | null
    pq_key_exchange: 'default' | 'supported' | 'none' | 'untestable'
    certificate: string | null
    signature: string | null
    issuer: string | null
    valid_until: string | null
    trusted: boolean
    verify_message: string | null
    baseline_mode: string
  }
  finding_counts: Record<Severity, number>
  findings: Finding[]
  strengths: string[]
  groups: { id: string; label: string; kind: 'hybrid' | 'pq' | 'classical'; pq: boolean; status: Status; protocol: string | null }[]
  protocols: { id: string; label: string; status: Status; legacy: boolean }[]
  tls12: { id: string; openssl: string; kex: string; auth: string; enc: string; aead: boolean; forward_secret: boolean; weak: boolean; status: Status; group: string | null }[]
  tls13: { id: string; enc: string; status: Status }[]
  cert_types: { id: string; label: string; pq: boolean; status: Status; leaf: CertSummary | null }[]
  chain: CertSummary[]
  inventory: InventoryItem[]
  quantum_safe: string[]
  inconclusive: number
}

export interface ScanSummary {
  id: string
  created_at: string
  host: string
  port: number
  score: number
  grade: Grade
  pq_readiness: PqReadiness
  risk_level: string
  client?: string | null
}

export interface AiOverview {
  headline: string
  overview: string
  readiness: 'ready' | 'partially_ready' | 'not_ready'
  quantum_risk: 'high' | 'medium' | 'low'
  harvest_now_decrypt_later: string
  authentication_risk: string
  already_protected: string[]
  recommendations: {
    title: string
    priority: 'now' | 'next_quarter' | 'this_year' | 'when_available'
    effort: 'low' | 'medium' | 'high'
    owner: string
    details: string
  }[]
  technical_notes: string[]
  caveats: string[]
  model: string
  created_at: string
}

export interface AppStatus {
  openssl: string
  post_quantum_tests: boolean
  ai: {
    configured: boolean
    model: string
    host?: string
    key?: string
    key_source?: string
    blocked?: string
    used_today?: number
    daily_limit?: number
    redact_hosts?: boolean
  }
  security?: { commit: string | null; data_encryption: string | null; retention_days: number }
  warnings?: string[]
}

export interface Scan {
  id: string
  created_at: string
  target: { host: string; port: number; address: string; addresses: string[] }
  duration_ms: number
  handshakes: number
  openssl_version: string
  assessment: Assessment
  ai: AiOverview | null
  previous: ScanSummary | null
  client?: string | null
}
