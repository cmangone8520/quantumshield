import type { Grade, PqReadiness, Severity, Status } from './types'

export const SEVERITIES: Severity[] = ['critical', 'high', 'medium', 'low', 'info']
export const SEVERITY_LABEL: Record<Severity, string> = {
  critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', info: 'Info',
}
export const SEVERITY_ICON: Record<Severity, string> = { critical: '⛔', high: '▲', medium: '◆', low: '●', info: '○' }

export const GRADE_TEXT: Record<Grade, string> = { A: 'Strong', B: 'Good', C: 'Fair', D: 'Weak', F: 'Poor' }

export const PQ_TEXT: Record<PqReadiness, string> = {
  ready: 'Post-quantum ready',
  partial: 'Partially ready',
  not_ready: 'Not post-quantum ready',
  unknown: 'Unknown',
}

export const PQ_KEX_TEXT = {
  default: 'Hybrid ML-KEM by default',
  supported: 'Supported, not preferred',
  none: 'Not supported',
  untestable: 'Couldn’t test',
} as const

export const STATUS_TEXT: Record<Status, string> = {
  yes: 'Accepted',
  no: 'Not accepted',
  untestable: 'Can’t test here',
  inconclusive: 'Inconclusive',
}

export function fmtDateTime(iso: string): string {
  return new Date(iso).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' })
}

export function fmtDate(iso: string | null | undefined): string {
  return iso ? new Date(iso).toLocaleDateString(undefined, { dateStyle: 'medium' }) : '—'
}

export function fmtProtocol(p: string | null | undefined): string {
  return p ? p.replace('TLSv', 'TLS ') : '—'
}

export function daysUntil(iso: string | null | undefined, now = Date.now()): number | null {
  return iso ? Math.floor((Date.parse(iso) - now) / 86_400_000) : null
}
