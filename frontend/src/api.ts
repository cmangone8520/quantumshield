import type { AppStatus, Scan, ScanSummary } from './types'

export class ApiError extends Error {}

async function call<T>(path: string, init: RequestInit = {}): Promise<T> {
  let res: Response
  try {
    res = await fetch(path, init)
  } catch {
    throw new ApiError('Can’t reach the QuantumShield server. Is it still running?')
  }
  const data = await res.json().catch(() => ({}))
  if (!res.ok) throw new ApiError(data.error || `Request failed (${res.status})`)
  return data as T
}

export const api = {
  status: () => call<AppStatus>('/api/status'),
  list: () => call<{ scans: ScanSummary[] }>('/api/scans').then((d) => d.scans),
  get: (id: string) => call<Scan>(`/api/scans/${encodeURIComponent(id)}`),
  scan: (target: string, client?: string) =>
    call<Scan>('/api/scans', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(client?.trim() ? { target, client: client.trim() } : { target }),
    }),
  explain: (id: string) =>
    call<Scan>(`/api/scans/${encodeURIComponent(id)}/ai`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{}',
    }),
  remove: (id: string) => call<{ deleted: boolean }>(`/api/scans/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  reportUrl: (id: string, format: 'json' | 'md' | 'html') => `/api/scans/${encodeURIComponent(id)}/report.${format}`,
}
