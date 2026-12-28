import { useCallback, useEffect, useState, type SubmitEvent } from 'react'
import { api, ApiError } from './api'
import { GradeBadge } from './components/Charts'
import { Report } from './components/Report'
import { PQ_TEXT, fmtDateTime } from './format'
import type { AppStatus, Scan, ScanSummary } from './types'

const EXAMPLES = ['cloudflare.com', 'github.com', 'example.com']

/** The scan id lives in the URL hash, so a report can be bookmarked and the back button works. */
const idFromHash = () => (window.location.hash.match(/^#\/scan\/([0-9a-f-]{36})$/)?.[1] ?? null)

export default function App() {
  const [history, setHistory] = useState<ScanSummary[]>([])
  const [scan, setScan] = useState<Scan | null>(null)
  const [target, setTarget] = useState('')
  const [client, setClient] = useState('')
  const [running, setRunning] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [status, setStatus] = useState<AppStatus | null>(null)

  const refresh = useCallback(() => api.list().then(setHistory).catch(() => {}), [])

  useEffect(() => {
    refresh()
    api.status().then(setStatus).catch(() => {})
    let request = 0
    const onHash = async () => {
      const current = ++request
      const id = idFromHash()
      if (!id) {
        setScan(null)
        setError(null)
        return
      }
      try {
        const result = await api.get(id)
        if (current !== request || idFromHash() !== id) return
        setError(null)
        setScan(result)
      } catch (e) {
        if (current !== request || idFromHash() !== id) return
        setScan(null)
        setError((e as Error).message)
      }
    }
    void onHash()
    // Printed reports (and PDFs) show every finding's details.
    const expand = () => document.querySelectorAll<HTMLDetailsElement>('.finding details').forEach((d) => { d.open = true })
    window.addEventListener('hashchange', onHash)
    window.addEventListener('beforeprint', expand)
    return () => {
      request++
      window.removeEventListener('hashchange', onHash)
      window.removeEventListener('beforeprint', expand)
    }
  }, [refresh])

  /** A new scan takes the form's client; a rescan keeps the client of the report it repeats. */
  async function run(value: string, tag: string = client) {
    const t = value.trim()
    if (!t || running) return
    setRunning(t)
    setError(null)
    try {
      const result = await api.scan(t, tag)
      setScan(result)
      window.history.pushState(null, '', `#/scan/${result.id}`)
      setTarget('')
      refresh()
    } catch (e) {
      setError(e instanceof ApiError ? e.message : 'The scan failed.')
    } finally {
      setRunning(null)
    }
  }

  async function remove(id: string) {
    if (!window.confirm('Delete this scan?')) return
    try {
      await api.remove(id)
      window.history.pushState(null, '', '#/')
      setScan(null)
      refresh()
    } catch (e) {
      setError((e as Error).message)
    }
  }

  const submit = (e: SubmitEvent<HTMLFormElement>) => {
    e.preventDefault()
    run(target)
  }

  return (
    <div className="layout">
      <aside className="sidebar no-print" aria-label="Scan history">
        <a className="brand" href="#/">
          <img src="/favicon.svg" alt="" width={26} height={26} />
          <span>QuantumShield</span>
        </a>
        <h2 className="side-title">Recent scans</h2>
        {history.length ? (
          <ul className="history">
            {history.map((h) => (
              <li key={h.id}>
                <a href={`#/scan/${h.id}`} aria-current={scan?.id === h.id ? 'page' : undefined}>
                  <GradeBadge grade={h.grade} size="sm" />
                  <span className="history-text">
                    <span className="history-host">{h.host}{h.port !== 443 ? `:${h.port}` : ''}</span>
                    <span className="muted small">
                      {fmtDateTime(h.created_at)} · {h.score}/100{h.client ? ` · ${h.client}` : ''}
                    </span>
                  </span>
                </a>
              </li>
            ))}
          </ul>
        ) : (
          <p className="muted small">No scans yet.</p>
        )}
        {status && (
          <div className="muted small side-foot">
            <p>
              OpenSSL {status.openssl}
              {status.post_quantum_tests ? ' · post-quantum tests on' : ' · no ML-KEM: post-quantum tests off'}
            </p>
            {status.ai.configured && status.ai.key && (
              <p>
                AI: key {status.ai.key}
                {status.ai.key_source ? ` (${status.ai.key_source})` : ''} → {status.ai.host}
                {status.ai.daily_limit !== undefined &&
                  ` · ${status.ai.used_today ?? 0}/${status.ai.daily_limit || '∞'} today`}
                {status.ai.redact_hosts ? ' · site names withheld' : ''}
              </p>
            )}
            {status.security && (
              <p>
                Saved scans encrypted{status.security.data_encryption === 'keychain' ? ' (key in Keychain)' : ''}
                {status.security.retention_days ? ` · kept ${status.security.retention_days} days` : ''}
                {status.security.commit ? ` · build ${status.security.commit.slice(0, 7)}` : ''}
              </p>
            )}
          </div>
        )}
      </aside>

      <main className="main">
        <form className="scanbar no-print" onSubmit={submit} role="search">
          <label htmlFor="target" className="sr-only">Website to scan</label>
          <input
            id="target"
            value={target}
            onChange={(e) => setTarget(e.target.value)}
            placeholder="Enter a website, e.g. example.com or https://example.com:8443"
            autoComplete="off"
            spellCheck={false}
            maxLength={300}
            disabled={!!running}
          />
          <label htmlFor="client" className="sr-only">Client or engagement (optional)</label>
          <input
            id="client"
            className="client-input"
            value={client}
            onChange={(e) => setClient(e.target.value)}
            placeholder="Client (optional)"
            autoComplete="off"
            maxLength={80}
            disabled={!!running}
          />
          <button type="submit" className="primary" disabled={!!running || !target.trim()}>
            {running ? 'Scanning…' : 'Scan'}
          </button>
        </form>

        {status?.warnings && status.warnings.length > 0 && (
          <div className="alert warn no-print" role="status">
            <b>Security checks</b>
            <ul>
              {status.warnings.map((w) => <li key={w}>{w}</li>)}
            </ul>
          </div>
        )}

        {error && <div className="alert" role="alert">{error}</div>}

        {running && (
          <div className="card progress" role="status">
            <span className="spinner" aria-hidden="true" />
            <div>
              <b>Scanning {running}</b>
              <p className="muted small">
                Running about 40 TLS handshakes: protocol versions, cipher suites, key-exchange groups (including
                post-quantum ML-KEM) and certificates. This usually takes 5–30 seconds.
              </p>
            </div>
          </div>
        )}

        {scan ? (
          <Report
            scan={scan}
            busy={!!running}
            ai={status?.ai ?? null}
            onRescan={() => run(`${scan.target.host}:${scan.target.port}`, scan.client ?? '')}
            onDelete={() => remove(scan.id)}
            onUpdated={setScan}
          />
        ) : (
          !running && (
            <section className="empty">
              <h1>Analyze a website’s cryptography</h1>
              <p className="muted">
                QuantumShield inspects TLS versions, cipher suites, certificate algorithms, RSA key sizes and elliptic
                curves, tests post-quantum hybrid key exchange (ML-KEM), and scores the site’s cryptographic risk.
                Only public websites can be scanned.
              </p>
              <div className="examples">
                <span className="muted small">Try:</span>
                {EXAMPLES.map((ex) => (
                  <button key={ex} type="button" className="ghost" onClick={() => run(ex)}>{ex}</button>
                ))}
              </div>
              {history.length > 0 && (
                <p className="muted small">
                  Or open a recent scan: {PQ_TEXT[history[0].pq_readiness]} for <a href={`#/scan/${history[0].id}`}>{history[0].host}</a>.
                </p>
              )}
            </section>
          )
        )}
      </main>
    </div>
  )
}
