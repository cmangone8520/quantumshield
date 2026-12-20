import { useMemo, useState, type ReactNode } from 'react'
import { api } from '../api'
import {
  PQ_KEX_TEXT, PQ_TEXT, SEVERITY_LABEL, STATUS_TEXT,
  daysUntil, fmtDate, fmtDateTime, fmtProtocol,
} from '../format'
import type { Assessment, CertSummary, Scan, Severity, Status, AppStatus } from '../types'
import { AiOverview } from './AiOverview'
import { GradeBadge, ScoreMeters, SeverityBadge, SeverityBar } from './Charts'

const PQ_STATUS = { ready: 'good', partial: 'warning', not_ready: 'critical', unknown: 'neutral' } as const
const RISK_STATUS = { low: 'good', medium: 'warning', high: 'serious', critical: 'critical' } as const
const STATUS_ICON = { good: '✓', warning: '!', serious: '▲', critical: '✕', neutral: '?' } as const

function StatusPill({ tone, children }: { tone: keyof typeof STATUS_ICON; children: ReactNode }) {
  return (
    <span className={`pill status-${tone}`}>
      <span aria-hidden="true">{STATUS_ICON[tone]}</span> {children}
    </span>
  )
}

/** Accepted/refused chip. `badIfYes` marks options that shouldn't be accepted (legacy TLS, weak suites). */
function StatusChip({ status, badIfYes = false }: { status: Status; badIfYes?: boolean }) {
  const tone = status === 'yes' ? (badIfYes ? 'bad' : 'ok') : status === 'no' ? 'off' : 'unknown'
  const icon = status === 'yes' ? (badIfYes ? '!' : '✓') : status === 'no' ? '–' : '?'
  return (
    <span className={`chip chip-${tone}`}>
      <span aria-hidden="true">{icon}</span> {STATUS_TEXT[status]}
    </span>
  )
}

function Card({ title, subtitle, children, className = '' }: { title: string; subtitle?: string; children: ReactNode; className?: string }) {
  return (
    <section className={`card ${className}`}>
      <header className="card-head">
        <h2>{title}</h2>
        {subtitle && <p className="muted small">{subtitle}</p>}
      </header>
      {children}
    </section>
  )
}

export function Report({ scan, busy, ai, onRescan, onDelete, onUpdated }: {
  scan: Scan
  busy: boolean
  ai: AppStatus['ai'] | null
  onRescan: () => void
  onDelete: () => void
  onUpdated: (scan: Scan) => void
}) {
  const a = scan.assessment
  const prev = scan.previous
  const delta = prev ? a.score - prev.score : null
  return (
    <article className="report" aria-label={`Report for ${scan.target.host}`}>
      <header className="report-head">
        <div>
          <h1>
            {scan.target.host}
            {scan.target.port !== 443 && <span className="muted">:{scan.target.port}</span>}
          </h1>
          <p className="muted small">
            {scan.client && <>For {scan.client} · </>}
            Scanned {fmtDateTime(scan.created_at)} · {scan.target.address} · {scan.handshakes} handshakes in{' '}
            {(scan.duration_ms / 1000).toFixed(1)} s · OpenSSL {scan.openssl_version}
          </p>
        </div>
        <div className="actions no-print">
          <button type="button" onClick={onRescan} disabled={busy}>Scan again</button>
          <ExportMenu id={scan.id} />
          <button type="button" className="ghost danger" onClick={onDelete} disabled={busy}>Delete</button>
        </div>
      </header>

      <div className="kpis">
        <section className="card kpi kpi-grade">
          <GradeBadge grade={a.grade} />
          <div>
            <div className="kpi-label">Cryptographic score</div>
            <div className="hero-num">
              {a.score}
              <span className="muted">/100</span>
            </div>
            {prev && delta !== null && (
              <div className={`small ${delta > 0 ? 'up' : delta < 0 ? 'down' : 'muted'}`}>
                {delta > 0 ? `▲ +${delta}` : delta < 0 ? `▼ ${delta}` : 'No change'} since {fmtDate(prev.created_at)}
              </div>
            )}
          </div>
        </section>
        <section className="card kpi">
          <div className="kpi-label">Post-quantum readiness</div>
          <StatusPill tone={PQ_STATUS[a.pq_readiness]}>{PQ_TEXT[a.pq_readiness]}</StatusPill>
          <div className="kpi-sub">
            Key exchange: <b>{a.summary.key_exchange ?? '—'}</b>
            <br />
            {PQ_KEX_TEXT[a.summary.pq_key_exchange]}
          </div>
        </section>
        <section className="card kpi">
          <div className="kpi-label">Overall risk</div>
          <StatusPill tone={RISK_STATUS[a.risk_level]}>{a.risk_level[0].toUpperCase() + a.risk_level.slice(1)}</StatusPill>
          <div className="kpi-sub">
            {a.findings.filter((f) => f.severity !== 'info').length} issues · {a.inventory.length} quantum-vulnerable components
          </div>
        </section>
        <section className="card kpi">
          <div className="kpi-label">Negotiated connection</div>
          <div className="kpi-value">{fmtProtocol(a.summary.protocol)}</div>
          <div className="kpi-sub mono">{a.summary.cipher}</div>
          <div className="kpi-sub">
            {a.summary.certificate} ·{' '}
            {a.summary.trusted ? 'trusted' : <span className="text-critical">not trusted ({a.summary.verify_message})</span>}
          </div>
        </section>
      </div>

      <AiOverview key={scan.id} scan={scan} ai={ai} onUpdated={onUpdated} />

      <div className="grid-2">
        <Card title="Score breakdown" subtitle="Points earned in each category">
          <ScoreMeters categories={a.categories} />
        </Card>
        <Card title="Strengths">
          {a.strengths.length ? (
            <ul className="checks">
              {a.strengths.map((s) => (
                <li key={s}><span className="text-good" aria-hidden="true">✓</span> {s}</li>
              ))}
            </ul>
          ) : (
            <p className="muted">None of the checked strengths were found.</p>
          )}
          {a.quantum_safe.length > 0 && (
            <>
              <h3>Already quantum-safe</h3>
              <ul className="tags">
                {a.quantum_safe.map((q) => <li key={q} className="tag tag-good">{q}</li>)}
              </ul>
            </>
          )}
        </Card>
      </div>

      <Findings a={a} />
      <Inventory a={a} />

      <div className="grid-2">
        <Card title="Key exchange groups" subtitle="Each group offered on its own">
          <GroupTable a={a} />
        </Card>
        <Card title="Protocol versions">
          <table className="table">
            <tbody>
              {a.protocols.map((p) => (
                <tr key={p.id}>
                  <th scope="row">{p.label}{p.legacy && <span className="muted small"> · deprecated</span>}</th>
                  <td><StatusChip status={p.status} badIfYes={p.legacy} /></td>
                </tr>
              ))}
            </tbody>
          </table>
          <h3>Certificate types offered</h3>
          <table className="table">
            <tbody>
              {a.cert_types.map((t) => (
                <tr key={t.id}>
                  <th scope="row">{t.label}</th>
                  <td><StatusChip status={t.status} /></td>
                  <td className="muted small">{t.leaf?.key_label ?? ''}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </Card>
      </div>

      <Suites a={a} />
      <Chain chain={a.chain} />
      <p className="muted small footnote">
        Results reflect what this computer’s OpenSSL could test from one network location against one server address
        ({scan.target.address}). {a.inconclusive > 0 && `${a.inconclusive} test(s) were inconclusive.`}
      </p>
    </article>
  )
}

function ExportMenu({ id }: { id: string }) {
  return (
    <details className="menu">
      <summary className="button">Export report</summary>
      <div className="menu-items" role="menu">
        <a role="menuitem" href={api.reportUrl(id, 'html')} download>HTML report</a>
        <a role="menuitem" href={api.reportUrl(id, 'md')} download>Markdown</a>
        <a role="menuitem" href={api.reportUrl(id, 'json')} download>JSON (full evidence)</a>
        <button type="button" role="menuitem" onClick={() => window.print()}>Print / save as PDF</button>
      </div>
    </details>
  )
}

function Findings({ a }: { a: Assessment }) {
  const [only, setOnly] = useState<Severity | null>(null)
  const shown = only ? a.findings.filter((f) => f.severity === only) : a.findings
  return (
    <Card title="Findings" subtitle="Select a severity to filter the list">
      <SeverityBar counts={a.finding_counts} active={only} onSelect={setOnly} />
      {only && (
        <p className="small">
          Showing {SEVERITY_LABEL[only].toLowerCase()} findings only.{' '}
          <button type="button" className="link" onClick={() => setOnly(null)}>Show all</button>
        </p>
      )}
      <ul className="findings">
        {shown.map((f) => (
          <li key={f.id} className={`finding sev-border-${f.severity}`}>
            <details open={f.severity === 'critical' || f.severity === 'high'}>
              <summary>
                <SeverityBadge severity={f.severity} />
                <span className="finding-title">{f.title}</span>
                <span className="muted small">{f.category}</span>
              </summary>
              <p>{f.detail}</p>
              <p className="rec"><b>Recommendation:</b> {f.recommendation}</p>
            </details>
          </li>
        ))}
      </ul>
    </Card>
  )
}

function Inventory({ a }: { a: Assessment }) {
  return (
    <Card
      title="Quantum-vulnerable cryptography inventory"
      subtitle="Every RSA, elliptic-curve and Diffie-Hellman dependency found. Key exchange is at risk today from recorded traffic; signatures only once a quantum computer exists."
    >
      {a.inventory.length ? (
        <div className="table-scroll">
          <table className="table">
            <thead>
              <tr><th>Risk</th><th>Component</th><th>Algorithm</th><th>Family</th><th>Threat</th><th>Note</th></tr>
            </thead>
            <tbody>
              {a.inventory.map((i, n) => (
                <tr key={n}>
                  <td>
                    <span className={`pill status-${i.quantum_risk === 'high' ? 'critical' : 'warning'}`}>
                      <span aria-hidden="true">{i.quantum_risk === 'high' ? '▲' : '!'}</span> {i.quantum_risk === 'high' ? 'High' : 'Medium'}
                    </span>
                  </td>
                  <td>{i.component}</td>
                  <td className="mono">{i.algorithm}</td>
                  <td>{i.family}</td>
                  <td>{i.threat}</td>
                  <td className="muted small">{i.note}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <p className="muted">No quantum-vulnerable algorithms were found.</p>
      )}
    </Card>
  )
}

function GroupTable({ a }: { a: Assessment }) {
  const kinds = [
    ['hybrid', 'Hybrid post-quantum'],
    ['pq', 'Pure ML-KEM'],
    ['classical', 'Classical'],
  ] as const
  return (
    <table className="table">
      <tbody>
        {kinds.map(([kind, label]) => (
          <GroupRows key={kind} label={label} groups={a.groups.filter((g) => g.kind === kind)} />
        ))}
      </tbody>
    </table>
  )
}

function GroupRows({ label, groups }: { label: string; groups: Assessment['groups'] }) {
  return (
    <>
      <tr className="subhead"><th colSpan={2}>{label}</th></tr>
      {groups.map((g) => (
        <tr key={g.id}>
          <th scope="row" className="mono">{g.id}</th>
          <td><StatusChip status={g.status} /></td>
        </tr>
      ))}
    </>
  )
}

function Suites({ a }: { a: Assessment }) {
  const [acceptedOnly, setAcceptedOnly] = useState(true)
  const rows = useMemo(() => {
    const all = [
      ...a.tls13.map((s) => ({ id: s.id, version: 'TLS 1.3', kex: 'ECDHE / hybrid', enc: s.enc, fs: true, aead: true, weak: false, status: s.status })),
      ...a.tls12.map((s) => ({ id: s.id, version: 'TLS 1.2', kex: s.kex, enc: s.enc, fs: s.forward_secret, aead: s.aead, weak: s.weak, status: s.status })),
    ]
    return acceptedOnly ? all.filter((r) => r.status === 'yes') : all
  }, [a, acceptedOnly])
  return (
    <Card title="Cipher suites" subtitle="TLS 1.3 suites and common TLS 1.2 suites, each offered on its own">
      <label className="toggle no-print">
        <input type="checkbox" checked={acceptedOnly} onChange={(e) => setAcceptedOnly(e.target.checked)} /> Accepted suites only
      </label>
      <div className="table-scroll">
        <table className="table">
          <thead>
            <tr><th>Suite</th><th>Version</th><th>Key exchange</th><th>Encryption</th><th>Forward secrecy</th><th>Status</th></tr>
          </thead>
          <tbody>
            {rows.map((r) => (
              <tr key={r.id}>
                <td className="mono small">{r.id}</td>
                <td>{r.version}</td>
                <td>{r.kex}</td>
                <td>{r.enc}{!r.aead && <span className="muted small"> (CBC)</span>}</td>
                <td>{r.fs ? 'Yes' : <span className="text-critical">No</span>}</td>
                <td><StatusChip status={r.status} badIfYes={r.weak || !r.fs || !r.aead} /></td>
              </tr>
            ))}
            {!rows.length && <tr><td colSpan={6} className="muted">No suites to show.</td></tr>}
          </tbody>
        </table>
      </div>
    </Card>
  )
}

function Chain({ chain }: { chain: CertSummary[] }) {
  return (
    <Card title="Certificate chain" subtitle="As the server sent it, leaf first">
      <ol className="chain">
        {chain.map((c, i) => {
          const left = daysUntil(c.not_after)
          return (
            <li key={c.fingerprint_sha256 ?? i} className="cert">
              {c.unreadable ? (
                <span className="muted">Unreadable certificate</span>
              ) : (
                <>
                  <div className="cert-head">
                    <b>{c.subject}</b>
                    <span className="muted small">
                      {i === 0 ? 'Server certificate' : c.self_signed ? 'Root CA' : 'Intermediate CA'}
                    </span>
                  </div>
                  <dl className="cert-grid">
                    <div><dt>Key</dt><dd>{c.key_label}</dd></div>
                    <div><dt>Signature</dt><dd className="mono small">{c.signature_algorithm}</dd></div>
                    <div><dt>Issuer</dt><dd>{c.issuer}</dd></div>
                    <div>
                      <dt>Valid until</dt>
                      <dd className={left !== null && left < 30 ? 'text-critical' : ''}>
                        {fmtDate(c.not_after)}{left !== null && left < 0 ? ' (expired)' : ''}
                      </dd>
                    </div>
                  </dl>
                  {i === 0 && c.alt_names && c.alt_names.length > 0 && (
                    <p className="muted small names">Names: {c.alt_names.slice(0, 8).join(', ')}{c.alt_names.length > 8 ? ` +${c.alt_names.length - 8} more` : ''}</p>
                  )}
                </>
              )}
            </li>
          )
        })}
      </ol>
    </Card>
  )
}
