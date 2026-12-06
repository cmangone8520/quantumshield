import { useState } from 'react'
import { GRADE_TEXT, SEVERITIES, SEVERITY_ICON, SEVERITY_LABEL } from '../format'
import type { Assessment, Grade, Severity } from '../types'

const GRADE_STATUS: Record<Grade, 'good' | 'warning' | 'serious' | 'critical'> = {
  A: 'good', B: 'good', C: 'warning', D: 'serious', F: 'critical',
}

export function GradeBadge({ grade, size = 'lg' }: { grade: Grade; size?: 'lg' | 'sm' }) {
  return (
    <span className={`grade grade-${size} status-${GRADE_STATUS[grade]}`} aria-label={`Grade ${grade}, ${GRADE_TEXT[grade]}`}>
      {grade}
    </span>
  )
}

/** One meter per score category: the fill is the points earned, the track the points available. */
export function ScoreMeters({ categories }: { categories: Assessment['categories'] }) {
  return (
    <ul className="meters">
      {categories.map((c) => {
        const pct = c.max ? (c.score / c.max) * 100 : 0
        return (
          <li key={c.id} className="meter-row">
            <div className="meter-head">
              <span>{c.label}</span>
              <span className="num">
                {c.score}
                <span className="muted">/{c.max}</span>
              </span>
            </div>
            <div
              className="meter"
              role="meter"
              aria-label={c.label}
              aria-valuemin={0}
              aria-valuemax={c.max}
              aria-valuenow={c.score}
              title={`${c.label}: ${c.score} of ${c.max} points`}
            >
              {pct > 0 && <div className="meter-fill" style={{ width: `${pct}%` }} />}
            </div>
          </li>
        )
      })}
    </ul>
  )
}

/** Findings by severity as one segmented bar; each part names its count, and the legend names each severity. */
export function SeverityBar({
  counts,
  active,
  onSelect,
}: {
  counts: Record<Severity, number>
  active: Severity | null
  onSelect: (s: Severity | null) => void
}) {
  const [hover, setHover] = useState<Severity | null>(null)
  const total = SEVERITIES.reduce((n, s) => n + counts[s], 0)
  if (!total) return <p className="muted">No findings.</p>
  const parts = SEVERITIES.filter((s) => counts[s] > 0)
  return (
    <div className="sevbar-wrap">
      <div className="sevbar" role="group" aria-label={`Findings by severity: ${parts.map((s) => `${counts[s]} ${SEVERITY_LABEL[s]}`).join(', ')}`}>
        {parts.map((s) => {
          const share = (counts[s] / total) * 100
          return (
            <button
              key={s}
              type="button"
              className={`sevbar-part sev-${s}${active && active !== s ? ' dim' : ''}`}
              style={{ flexGrow: counts[s] }}
              aria-pressed={active === s}
              aria-label={`${SEVERITY_LABEL[s]}: ${counts[s]} of ${total} findings. Show only these.`}
              onMouseEnter={() => setHover(s)}
              onMouseLeave={() => setHover(null)}
              onFocus={() => setHover(s)}
              onBlur={() => setHover(null)}
              onClick={() => onSelect(active === s ? null : s)}
            >
              {share >= 9 && <span className="sevbar-label">{counts[s]}</span>}
              {hover === s && (
                <span className="tip" role="tooltip">
                  <b>{SEVERITY_LABEL[s]}</b> · {counts[s]} finding{counts[s] === 1 ? '' : 's'} ({Math.round(share)}%)
                </span>
              )}
            </button>
          )
        })}
      </div>
      <ul className="legend">
        {SEVERITIES.map((s) => (
          <li key={s} className={counts[s] ? '' : 'muted'}>
            <span className={`sev-icon sev-text-${s}`} aria-hidden="true">{SEVERITY_ICON[s]}</span>
            {SEVERITY_LABEL[s]}
            {/* Counts the bar couldn't print inside a narrow part */}
            {counts[s] > 0 && (counts[s] / total) * 100 < 9 ? <span className="num"> {counts[s]}</span> : null}
          </li>
        ))}
      </ul>
    </div>
  )
}

export function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <span className={`sev-badge sev-${severity}`}>
      <span aria-hidden="true">{SEVERITY_ICON[severity]}</span> {SEVERITY_LABEL[severity]}
    </span>
  )
}
