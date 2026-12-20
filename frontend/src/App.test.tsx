import { act, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import App from './App'
import cloudflare from './test/cloudflare.json'
import expired from './test/expired.json'
import type { Scan, ScanSummary } from './types'

const summary = (s: Scan): ScanSummary => ({
  id: s.id, created_at: s.created_at, host: s.target.host, port: s.target.port, score: s.assessment.score,
  grade: s.assessment.grade, pq_readiness: s.assessment.pq_readiness, risk_level: s.assessment.risk_level,
})

type Handler = (init?: RequestInit) => { status?: number; body: unknown }
let routes: Record<string, Handler>
let calls: { url: string; init?: RequestInit }[]

function mockFetch() {
  calls = []
  vi.stubGlobal('fetch', vi.fn(async (url: string, init?: RequestInit) => {
    calls.push({ url, init })
    const key = `${init?.method ?? 'GET'} ${url}`
    const handler = routes[key]
    if (!handler) return new Response(JSON.stringify({ error: 'Not found' }), { status: 404 })
    const { status = 200, body } = handler(init)
    return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
  }))
}

beforeEach(() => {
  window.location.hash = ''
  routes = {
    'GET /api/status': () => ({ body: { openssl: '3.6.2', post_quantum_tests: true, ai: { configured: true, model: 'gpt-6.2-sol' } } }),
    'GET /api/scans': () => ({ body: { scans: [summary(expired as Scan), summary(cloudflare as Scan)] } }),
    [`GET /api/scans/${cloudflare.id}`]: () => ({ body: cloudflare }),
    [`GET /api/scans/${expired.id}`]: () => ({ body: expired }),
  }
  mockFetch()
})
afterEach(() => vi.unstubAllGlobals())

async function openReport(scan: Scan) {
  window.location.hash = `#/scan/${scan.id}`
  render(<App />)
  return screen.findByRole('article', { name: `Report for ${scan.target.host}` })
}

describe('dashboard', () => {
  it('shows the empty state, history and OpenSSL status', async () => {
    render(<App />)
    expect(screen.getByRole('heading', { name: /analyze a website’s cryptography/i })).toBeInTheDocument()
    const history = await screen.findByRole('complementary', { name: 'Scan history' })
    expect(within(history).getByText('cloudflare.com')).toBeInTheDocument()
    expect(within(history).getByLabelText('Grade F, Poor')).toBeInTheDocument()
    expect(await screen.findByText(/OpenSSL 3\.6\.2 · post-quantum tests on/)).toBeInTheDocument()
  })

  it('shows a report: grade, readiness, score breakdown, inventory and tables', async () => {
    const report = await openReport(cloudflare as Scan)
    expect(within(report).getByRole('heading', { level: 1, name: 'cloudflare.com' })).toBeInTheDocument()
    expect(within(report).getByLabelText('Grade C, Fair')).toBeInTheDocument()
    expect(within(report).getByText('69')).toBeInTheDocument()
    expect(within(report).getByText('Post-quantum ready')).toBeInTheDocument()
    expect(within(report).getByRole('meter', { name: 'Post-quantum key exchange' })).toHaveAttribute('aria-valuenow', '30')
    const inventory = within(report).getByRole('heading', { name: /quantum-vulnerable cryptography inventory/i }).closest('section')!
    expect(within(inventory).getByText('RSA key transport')).toBeInTheDocument()
    expect(within(report).getByText('Key exchange: X25519 + ML-KEM-768 (hybrid)')).toBeInTheDocument()
    expect(within(report).getAllByText('X25519MLKEM768').length).toBeGreaterThan(0)
  })

  it('filters findings by severity from the severity bar', async () => {
    const user = userEvent.setup()
    const report = await openReport(expired as Scan)
    const findings = within(report).getByRole('heading', { name: 'Findings' }).closest('section')!
    expect(within(findings).getAllByRole('listitem').length).toBeGreaterThan(5)
    await user.click(within(findings).getByRole('button', { name: /^Critical: 1 of 11 findings/ }))
    expect(within(findings).getByText('Certificate has expired')).toBeInTheDocument()
    expect(within(findings).queryByText('No post-quantum key exchange')).not.toBeInTheDocument()
    await user.click(within(findings).getByRole('button', { name: 'Show all' }))
    expect(within(findings).getByText('No post-quantum key exchange')).toBeInTheDocument()
  })

  it('shows only accepted cipher suites until asked for all', async () => {
    const user = userEvent.setup()
    const report = await openReport(cloudflare as Scan)
    const suites = within(report).getByRole('heading', { name: 'Cipher suites' }).closest('section')!
    expect(within(suites).queryByText('TLS_DHE_RSA_WITH_AES_128_GCM_SHA256')).not.toBeInTheDocument()
    await user.click(within(suites).getByLabelText('Accepted suites only'))
    expect(within(suites).getByText('TLS_DHE_RSA_WITH_AES_128_GCM_SHA256')).toBeInTheDocument()
  })

  it('links every export format', async () => {
    const report = await openReport(cloudflare as Scan)
    const links = within(report).getAllByRole('menuitem', { hidden: true })
    const hrefs = links.map((l) => l.getAttribute('href')).filter(Boolean)
    expect(hrefs).toEqual(['html', 'md', 'json'].map((f) => `/api/scans/${cloudflare.id}/report.${f}`))
  })

  it('runs a scan and opens the result', async () => {
    const user = userEvent.setup()
    routes['POST /api/scans'] = () => ({ body: cloudflare })
    render(<App />)
    await user.type(screen.getByLabelText('Website to scan'), 'cloudflare.com')
    await user.click(screen.getByRole('button', { name: 'Scan' }))
    expect(await screen.findByRole('article', { name: 'Report for cloudflare.com' })).toBeInTheDocument()
    const post = calls.find((c) => c.init?.method === 'POST')!
    expect(JSON.parse(post.init!.body as string)).toEqual({ target: 'cloudflare.com' })
    expect(window.location.hash).toBe(`#/scan/${cloudflare.id}`)
  })

  it.each([200, 404])('ignores a stale report response after navigation (HTTP %i)', async (status) => {
    window.history.replaceState(null, '', `#/scan/${cloudflare.id}`)
    const fetchOther = fetch
    let respond!: (response: Response) => void
    const delayed = new Promise<Response>((resolve) => { respond = resolve })
    vi.stubGlobal('fetch', (url: string, init?: RequestInit) =>
      url === `/api/scans/${cloudflare.id}` ? delayed : fetchOther(url, init))

    render(<App />)
    act(() => {
      window.history.replaceState(null, '', `#/scan/${expired.id}`)
      window.dispatchEvent(new HashChangeEvent('hashchange'))
    })
    const currentName = `Report for ${expired.target.host}`
    expect(await screen.findByRole('article', { name: currentName })).toBeInTheDocument()

    await act(async () => {
      respond(new Response(JSON.stringify(status === 200 ? cloudflare : { error: 'Scan not found' }), { status }))
    })
    expect(screen.getByRole('article', { name: currentName })).toBeInTheDocument()
    expect(screen.queryByRole('alert')).not.toBeInTheDocument()
  })

  it('shows security warnings, the AI key in use and the encryption state', async () => {
    routes['GET /api/status'] = () => ({ body: {
      openssl: '3.6.2', post_quantum_tests: true,
      ai: { configured: true, model: 'gpt-6.2-sol', host: 'api.openai.com', key: '…wxyz', key_source: 'keychain',
            blocked: '', used_today: 3, daily_limit: 50, redact_hosts: false },
      security: { commit: '0123456789ab', data_encryption: 'keychain', retention_days: 90 },
      warnings: ['The OpenSSL program at /opt/openssl has changed since install (different SHA-256).'],
    } })
    render(<App />)
    expect(await screen.findByRole('status')).toHaveTextContent('changed since install')
    expect(screen.getByText(/AI: key …wxyz \(keychain\) → api\.openai\.com · 3\/50 today/)).toBeInTheDocument()
    expect(screen.getByText(/Saved scans encrypted \(key in Keychain\) · kept 90 days · build 0123456/)).toBeInTheDocument()
  })

  it('sends the optional client tag with a scan', async () => {
    const user = userEvent.setup()
    routes['POST /api/scans'] = () => ({ body: { ...cloudflare, client: 'Acme Corp' } })
    render(<App />)
    await user.type(screen.getByLabelText('Website to scan'), 'cloudflare.com')
    await user.type(screen.getByLabelText('Client or engagement (optional)'), 'Acme Corp')
    await user.click(screen.getByRole('button', { name: 'Scan' }))
    const report = await screen.findByRole('article', { name: 'Report for cloudflare.com' })
    expect(within(report).getByText(/For Acme Corp/)).toBeInTheDocument()
    const post = calls.find((c) => c.init?.method === 'POST')!
    expect(JSON.parse(post.init!.body as string)).toEqual({ target: 'cloudflare.com', client: 'Acme Corp' })
  })

  it('keeps the report’s client when scanning it again', async () => {
    const user = userEvent.setup()
    const tagged = { ...cloudflare, client: 'Acme Corp' } as Scan
    routes[`GET /api/scans/${cloudflare.id}`] = () => ({ body: tagged })
    routes['POST /api/scans'] = () => ({ body: tagged })
    const report = await openReport(tagged)
    await user.type(screen.getByLabelText('Client or engagement (optional)'), 'Someone Else')
    await user.click(within(report).getByRole('button', { name: 'Scan again' }))
    await waitFor(() => expect(calls.some((c) => c.init?.method === 'POST')).toBe(true))
    const post = calls.find((c) => c.init?.method === 'POST')!
    expect(JSON.parse(post.init!.body as string)).toEqual({ target: 'cloudflare.com:443', client: 'Acme Corp' })
  })

  it('shows the server’s explanation when a scan is refused', async () => {
    const user = userEvent.setup()
    routes['POST /api/scans'] = () => ({ status: 422, body: { error: '10.0.0.1 is a private or reserved address. Only public websites can be scanned.' } })
    render(<App />)
    await user.type(screen.getByLabelText('Website to scan'), '10.0.0.1')
    await user.click(screen.getByRole('button', { name: 'Scan' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('private or reserved address')
  })

  it('shows text from certificates as text, never as HTML', async () => {
    const hostile = structuredClone(cloudflare) as Scan
    hostile.assessment.chain[0].subject = '<img src=x onerror="window.__hacked=1">'
    routes[`GET /api/scans/${hostile.id}`] = () => ({ body: hostile })
    const report = await openReport(hostile)
    expect(within(report).getByText('<img src=x onerror="window.__hacked=1">')).toBeInTheDocument()
    expect(report.querySelector('img')).toBeNull()
  })

  it('deletes a scan after confirming', async () => {
    const user = userEvent.setup()
    vi.stubGlobal('confirm', () => true)
    routes[`DELETE /api/scans/${cloudflare.id}`] = () => ({ body: { deleted: true } })
    await openReport(cloudflare as Scan)
    await user.click(screen.getByRole('button', { name: 'Delete' }))
    await waitFor(() => expect(screen.queryByRole('article')).not.toBeInTheDocument())
    expect(calls.some((c) => c.init?.method === 'DELETE')).toBe(true)
    await act(async () => {})
  })

  it('writes an AI overview on request and shows it labeled as AI-generated', async () => {
    const user = userEvent.setup()
    const withAi = structuredClone(cloudflare) as Scan
    withAi.ai = {
      headline: 'Hybrid ML-KEM <script>is on</script> by default.',
      overview: 'Modern browsers are protected; older clients are not.',
      readiness: 'partially_ready',
      quantum_risk: 'medium',
      harvest_now_decrypt_later: 'Clients without ML-KEM remain exposed.',
      authentication_risk: 'ECDSA and RSA certificates will need ML-DSA.',
      already_protected: ['Key exchange: X25519MLKEM768'],
      recommendations: [
        { title: 'Disable TLS 1.0 and 1.1', priority: 'now', effort: 'low', owner: 'Web server / CDN administrator', details: 'Remove legacy protocols.' },
        { title: 'Plan ML-DSA certificates', priority: 'when_available', effort: 'medium', owner: 'Certificate owner', details: 'Track CA support.' },
      ],
      technical_notes: ['Both certificates are served.'],
      caveats: ['One address was tested.'],
      model: 'gpt-6.2-sol',
      created_at: '2026-12-06T05:00:00+00:00',
    }
    routes[`POST /api/scans/${cloudflare.id}/ai`] = () => ({ body: withAi })
    const report = await openReport(cloudflare as Scan)
    const card = within(report).getByRole('heading', { name: /AI overview/ }).closest('section')!
    await user.click(within(card).getByRole('button', { name: 'Generate AI overview' }))
    expect(await within(card).findByText('Hybrid ML-KEM <script>is on</script> by default.')).toBeInTheDocument()
    expect(card.querySelector('script')).toBeNull()
    expect(within(card).getByText(/AI-generated by gpt-6\.2-sol/)).toBeInTheDocument()
    expect(within(card).getByText('Readiness: Partially ready')).toBeInTheDocument()
    expect(within(card).getByText('Disable TLS 1.0 and 1.1')).toBeInTheDocument()
    expect(within(card).getByRole('button', { name: 'Regenerate' })).toBeInTheDocument()
    const post = calls.find((c) => c.url.endsWith('/ai'))!
    expect(post.init?.headers).toEqual({ 'Content-Type': 'application/json' })
  })

  it('explains how to turn AI on when there is no key, and shows AI errors', async () => {
    routes['GET /api/status'] = () => ({ body: { openssl: '3.6.2', post_quantum_tests: true, ai: { configured: false, model: 'gpt-6.2-sol' } } })
    const report = await openReport(cloudflare as Scan)
    const card = within(report).getByRole('heading', { name: /AI overview/ }).closest('section')!
    expect(await within(card).findByText(/AI overviews are off/)).toBeInTheDocument()
    expect(within(card).queryByRole('button')).toBeNull()
  })

  it('shows an AI error without losing the report', async () => {
    const user = userEvent.setup()
    routes[`POST /api/scans/${cloudflare.id}/ai`] = () => ({ status: 502, body: { error: 'OpenAI rejected the API key. Check OPENAI_API_KEY in .env.' } })
    const report = await openReport(cloudflare as Scan)
    const card = within(report).getByRole('heading', { name: /AI overview/ }).closest('section')!
    await user.click(within(card).getByRole('button', { name: 'Generate AI overview' }))
    expect(await within(card).findByRole('alert')).toHaveTextContent('rejected the API key')
    expect(screen.getByRole('article', { name: 'Report for cloudflare.com' })).toBeInTheDocument()
  })

  it('Given a saved AI overview, when regeneration fails, then the old overview and the error stay visible', async () => {
    const user = userEvent.setup()
    const saved = { ...cloudflare, ai: {
      headline: 'Previously saved overview',
      overview: 'Previous assessment.',
      readiness: 'partially_ready',
      quantum_risk: 'medium',
      harvest_now_decrypt_later: '',
      authentication_risk: '',
      already_protected: [],
      recommendations: [],
      technical_notes: [],
      caveats: [],
      model: 'fixture-model',
      created_at: '2026-12-06T05:00:00+00:00',
    } } as Scan
    routes[`GET /api/scans/${saved.id}`] = () => ({ body: saved })
    routes[`POST /api/scans/${saved.id}/ai`] = () => ({
      status: 502, body: { error: 'OpenAI returned an unreadable answer' },
    })
    const report = await openReport(saved)
    expect(within(report).getByText('Previously saved overview')).toBeInTheDocument()
    await user.click(within(report).getByRole('button', { name: 'Regenerate' }))
    expect(await within(report).findByRole('alert')).toHaveTextContent('OpenAI returned an unreadable answer')
    expect(within(report).getByText('Previously saved overview')).toBeInTheDocument()
  })

  it('Given two saved reports, when the latest selection loads first, then an older response cannot replace it', async () => {
    const user = userEvent.setup()
    const fetch = globalThis.fetch
    const responses = new Map<string, (response: Response) => void>()
    vi.stubGlobal('fetch', vi.fn((url: string, init?: RequestInit) => {
      if (url.startsWith('/api/scans/')) {
        return new Promise<Response>((resolve) => responses.set(url, resolve))
      }
      return fetch(url, init)
    }))
    const response = (scan: unknown) => new Response(JSON.stringify(scan), {
      headers: { 'Content-Type': 'application/json' },
    })
    render(<App />)
    const history = await screen.findByRole('complementary', { name: 'Scan history' })
    const first = await within(history).findByRole('link', { name: /expired\.badssl\.com/ })
    const second = await within(history).findByRole('link', { name: /cloudflare\.com/ })
    await user.click(first)
    await waitFor(() => expect(responses.has(`/api/scans/${expired.id}`)).toBe(true))
    await user.click(second)
    await waitFor(() => expect(responses.has(`/api/scans/${cloudflare.id}`)).toBe(true))
    await act(async () => responses.get(`/api/scans/${cloudflare.id}`)!(response(cloudflare)))
    expect(screen.getByRole('article', { name: 'Report for cloudflare.com' })).toBeInTheDocument()
    await act(async () => responses.get(`/api/scans/${expired.id}`)!(response(expired)))
    expect(screen.getByRole('article', { name: 'Report for cloudflare.com' })).toBeInTheDocument()
    expect(window.location.hash).toBe(`#/scan/${cloudflare.id}`)
  })
})
