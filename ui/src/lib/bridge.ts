/* One place that talks to the Rust core. Outside Tauri, a development build
   (or one built with VITE_SENTINEL_DEMO=1) falls back to clearly fake demo data
   so the UI can be reviewed in a browser. A production build never shows demo
   data: without the desktop core every call fails loudly instead. */
import { invoke } from '@tauri-apps/api/core'
import { listen } from '@tauri-apps/api/event'
import { DEMO_ASSESSMENTS, DEMO_FINDINGS, DEMO_LINKS, DEMO_TRAFFIC, demoEntry } from './demo'
import { fromRaw } from './format'
import type {
  MatchReplaceRule,
  Organizer,
  OastInteraction,
  OastProbe,
  OastStatus,
  PluginsView,
  OpenApiImport,
  HarImport,
  DomInspectorResult,
  AwsSignResult,
  WsFrameView,
  WsInfo,
  GraphqlResponse,
  CodeReviewView,
  LoginStep,
  SiteMap,
  HeldRequest,
  InterceptQueue,
  CompareView,
  IntruderReport,
  IntruderSpec,
  TokenAnalysis,
  AttackLink,
  Assessment,
  CoreStatus,
  HistoryEntry,
  ProxyStatus,
  RawFinding,
  RepeaterResponse,
  ScanFinding,
  ScanProgress,
  TaskRecord,
  UiFinding,
} from './types'

export const isTauri = typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window

/** Demo data is a review aid, never a substitute for real results. */
export const demoAllowed = !isTauri && (import.meta.env.DEV || import.meta.env.VITE_SENTINEL_DEMO === '1')
function noCore(): void {
  if (!demoAllowed) throw new Error('Sentinel core is not available. Open the Sentinel desktop app to see real data.')
}

/* Demo-only switches for reviewing states in a browser: ?demo=empty | error | stopped.
   They never apply inside the desktop shell. */
const demoMode = demoAllowed && typeof location !== 'undefined' ? new URLSearchParams(location.search).get('demo') : null
const demoFail = (what: string) => { throw new Error(`database is locked (os error 33) while reading ${what}`) }

let demoAssessments = [...DEMO_ASSESSMENTS]
let demoProxy: ProxyStatus = { listening: true, port: 8080, tor_enabled: false, tor_addr: '127.0.0.1:9050', upstream_url: '' }
const wait = (t: number) => new Promise(r => setTimeout(r, t))

export async function listAssessments(): Promise<Assessment[]> {
  if (isTauri) return invoke<Assessment[]>('list_assessments')
  noCore()
  if (demoMode === 'error') demoFail('assessments')
  if (demoMode === 'empty') return []
  return demoAssessments
}

export async function createAssessment(a: {
  name: string
  target: string
  environment: string
  scope: string
  methodology: string
}): Promise<Assessment> {
  if (isTauri) return invoke<Assessment>('create_assessment', a)
  noCore()
  const now = new Date().toISOString()
  const created: Assessment = { ...a, id: `demo-${Date.now()}`, status: 'Draft', created_at: now, updated_at: now }
  demoAssessments = [created, ...demoAssessments]
  return created
}

export async function deleteAssessment(id: string): Promise<void> {
  if (isTauri) return invoke('delete_assessment', { assessmentId: id })
  noCore()
  demoAssessments = demoAssessments.filter(a => a.id !== id)
}

export async function listFindings(assessmentId: string): Promise<UiFinding[]> {
  if (isTauri) {
    const raw = await invoke<RawFinding[]>('list_findings', { assessmentId })
    return raw.map(fromRaw)
  }
  noCore()
  // Demo: apply the decisions made in this browser session on top of the fixed sample.
  return (DEMO_FINDINGS[assessmentId] ?? []).map(f => {
    const d = demoDecisions.get(f.id)
    if (!d || d === 'Draft') return f
    if (d === 'Verified') return { ...f, status: 'Confirmed' as const }
    return { ...f, decision: d === 'False Positive' ? 'false-positive' as const : 'accepted-risk' as const }
  })
}

const demoDecisions = new Map<string, CoreStatus>()

/** Record the tester's decision. Verified confirms it; Draft reopens it. */
export async function updateFindingStatus(assessmentId: string, findingId: string, status: CoreStatus): Promise<void> {
  if (isTauri) {
    await invoke('update_finding_status', { assessmentId, findingId, status })
    return
  }
  noCore()
  await wait(250)
  if (demoMode === 'error') demoFail('finding')
  demoDecisions.set(findingId, status)
}

export async function listTraffic(limit = 200): Promise<HistoryEntry[]> {
  if (isTauri) return invoke<HistoryEntry[]>('list_traffic', { limit })
  noCore()
  if (demoMode === 'error') demoFail('history')
  if (demoMode === 'empty') return []
  return DEMO_TRAFFIC.slice(0, limit)
}

export async function proxyStatus(): Promise<ProxyStatus> {
  if (isTauri) return invoke<ProxyStatus>('proxy_status')
  noCore()
  if (demoMode === 'stopped') return { ...demoProxy, listening: false }
  return demoProxy
}

export async function caInfo(): Promise<{ path: string; pem_path: string }> {
  if (isTauri) return invoke('ca_info')
  noCore()
  return { path: 'sentinel-ca.crt', pem_path: 'sentinel-ca.pem' }
}

export async function setUpstreamProxy(url: string): Promise<ProxyStatus> {
  if (isTauri) return invoke<ProxyStatus>('set_upstream_proxy', { url })
  noCore()
  await wait(300)
  demoProxy = { ...demoProxy, upstream_url: url }
  return demoProxy
}

export async function setProxyMode(torEnabled: boolean, torAddr: string): Promise<ProxyStatus> {
  if (isTauri) return invoke<ProxyStatus>('set_proxy_mode', { torEnabled, torAddr })
  noCore()
  await wait(400)
  demoProxy = { ...demoProxy, tor_enabled: torEnabled, tor_addr: torAddr }
  return demoProxy
}

/** `scheme` is used when the Host header has no port, so an https target is never sent over plain http. */
export async function repeaterSend(rawRequest: string, scheme?: 'http' | 'https'): Promise<RepeaterResponse> {
  if (isTauri) return invoke<RepeaterResponse>('repeater_send', { rawRequest, scheme: scheme ?? null })
  noCore()
  await wait(380)
  const first = rawRequest.split('\n')[0] ?? ''
  const host = /^host:\s*(.+)$/im.exec(rawRequest)?.[1]?.trim() ?? 'portal.halden-freight.test'
  const path = first.split(' ')[1] ?? '/'
  const injected = /'|%27/.test(path)
  return {
    status_code: injected ? 500 : 200,
    status_text: injected ? 'Internal Server Error' : 'OK',
    protocol: 'HTTP/1.1',
    url: `https://${host}${path}`,
    headers_text: `Server: nginx/1.24.0\r\nContent-Type: application/json\r\nCache-Control: no-store`,
    body: injected
      ? `{"error":"ERROR: unterminated quoted string at or near \\"'10442''\\""}`
      : `{"order":{"id":"10442","status":"in_transit","eta":"2026-11-14"}}`,
    duration_ms: injected ? 63 : 71,
  }
}

/** Live proxy captures. Returns an unsubscribe function. */
export function onTraffic(cb: (e: HistoryEntry) => void): () => void {
  if (isTauri) {
    const un = listen<HistoryEntry>('traffic-captured', ev => cb(ev.payload))
    return () => { un.then(f => f()) }
  }
  if (!demoAllowed || demoMode) return () => {}
  let i = 0
  const t = setInterval(() => {
    if (i >= 8) return clearInterval(t)
    cb(demoEntry(i * 3 + 4, 0))
    i++
  }, 5200)
  return () => clearInterval(t)
}

export interface ProxyFindingNote { title: string; severity: string; url: string }

/** Passive findings filed from live proxy traffic (deduped per session).
    Returns an unsubscribe function. */
export function onProxyFinding(cb: (f: ProxyFindingNote) => void): () => void {
  if (isTauri) {
    const un = listen<ProxyFindingNote>('proxy-finding', ev => cb(ev.payload))
    return () => { un.then(f => f()) }
  }
  return () => {}
}

export interface ScanHandlers {
  onProgress: (p: ScanProgress) => void
  onFinding: (f: ScanFinding) => void
}

let demoCancel = false

/** Jobs as the core's TaskRegistry holds them. Used to recover scan progress
    after navigation or a reload, independent of any mounted view. */
export async function taskState(): Promise<TaskRecord[]> {
  if (isTauri) return invoke<TaskRecord[]>('task_state')
  noCore()
  return []
}

export interface IdorPlan {
  hypothesis_id: string
  url: string
  method: string
  owner_headers: [string, string][]
  other_headers: [string, string][]
}

export interface IdorValidation {
  hypothesis_id: string
  executed: boolean
  confirmed: boolean
  confidence: string
  requests_sent: number
  baseline_status: number | null
  other_status: number | null
  notes: string[]
  finding_id: string | null
}

export interface JwtPlan {
  hypothesis_id: string
  url: string
  method: string
  header_name: string
  header_template: string
  token: string
  expired_token: string | null
  tamper_claim: string
  tamper_value: unknown
}

export interface JwtTestResult {
  test: string
  accepted: boolean
  status: number
  note: string
}

export interface JwtValidation {
  hypothesis_id: string
  executed: boolean
  confirmed: boolean
  confidence: string
  requests_sent: number
  baseline_status: number | null
  results: JwtTestResult[]
  notes: string[]
  finding_id: string | null
}

export interface GraphqlPlan {
  hypothesis_id: string
  url: string
  owner_headers: [string, string][]
  other_headers: [string, string][]
  query: string
  variables: unknown | null
}

export interface GraphqlValidation {
  hypothesis_id: string
  executed: boolean
  confirmed: boolean
  confidence: string
  requests_sent: number
  baseline_status: number | null
  other_status: number | null
  notes: string[]
  finding_id: string | null
}

/** Run the JWT validation executor inside the project scope. */
export async function validateJwt(assessmentId: string, plan: JwtPlan): Promise<JwtValidation> {
  if (isTauri) return invoke<JwtValidation>('validate_jwt', { assessmentId, plan })
  noCore()
  await wait(400)
  return {
    hypothesis_id: plan.hypothesis_id,
    executed: true,
    confirmed: false,
    confidence: 'Potential',
    requests_sent: 3,
    baseline_status: 200,
    results: [
      { test: 'alg:none algorithm confusion', accepted: false, status: 401, note: 'rejected with 401' },
      { test: 'tampered claim with original signature', accepted: false, status: 401, note: 'rejected with 401' },
    ],
    notes: ['no genuinely expired signed token was supplied, so expiry enforcement was not tested'],
    finding_id: null,
  }
}

/** Run the GraphQL authorization probe inside the project scope. */
export async function validateGraphql(assessmentId: string, plan: GraphqlPlan): Promise<GraphqlValidation> {
  if (isTauri) return invoke<GraphqlValidation>('validate_graphql', { assessmentId, plan })
  noCore()
  await wait(400)
  return {
    hypothesis_id: plan.hypothesis_id,
    executed: true,
    confirmed: false,
    confidence: 'Potential',
    requests_sent: 2,
    baseline_status: 200,
    other_status: 200,
    notes: [],
    finding_id: null,
  }
}

/** Run the autonomous IDOR validation loop inside the project scope. The core
    refuses any out-of-scope URL before sending anything. */
export async function validateIdor(assessmentId: string, plan: IdorPlan): Promise<IdorValidation> {
  if (isTauri) return invoke<IdorValidation>('validate_idor', { assessmentId, plan })
  noCore()
  await wait(400)
  return {
    hypothesis_id: plan.hypothesis_id,
    executed: true,
    confirmed: false,
    confidence: 'Potential',
    requests_sent: 2,
    baseline_status: 200,
    other_status: 403,
    notes: ['second account was refused with 403; access control held'],
    finding_id: null,
  }
}

/** Ask the running scan to stop. Results found so far are kept. */
export async function cancelScan(): Promise<void> {
  if (isTauri) { await invoke('cancel_scan'); return }
  noCore()
  demoCancel = true
}

export async function startScan(assessmentId: string, target: string, h: ScanHandlers, login?: LoginStep | null, extraTargets?: string[] | null, ruleIds?: string[] | null): Promise<ScanFinding[]> {
  if (isTauri) {
    const un1 = listen<ScanProgress>('scan-progress', e => h.onProgress(e.payload))
    const un2 = listen<ScanFinding>('scan-finding', e => h.onFinding(e.payload))
    try {
      return await invoke<ScanFinding[]>('start_scan', { assessmentId, target, login: login ?? null, extraTargets: extraTargets ?? null, ruleIds: ruleIds ?? null })
    } finally {
      un1.then(f => f())
      un2.then(f => f())
    }
  }
  noCore()
  const rules: [string, string, ScanFinding[]][] = [
    ['ACTIVE-SSRF-001', 'Out-of-band checks', [{
      rule_id: 'ACTIVE-SSRF-001', title: 'Server-side request forgery', severity: 'High', confidence: 'Confirmed',
      status: 'Confirmed', description: 'The server fetched a URL supplied in the parameter \'url\'.', recommendation: 'Validate and allow-list outbound destinations.',
      evidence: 'A unique address was placed in \'url\' and the server contacted it: http interaction from 10.0.0.9.',
    }]],
    ['passive', 'Passive checks', [{
      rule_id: 'PASSIVE-COOKIE-001', title: "Session cookie 'session' readable by script", severity: 'Low', confidence: 'High',
      status: 'Potential', description: 'Set without HttpOnly.', recommendation: 'Set HttpOnly.', evidence: 'Set-Cookie: session=<redacted>; Path=/; Secure',
    }]],
    ['ACTIVE-SQLI-001', 'SQL injection', [{
      rule_id: 'ACTIVE-SQLI-001', title: 'SQL injection in order lookup', severity: 'Critical', confidence: 'Confirmed',
      status: 'Confirmed', description: 'New database error versus baseline, confirmed with a boolean pair.',
      recommendation: 'Use parameterized queries.', evidence: "id=10442' -> 500, syntax error",
    }]],
    ['ACTIVE-XSS-001', 'Cross-site scripting', [{
      rule_id: 'ACTIVE-XSS-001', title: 'Reflected cross-site scripting in search', severity: 'High', confidence: 'High',
      status: 'Potential', description: 'Verbatim unescaped reflection in an HTML text context.',
      recommendation: 'Encode output.', evidence: 'q reflected at offset 1184',
    }]],
    ['ACTIVE-PT-001', 'Path traversal', []],
  ]
  const out: ScanFinding[] = []
  demoCancel = false
  for (const [id, name, found] of rules) {
    for (const stage of ['baseline', 'mutate', 'observe', 'compare', 'verify']) {
      if (demoCancel) throw new Error('Scan cancelled. Results found before cancelling are kept.')
      h.onProgress({ rule_id: id, rule_name: name, stage, done: false })
      await wait(520)
    }
    for (const f of found) { h.onFinding(f); out.push(f) }
    h.onProgress({ rule_id: id, rule_name: name, stage: 'complete', done: true })
  }
  return out
}

/** Links between this project's findings: attack chains and shared root causes. */
export async function listAttackLinks(assessmentId: string): Promise<AttackLink[]> {
  if (isTauri) return invoke<AttackLink[]>('list_attack_links', { assessmentId })
  noCore()
  if (demoMode === 'error') demoFail('attack graph')
  return DEMO_LINKS[assessmentId] ?? []
}

/* ---------- Manual tools ---------- */

export async function compareMessages(left: string, right: string): Promise<CompareView> {
  if (isTauri) return invoke<CompareView>('compare_messages', { left, right })
  noCore()
  // Demo: a plain line diff, so the screen can be reviewed in a browser.
  const a = left.split(/\r?\n/), b = right.split(/\r?\n/)
  const lines: CompareView['text']['lines'] = []
  const n = Math.max(a.length, b.length)
  let added = 0, removed = 0
  for (let i = 0; i < n; i++) {
    if (a[i] === b[i]) lines.push({ op: 'Equal', left_line: i + 1, right_line: i + 1, text: a[i] ?? '' })
    else {
      if (a[i] !== undefined) { lines.push({ op: 'Delete', left_line: i + 1, right_line: null, text: a[i] }); removed++ }
      if (b[i] !== undefined) { lines.push({ op: 'Insert', left_line: null, right_line: i + 1, text: b[i] }); added++ }
    }
  }
  return { text: { lines, added, removed, identical: added + removed === 0, coarse: false }, headers: null, json: null }
}

export async function sequencerAnalyze(samples: string[], cls: string): Promise<TokenAnalysis> {
  if (isTauri) return invoke<TokenAnalysis>('sequencer_analyze', { samples, class: cls })
  noCore()
  await wait(300)
  if (samples.length < 8) throw new Error(`too few samples: got ${samples.length}, need at least 8`)
  const len = samples[0]?.length ?? 0
  return {
    class: cls, sample_count: samples.length, unique_count: new Set(samples).size,
    length: { min: len, max: len, fixed: true }, alphabet_size: 16,
    shannon_entropy_bits_per_char: 3.91, ideal_entropy_bits_per_char: 4, total_entropy_bits: 3.91 * len,
    per_position: [], observations: [{ kind: 'FixedPrefix', severity: 'Low', detail: 'Demo: every sample starts with the same 4 characters.' }],
    methodology: 'Demo data. Run the desktop app for a real analysis.', confidence: 40,
  }
}

/** Runs inside the project scope only; the core refuses any other host. */
export async function intruderRun(assessmentId: string, spec: IntruderSpec): Promise<IntruderReport> {
  if (isTauri) return invoke<IntruderReport>('intruder_run', { assessmentId, spec })
  noCore()
  await wait(700)
  const items = spec.sets[0]?.kind === 'list' ? spec.sets[0].items : ['1', '2', '3']
  const rows = items.map((p, i) => ({
    index: i, payloads: [p], status: i === 2 ? 500 : 200, length: i === 2 ? 233 : 412, words: 9, lines: 1,
    ms: 60 + i * 3, anomaly: i === 2, error: null,
  }))
  return { rows, sent: rows.length, skipped_out_of_scope: 0, cancelled: false, problems: [], baseline_status: 200, baseline_length: 412, baseline_ms: 63 }
}

export async function intruderCancel(): Promise<void> {
  if (isTauri) { await invoke('intruder_cancel'); return }
  noCore()
}

/* ---------- Interactive intercept ---------- */

let demoIntercept: InterceptQueue = { enabled: false, held: [] }

export async function interceptQueue(): Promise<InterceptQueue> {
  if (isTauri) return invoke<InterceptQueue>('intercept_queue')
  noCore()
  return demoIntercept
}

export async function interceptSet(enabled: boolean): Promise<boolean> {
  if (isTauri) return invoke<boolean>('intercept_set', { enabled })
  noCore()
  demoIntercept = enabled
    ? { enabled, held: [{ id: 'demo-held-1', method: 'POST', url: 'https://portal.halden-freight.test/api/login', held_at: new Date().toISOString(),
        raw_head: 'POST /api/login HTTP/1.1\r\nHost: portal.halden-freight.test\r\nContent-Type: application/json\r\nContent-Length: 41\r\n\r\n',
        raw_body: '{"user":"operator","password":"changeme"}', body_editable: true }] }
    : { enabled, held: [] }
  return enabled
}

/** Forward (optionally with an edited head and/or body) or drop a held request. */
export async function interceptDecide(id: string, action: 'forward' | 'drop', rawHead?: string, rawBody?: string): Promise<void> {
  if (isTauri) { await invoke('intercept_decide', { id, action, rawHead: rawHead ?? null, rawBody: rawBody ?? null }); return }
  noCore()
  demoIntercept = { ...demoIntercept, held: demoIntercept.held.filter(h => h.id !== id) }
}

export function onInterceptHeld(cb: (h: HeldRequest) => void): () => void {
  if (isTauri) {
    const un = listen<HeldRequest>('intercept-held', ev => cb(ev.payload))
    return () => { un.then(f => f()) }
  }
  return () => {}
}

/* ---------- Site map (crawler) ---------- */

export async function crawlSite(assessmentId: string, render?: boolean): Promise<SiteMap> {
  if (isTauri) return invoke<SiteMap>('crawl_site', { assessmentId, render: render ?? false })
  noCore()
  await wait(900)
  const base = 'https://portal.halden-freight.test'
  const mk = (url: string, status: number, ct: string, depth: number): import('./types').SiteEndpoint =>
    ({ url, method: 'GET', status, content_type: ct, has_params: url.includes('?'), depth })
  return {
    seed: base, scope: 'portal.halden-freight.test', fetched: 6, skipped_out_of_scope: 2, rendered: false,
    pages: [
      mk(base + '/', 200, 'text/html', 0),
      mk(base + '/search?q=shoes', 200, 'text/html', 1),
      mk(base + '/api/orders?id=1', 200, 'application/json', 1),
      mk(base + '/api/invoices?sort=date', 200, 'application/json', 1),
      mk(base + '/documents/download?file=manifest.pdf', 200, 'application/pdf', 2),
      mk(base + '/login', 200, 'text/html', 1),
    ],
  }
}

/* ---------- Proxy match & replace ---------- */

let demoMr: MatchReplaceRule[] = []
export async function matchReplaceGet(): Promise<MatchReplaceRule[]> {
  if (isTauri) return invoke<MatchReplaceRule[]>('match_replace_get')
  noCore()
  return demoMr
}
export async function matchReplaceSet(rules: MatchReplaceRule[]): Promise<void> {
  if (isTauri) { await invoke('match_replace_set', { rules }); return }
  noCore()
  demoMr = rules
}

/* ---------- Organizer (tags + notes) ---------- */

let demoOrganizer: Organizer = { tags: {}, notes: {} }

export async function listOrganizer(assessmentId: string): Promise<Organizer> {
  if (isTauri) return invoke<Organizer>('list_organizer', { assessmentId })
  noCore()
  return demoOrganizer
}

export async function addFindingTag(findingId: string, tag: string): Promise<void> {
  if (isTauri) { await invoke('add_finding_tag', { findingId, tag }); return }
  noCore()
  const t = tag.trim()
  if (!t) return
  const list = demoOrganizer.tags[findingId] ?? []
  if (!list.includes(t)) demoOrganizer = { ...demoOrganizer, tags: { ...demoOrganizer.tags, [findingId]: [...list, t] } }
}

export async function removeFindingTag(findingId: string, tag: string): Promise<void> {
  if (isTauri) { await invoke('remove_finding_tag', { findingId, tag }); return }
  noCore()
  const list = demoOrganizer.tags[findingId] ?? []
  demoOrganizer = { ...demoOrganizer, tags: { ...demoOrganizer.tags, [findingId]: list.filter(x => x !== tag) } }
}

export async function setFindingNote(findingId: string, note: string): Promise<void> {
  if (isTauri) { await invoke('set_finding_note', { findingId, note }); return }
  noCore()
  demoOrganizer = { ...demoOrganizer, notes: { ...demoOrganizer.notes, [findingId]: note } }
}

/* ---------- Collaborator (out-of-band interaction server) ---------- */

let demoOast: OastStatus = { running: false, base: '', port: 0 }
let demoProbes: OastProbe[] = []
let demoHits: OastInteraction[] = []
let demoCounter = 0

export async function oastStart(): Promise<OastStatus> {
  if (isTauri) return invoke<OastStatus>('oast_start')
  noCore()
  demoOast = { running: true, base: 'http://127.0.0.1:43119', port: 43119 }
  return demoOast
}

export async function oastStop(): Promise<OastStatus> {
  if (isTauri) return invoke<OastStatus>('oast_stop')
  noCore()
  demoOast = { running: false, base: '', port: 0 }
  return demoOast
}

export async function oastStatus(): Promise<OastStatus> {
  if (isTauri) return invoke<OastStatus>('oast_status')
  noCore()
  return demoOast
}

export async function oastMint(): Promise<OastProbe> {
  if (isTauri) return invoke<OastProbe>('oast_mint')
  noCore()
  if (!demoOast.running) throw new Error('Start the Collaborator before minting a probe.')
  demoCounter += 1
  const token = `sdemo${demoCounter.toString(16).padStart(6, '0')}`
  const probe = { token, url: `http://127.0.0.1:43119/${token}`, host: `${token}.127.0.0.1` }
  demoProbes = [probe, ...demoProbes]
  return probe
}

export async function oastInteractions(): Promise<OastInteraction[]> {
  if (isTauri) return invoke<OastInteraction[]>('oast_interactions')
  noCore()
  return demoHits
}

/* ---------- AWS SigV4 ---------- */

export interface AwsCredentials { accessKey: string; secretKey: string; sessionToken?: string }

/** Sign a raw request in place. Credentials are passed to the core for this
    one call; the core does not store or log them. */
export async function signAwsRequest(
  rawRequest: string,
  scheme: string,
  region: string,
  service: string,
  credentials: AwsCredentials,
): Promise<AwsSignResult> {
  if (isTauri) return invoke<AwsSignResult>('sign_aws_request', { rawRequest, scheme, region, service, credentials })
  noCore()
  return {
    raw_request: rawRequest,
    authorization: 'AWS4-HMAC-SHA256 Credential=DEMO/…, SignedHeaders=host;x-amz-date, Signature=demo',
    amz_date: 'DEMO',
    signed_headers: ['host', 'x-amz-date'],
  }
}

/* ---------- GraphQL editor (src/graphql) ---------- */

export interface GraphqlSendInput { url: string; query: string; variables?: unknown | null; operation?: string | null; cookie?: string | null }

/** True when the URL matches a common GraphQL endpoint path (a hint only). */
export function graphqlCheck(url: string): boolean {
  return /graphql|gql/i.test(url)
}

/** Send one GraphQL document. Invalid documents are rejected locally first. */
export async function graphqlSend(input: GraphqlSendInput): Promise<GraphqlResponse> {
  if (isTauri) return invoke<GraphqlResponse>('graphql_send', { input })
  noCore()
  return { status: 0, body: '', duration_ms: 0, is_graphql: false, schema: null }
}

/** Run the standard introspection query and parse the schema locally. */
export async function graphqlIntrospect(url: string, cookie?: string | null): Promise<GraphqlResponse> {
  if (isTauri) return invoke<GraphqlResponse>('graphql_introspect', { url, cookie: cookie ?? null })
  noCore()
  return { status: 0, body: '', duration_ms: 0, is_graphql: false, schema: null }
}

/* ---------- WebSocket inspector (src/websocket/client.rs) ---------- */
/** Open a WebSocket. Headers ride the handshake (cookies, authorization). */
export async function wsConnect(url: string, headers?: [string, string][]): Promise<WsInfo> {
  if (isTauri) return invoke<WsInfo>('ws_connect', { url, headers: headers ?? null })
  noCore()
  return { connection_id: 'demo', url, status: 101, subprotocol: null }
}

/** Frames read so far, oldest first. The UI polls this while open. */
export async function wsFrames(connectionId: string): Promise<WsFrameView[]> {
  if (isTauri) return invoke<WsFrameView[]>('ws_frames', { connectionId })
  noCore()
  return []
}

/** Send one frame: text (the common case), base64 binary, or a ping. */
export async function wsSend(connectionId: string, payload: string, opcode?: 'text' | 'binary' | 'ping'): Promise<void> {
  if (isTauri) return invoke<void>('ws_send', { connectionId, payload, opcode: opcode ?? null })
  noCore()
}

/** Close the connection and forget it. */
export async function wsClose(connectionId: string): Promise<void> {
  if (isTauri) return invoke<void>('ws_close', { connectionId })
  noCore()
}

/** True while the connection is open. */
export async function wsStatus(connectionId: string): Promise<boolean> {
  if (isTauri) return invoke<boolean>('ws_status', { connectionId })
  noCore()
  return false
}

/* ---------- Local source-code review (src/codereview) ---------- */

/** Review a local checkout: secrets (redacted in evidence), dangerous calls,
    weak crypto, disabled protections, dependency advisories. */
export async function codeReview(path: string): Promise<CodeReviewView> {
  if (isTauri) return invoke<CodeReviewView>('code_review', { path })
  noCore()
  return { findings: [], skipped: 0 }
}

/* ---------- Correlate (chains over stored findings) ---------- */
export async function correlateFindings(assessmentId: string): Promise<AttackLink[]> {
  if (isTauri) return invoke<AttackLink[]>('correlate_findings', { assessmentId })
  noCore()
  return []
}

/* ---------- DOM inspector (headless Chrome) ---------- */
export async function renderDom(assessmentId: string, url: string): Promise<DomInspectorResult> {
  if (isTauri) return invoke<DomInspectorResult>('render_dom', { assessmentId, url })
  noCore()
  const dom = '<!doctype html><html><head><title>Demo</title></head><body><h1>Demo page</h1><script>document.body.innerHTML = location.hash;</script></body></html>'
  return { url, chrome: 'google-chrome (demo)', dom, byte_count: dom.length, candidate_sinks: ['innerhtml'] }
}

/* ---------- Import (OpenAPI + HAR) ---------- */

export async function importOpenapi(content: string, baseUrl: string): Promise<OpenApiImport> {
  if (isTauri) return invoke<OpenApiImport>('import_openapi', { content, baseUrl })
  noCore()
  return {
    title: 'Demo API',
    version: '1.0.0',
    servers: [baseUrl],
    endpoints: [
      { method: 'GET', path: '/users/{id}', summary: 'Read a user', parameters: [{ name: 'id', location: 'path', required: true, param_type: 'string' }], request_body: null, responses: ['200 OK'] },
      { method: 'POST', path: '/login', summary: 'Sign in', parameters: [], request_body: 'application/json', responses: ['200 OK', '401 Unauthorized'] },
    ],
    urls: [`${baseUrl.replace(/\/$/, '')}/users/{id}`, `${baseUrl.replace(/\/$/, '')}/login`],
  }
}

export async function importHar(content: string): Promise<HarImport> {
  if (isTauri) return invoke<HarImport>('import_har', { content })
  noCore()
  return {
    entries: [
      { method: 'GET', url: 'https://app.example.test/login', status: 200, mime_type: 'text/html', size: 4096, at: new Date().toISOString() },
    ],
    urls: ['https://app.example.test/login'],
  }
}

/* ---------- Extender (plugin manifests) ---------- */

export async function listPlugins(): Promise<PluginsView> {
  if (isTauri) return invoke<PluginsView>('list_plugins')
  noCore()
  return {
    dir: 'plugins',
    api_version: '1.0',
    plugins: [
      {
        id: 'com.example.headers',
        name: 'Header Auditor',
        version: '0.3.1',
        author: 'Example',
        description: 'Reads response headers and flags missing security controls as evidence.',
        supported_api_version: '1.0',
        capabilities: [
          { id: 'EvidenceProvider', label: 'Evidence Provider', privileged: false },
          { id: 'Command', label: 'Command', privileged: false },
        ],
        valid: true,
        error: null,
      },
      {
        id: 'com.example.legacy',
        name: 'Legacy Exporter',
        version: '0.1.0',
        author: 'Example',
        description: 'An old manifest kept to show an invalid plugin.',
        supported_api_version: '0.9',
        capabilities: [{ id: 'Exporter', label: 'Exporter', privileged: false }],
        valid: false,
        error: 'API version mismatch: plugin requires 0.9, core supports 1.0',
      },
    ],
  }
}
