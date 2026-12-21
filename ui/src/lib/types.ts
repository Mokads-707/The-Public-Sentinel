export interface Assessment {
  id: string
  name: string
  target: string
  environment: string
  scope: string
  methodology: string
  status: string
  created_at: string
  updated_at: string
}

/** Raw finding row as the Rust `Finding` model serializes it. */
export interface RawFinding {
  id: string
  assessment_id: string
  title: string
  description: string
  severity: string
  confidence: string
  status: string
  impact?: string
  recommendation?: string
  references?: string[] | string
  created_at?: string
  /** Verification record captured by the scanner (see src/scanner/sdk/record.rs). */
  record?: RawRecord | null
}

export interface RawRecord {
  technique: string
  parameter: string
  payload: string
  endpoint: string
  baseline: string | null
  observed: string
  delta: string
  reproduction: string
  corroborated_by?: string[]
  /** Absent for passive observations, which answer no gate questions on their own. */
  gate?: { question: string; answer: string; state: 'passed' | 'failed' | 'open' }[]
  /** Present when the finding came from the autonomous IDOR validation loop. */
  idor?: IdorOutcome
  /** Present when the finding came from the JWT validation executor. */
  jwt?: JwtOutcome
  /** Present when the finding came from the GraphQL authorization probe. */
  graphql?: GraphqlOutcome
}

export interface IdorOutcome {
  confirmed: boolean
  confidence: string
  requests_sent: number
  baseline_status: number | null
  other_status: number | null
  notes: string[]
}

export interface JwtOutcome {
  confirmed: boolean
  confidence: string
  requests_sent: number
  baseline_status: number | null
  results: { test: string; accepted: boolean; status: number; note: string }[]
  notes: string[]
}

export interface GraphqlOutcome {
  confirmed: boolean
  confidence: string
  requests_sent: number
  baseline_status: number | null
  other_status: number | null
  notes: string[]
}

export interface HistoryEntry {
  id: string
  timestamp: string
  method: string
  scheme: string
  host: string
  port: number
  path: string
  query: string
  url: string
  protocol: string
  status_code: number
  request_size: number
  response_size: number
  duration_ms: number
  tls_enabled: boolean
  request_headers: string
  response_headers: string
}

export interface RepeaterResponse {
  status_code: number
  status_text: string
  protocol: string
  url: string
  headers_text: string
  body: string
  duration_ms: number
}

export interface ProxyStatus {
  listening: boolean
  port: number
  tor_enabled: boolean
  tor_addr: string
  upstream_url: string
}

export interface ScanFinding {
  rule_id: string
  title: string
  severity: string
  confidence: string
  status: string
  description: string
  recommendation: string
  evidence: string
}

export interface ScanProgress {
  rule_id: string
  rule_name: string
  stage: string
  done: boolean
}

/** A job as the core's TaskRegistry serializes it (`src-tauri/src/execution.rs`).
    Survives UI navigation because it lives in the core, not a component. */
export interface TaskRecord {
  id: string
  name: string
  status: 'queued' | 'initializing' | 'running' | 'canceling' | 'canceled' | 'completed' | 'failed'
  phase: string
  progress: number | null
  started_at: string
  finished_at: string | null
  findings: number
  log: string[]
}

/** The five verification statuses. Never merged, renamed or abbreviated. */
export type VerificationStatus =
  | 'Confirmed'
  | 'Detected'
  | 'Potential'
  | 'Needs Manual Verification'
  | 'Informational'

export const STATUS_ORDER: VerificationStatus[] = [
  'Confirmed',
  'Detected',
  'Needs Manual Verification',
  'Potential',
  'Informational',
]

export type Severity = 'Critical' | 'High' | 'Medium' | 'Low' | 'Informational'
export const SEVERITY_ORDER: Severity[] = ['Critical', 'High', 'Medium', 'Low', 'Informational']

export type GateState = 'passed' | 'failed' | 'open'

export interface GateStep {
  question: string
  answer: string
  state: GateState
}

/** The tester's decision, stored in the core's finding status field. Separate from verification. */
export type Decision = 'false-positive' | 'accepted-risk'
/** Labels the core's FindingStatus accepts. */
export type CoreStatus = 'Draft' | 'Verified' | 'False Positive' | 'Accepted Risk'

/** Finding as the UI reasons about it. */
export interface UiFinding {
  id: string
  decision?: Decision
  title: string
  severity: Severity
  status: VerificationStatus
  confidence: string
  description: string
  impact: string
  recommendation: string
  references: string[]
  endpoint?: string
  parameter?: string
  rule?: string
  created_at?: string
  gate?: GateStep[]
  baseline?: string
  observed?: string
  /** Substring of `observed` that is the delta to highlight. */
  delta?: string
  reproduction?: string
  /** Autonomous IDOR validation outcome, when this finding came from that loop. */
  idor?: IdorOutcome
  /** JWT validation outcome, when this finding came from that executor. */
  jwt?: JwtOutcome
  /** GraphQL authorization outcome, when this finding came from that probe. */
  graphql?: GraphqlOutcome
}

export type View =
  | 'overview'
  | 'proxy'
  | 'intercept'
  | 'sitemap'
  | 'repeater'
  | 'intruder'
  | 'scanner'
  | 'decoder'
  | 'comparer'
  | 'sequencer'
  | 'findings'
  | 'graph'
  | 'organizer'
  | 'collaborator'
  | 'extender'
  | 'import'
  | 'websockets'
  | 'graphql'
  | 'codereview'
  | 'correlate'
  | 'dom'
  | 'reports'
  | 'logger'
  | 'settings'

/** A link between two findings on the attack graph (src/scanner/chains.rs). */
export interface CodeHint {
  location: string
  from_finding: string
  /** Always "Inferred from responses, not source". */
  basis: string
}

export interface AttackLink {
  id: string
  a: string
  b: string
  kind: 'attack-chain' | 'same-root-cause' | 'makes-worse'
  kind_label: string
  /** strong: matching facts in the stored responses. possible: a known pattern, not exercised end to end. */
  strength: 'strong' | 'possible'
  title: string
  combined_severity: string
  how: string
  in_code: CodeHint[]
  evidence: string[]
  if_unfixed: string
  breaks: string[]
  fix_first: string
}

/* Manual tools (src/desktop_api.rs) */
export interface CompareView {
  text: { lines: { op: 'Equal' | 'Insert' | 'Delete'; left_line: number | null; right_line: number | null; text: string }[]; added: number; removed: number; identical: boolean; coarse: boolean }
  headers: { changes: { name: string; kind: 'Added' | 'Removed' | 'Changed'; left: string | null; right: string | null }[]; identical: boolean } | null
  json: { changes: { path: string; kind: 'Added' | 'Removed' | 'Changed'; left: unknown; right: unknown }[]; identical: boolean } | null
}

export interface TokenAnalysis {
  class: string
  sample_count: number
  unique_count: number
  length: { min: number; max: number; fixed: boolean }
  alphabet_size: number
  shannon_entropy_bits_per_char: number
  ideal_entropy_bits_per_char: number
  total_entropy_bits: number
  per_position: { position: number; samples: number; distinct_chars: number; entropy_bits: number; max_entropy_bits: number; most_common: [string, number] | null }[]
  observations: { kind: string; severity: 'Informational' | 'Low' | 'Medium'; detail: string }[]
  methodology: string
  confidence: number
}

export type PayloadSpec = { kind: 'list'; items: string[] } | { kind: 'numeric'; start: number; end: number; step: number }
export interface IntruderSpec {
  template: string
  mode: 'sniper' | 'pitchfork' | 'cluster-bomb'
  encoding: 'none' | 'url' | 'base64' | 'hex'
  sets: PayloadSpec[]
  concurrency: number
  rate_per_sec: number
  max_requests: number
}
export interface IntruderRow { index: number; payloads: string[]; status: number; length: number; words: number; lines: number; ms: number; anomaly: boolean; error: string | null }
export interface IntruderReport {
  rows: IntruderRow[]
  sent: number
  skipped_out_of_scope: number
  cancelled: boolean
  problems: string[]
  baseline_status: number
  baseline_length: number
  baseline_ms: number
}

/** A request held by interactive intercept (src/proxy/intercept_gate.rs). */
export interface HeldRequest { id: string; method: string; url: string; raw_head: string; raw_body: string; body_editable: boolean; held_at: string }
export interface InterceptQueue { enabled: boolean; held: HeldRequest[] }

/** Site map from the crawler (src/crawler/sitemap.rs). */
export interface SiteEndpoint { url: string; method: string; status: number; content_type: string; has_params: boolean; depth: number }
export interface SiteMap { seed: string; scope: string; pages: SiteEndpoint[]; fetched: number; skipped_out_of_scope: number; rendered?: boolean }

/** A stored sign-in step (src/scanner/auth_step.rs) for scanning authed areas. */
export type LoggedOutSignal =
  | { kind: 'status'; codes: number[] }
  | { kind: 'redirect-contains'; needle: string }
  | { kind: 'body-contains'; needle: string }
export interface LoginStep {
  method: string
  url: string
  headers: [string, string][]
  body: string | null
  content_type: string | null
  logged_out: LoggedOutSignal
}

/** Proxy match-and-replace rule (src/proxy/match_replace.rs). */
export interface MatchReplaceRule { id: string; enabled: boolean; name: string; match_text: string; replace_with: string; is_regex: boolean }

/** Organizer state: tags and notes keyed by finding id (src/db/repository.rs). */
export interface Organizer { tags: Record<string, string[]>; notes: Record<string, string> }

/** The out-of-band interaction server (src/oast/). */
export interface OastStatus { running: boolean; base: string; port: number }
export interface OastProbe { token: string; url: string; host: string }
export interface OastInteraction { token: string; protocol: string; source: string; detail: string; at: string }

/** A plugin manifest discovered by the engine (src/plugins/). */
export interface PluginCapability { id: string; label: string; privileged: boolean }
export interface PluginInfo {
  id: string
  name: string
  version: string
  author: string
  description: string
  supported_api_version: string
  capabilities: PluginCapability[]
  valid: boolean
  error: string | null
}
export interface PluginsView { dir: string; api_version: string; plugins: PluginInfo[] }

/** Imported API descriptions and traffic (src/openapi, src/har). */
export interface OpenApiParameter { name: string; location: string; required: boolean; param_type: string }
export interface OpenApiEndpoint {
  method: string
  path: string
  summary: string | null
  parameters: OpenApiParameter[]
  request_body: string | null
  responses: string[]
}
export interface OpenApiImport { title: string; version: string; servers: string[]; endpoints: OpenApiEndpoint[]; urls: string[] }
export interface HarEntry { method: string; url: string; status: number; mime_type: string; size: number; at: string }
export interface HarImport { entries: HarEntry[]; urls: string[] }

/** Rendered DOM from the headless browser (src/crawler/browser.rs). */
export interface DomInspectorResult { url: string; chrome: string; dom: string; byte_count: number; candidate_sinks: string[] }

/** AWS SigV4 signing result (src-tauri sign_aws_request). */
export interface AwsSignResult { raw_request: string; authorization: string; amz_date: string; signed_headers: string[] }

/** A frame read from a live WebSocket (src/websocket/client.rs). */
export interface WsFrameView { id: string; direction: 'in' | 'out'; opcode: string; text: string | null; preview: string; length: number; timestamp: string }

/** WebSocket handshake result (src-tauri ws_connect). */
export interface WsInfo { connection_id: string; url: string; status: number; subprotocol: string | null }

/** A finding from the local source-code review (src/codereview). */
export interface CodeFindingView { rule_id: string; title: string; severity: string; confidence: string; file: string; line: number; evidence: string; description: string; recommendation: string }

/** Code-review result bundle (src-tauri code_review). */
export interface CodeReviewView { findings: CodeFindingView[]; skipped: number }

/** GraphQL response (src-tauri graphql_send / graphql_introspect). */
export interface GraphqlResponse { status: number; body: string; duration_ms: number; is_graphql: boolean; schema: { queries: { name: string; returnType: string }[]; mutations: { name: string; returnType: string }[] } | null }
