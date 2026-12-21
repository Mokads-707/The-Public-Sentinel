import { useEffect, useState } from 'react'
import { Play } from '@phosphor-icons/react'
import { asSeverity, asStatus, hostnameOf, inScope } from '../lib/format'
import type { LoginStep, LoggedOutSignal } from '../lib/types'
import { useApp } from '../state'
import { Lattice, SeverityTag, StatusMark } from '../components/Marks'

const STAGES = ['baseline', 'mutate', 'observe', 'compare', 'verify'] as const
/** Ids match the engine's rule ids (scan-progress and scan-finding events). */
const RULES = [
  { id: 'passive', name: 'Passive checks', note: 'Security headers and cookie attributes, read from one ordinary response. Nothing is injected.' },
  { id: 'ACTIVE-SQLI-001', name: 'SQL injection', note: 'Error, boolean, union and time-based. Time needs absolute and relative delay.' },
  { id: 'ACTIVE-XSS-001', name: 'Cross-site scripting', note: 'Only verbatim, unescaped reflections in an HTML context count.' },
  { id: 'ACTIVE-JSONI-001', name: 'JSON structure injection', note: 'A string value re-typed as an object; the echo proves the shape leaks back.' },
  { id: 'ACTIVE-HTML-001', name: 'HTML injection', note: 'A whole HTML fragment reflected verbatim � escaped output never counts.' },
  { id: 'ACTIVE-CSV-001', name: 'CSV formula injection', note: 'A spreadsheet formula reflected verbatim; exploitation needs an export path.' },
  { id: 'ACTIVE-XST-001', name: 'TRACE method', note: 'Two requests: a TRACE echo is a misconfiguration, a 405 is healthy.' },
  { id: 'ACTIVE-URLHDR-001', name: 'URL override headers', note: 'X-Original-URL / X-Rewrite-URL served by the front-end = routing bypass candidate.' },
  { id: 'ACTIVE-PT-001', name: 'Path traversal', note: 'Requires file content, not only a status change.' },
  { id: 'ACTIVE-SSTI-001', name: 'Template injection', note: 'Reports only when a template expression is evaluated, not merely reflected.' },
  { id: 'ACTIVE-CMDI-001', name: 'Command injection', note: 'Timing technique; the out-of-band check is what confirms it.' },
  { id: 'ACTIVE-REDIR-001', name: 'Open redirect', note: 'Reports only when the response redirects to an external host it was given.' },
  { id: 'ACTIVE-CRLF-001', name: 'Header (CRLF) injection', note: 'Reports only when an injected marker header comes back in the response.' },
  { id: 'ACTIVE-NOSQL-001', name: 'NoSQL injection', note: 'Matches specific database error fingerprints, not vague changes.' },
  { id: 'ACTIVE-LDAP-001', name: 'LDAP injection', note: 'Matches specific directory error fingerprints.' },
  { id: 'ACTIVE-XXE-001', name: 'XML external entity (XXE)', note: 'Posts an external-entity document; reports only on a parser error or an out-of-band hit.' },
  { id: 'ACTIVE-CORS-001', name: 'CORS misconfiguration', note: 'Reports only reflected origin or null with credentials, never a plain wildcard.' },
  { id: 'ACTIVE-HOST-001', name: 'Host header injection', note: 'Reports only when a poisoned host is reflected into a link or redirect.' },
  { id: 'ACTIVE-GRAPHQL-001', name: 'GraphQL introspection', note: 'Reports only when an introspection query actually returns the schema.' },
  { id: 'ACTIVE-GRAPHQL-002', name: 'GraphQL batching', note: 'Reports only when a two-query batch actually runs both — a rate-limit bypass.' },
  { id: 'ACTIVE-DESER-001', name: 'Insecure deserialization', note: 'Sends only malformed blobs; reports on a deserializer error, never by running a gadget.' },
  { id: 'ACTIVE-SSRF-META-001', name: 'SSRF to cloud metadata', note: 'Reports only when fetched metadata content (IAM creds, instance identity) comes back.' },
  { id: 'oast', name: 'Out-of-band (SSRF, XXE, OOB command injection, Log4Shell)', note: 'Mints a unique address per injection and reports only if the target contacts it. These are born Confirmed.' },
  { id: 'ACTIVE-SMUGGLE-001', name: 'Request smuggling', note: 'A conservative CL.TE/TE.CL timing probe (http targets). Always Potential — confirm by hand.' },
  { id: 'ACTIVE-EXPOSED-001', name: 'Exposed files', note: 'Probes .git/.env/backups; reports only on a content signature, never a bare 200.' },
  { id: 'ACTIVE-INFO-001', name: 'Information disclosure', note: 'Leaked secrets (redacted when stored) and version banners in responses.' },
  { id: 'ACTIVE-IDOR-001', name: 'IDOR candidate', note: 'Flags numeric ids that return other records; always manual-verify with a second account.' },
  { id: 'ACTIVE-DOMXSS-001', name: 'DOM-based XSS', note: 'Renders with a headless browser; reports only a payload that actually executed. Born Confirmed.' },
  { id: 'ACTIVE-DISCOVERY-001', name: 'Content discovery', note: 'Guesses unlinked paths, calibrated against the soft-404 so catch-all pages are not flagged.' },
  { id: 'ACTIVE-XPATH-001', name: 'XPath injection', note: 'Error-based: reports an XPath-engine error absent from the baseline. All insertion points.' },
  { id: 'ACTIVE-SSI-001', name: 'SSI injection', note: 'Arithmetic marker: reports only when an injected include directive actually executes.' },
  { id: 'ACTIVE-DISCOVERY-001', name: 'Content discovery', note: 'Forced browsing of common paths with soft-404 calibration; reports distinct hits only.' },
  { id: 'ACTIVE-S3-001', name: 'Public S3 bucket', note: 'AWS targets only: probes the target\'s own bucket for anonymous listing or a readable ACL. 403 AccessDenied is not a finding.' },
  { id: 'ACTIVE-WAF-001', name: 'WAF behavior', note: 'Informational measurement: are attack-shaped probes refused or not? Never claims a bypass.' },
  { id: 'ACTIVE-WAF-002', name: 'WAF rule coverage', note: 'Benign markers across four probe families with encoding variants. A family that passes while others are blocked is a rule-coverage gap to fix, not a vulnerability.' },
  { id: 'ACTIVE-ACTUATOR-001', name: 'Debug endpoint exposure', note: 'Probes actuator/debug paths; reports only on framework-specific JSON bodies, never a bare 200.' },
  { id: 'ACTIVE-MOVER-001', name: 'HTTP method override', note: 'X-HTTP-Method-Override family; reports only when the overridden verb changes the response versus the honest verb.' },
  { id: 'ACTIVE-SRCMAP-001', name: 'Source map exposure', note: 'Probes .js.map paths; reports only on valid source-map JSON, never a bare 200.' },
  { id: 'ACTIVE-VERB-001', name: 'HTTP verb tampering', note: 'HEAD/OPTIONS against a GET-denied endpoint; reports only a verb that answers 200 where GET was refused.' },
  { id: 'ACTIVE-AUTOINDEX-001', name: 'Directory listing', note: 'Probes common paths; reports only on a listing heading plus entry links, never on any HTML page.' },
  { id: 'ACTIVE-PERMM-001', name: 'Permissive HTTP methods', note: 'OPTIONS Allow / CORS methods declare PUT/DELETE/PATCH/TRACE; always verify one is actually accepted.' },
]
export function Scanner() {
  const app = useApp()
  const [target, setTarget] = useState('')
  /* Job state is owned by the app shell, not this component, so leaving the tab
     never destroys progress. */
  const { runs, results, running, error, finished, cancelling, phase, progress } = app.scan
  /* Scan policy: which rules this scan runs. Everything on by default; the
     backend treats null as "run all", so an all-enabled set is sent as null. */
  const [enabled, setEnabled] = useState<Set<string>>(() => new Set(RULES.map(r => r.id)))
  const toggleRule = (id: string) => {
    setEnabled(s => {
      const n = new Set(s)
      if (n.has(id)) { n.delete(id); if (n.size === 0) return new Set(RULES.map(r => r.id)) } else { n.add(id) }
      return n
    })
  }
  const policyIds: string[] | null = enabled.size === RULES.length ? null : RULES.filter(r => enabled.has(r.id)).map(r => r.id)
  const [login, setLogin] = useState<LoginStep | null>(null)
  const [useLogin, setUseLogin] = useState(false)
  const loginKey = app.selected ? `sentinel.login.${app.selected.id}` : ''
  useEffect(() => {
    if (!loginKey) return
    try {
      const raw = localStorage.getItem(loginKey)
      if (raw) { setLogin(JSON.parse(raw)); setUseLogin(true) } else { setLogin(null); setUseLogin(false) }
    } catch { /* a stored login is a convenience; ignore a bad read */ }
  }, [loginKey])
  const saveLogin = (next: LoginStep | null) => {
    setLogin(next)
    try {
      if (loginKey) {
        if (next) localStorage.setItem(loginKey, JSON.stringify(next))
        else localStorage.removeItem(loginKey)
      }
    } catch { /* ignore */ }
  }
  const blankLogin = (): LoginStep => ({ method: 'POST', url: app.selected?.target ? `${app.selected.target.replace(/\/$/, '')}/login` : '', headers: [], body: '', content_type: 'application/x-www-form-urlencoded', logged_out: { kind: 'status', codes: [401, 403] } })

  const effectiveTarget = target.trim() || app.selected?.target || ''
  const scopeHost = app.selected ? hostnameOf(app.selected.target) : ''
  const targetHost = (() => { try { return new URL(effectiveTarget).hostname.toLowerCase() } catch { return '' } })()
  const targetInvalid = !!target.trim() && targetHost === ''
  const noParams = !!targetHost && !/[?&][^=&]+=/.test(effectiveTarget)
  // Domain-boundary match: xportal.example.test is NOT in scope for portal.example.test.
  const outOfScope = !!effectiveTarget && !!scopeHost && targetHost !== '' && !inScope(targetHost, scopeHost)

  const start = (extras?: string[] | null) => {
    if (!app.selected || !effectiveTarget || outOfScope || targetInvalid || running) return
    void app.startScan(effectiveTarget, useLogin ? login : null, extras ?? null, policyIds)
  }

  // Endpoints queued from the site map ("Scan these") auto-start a scan that
  // also covers those specific URLs, then the queue is cleared.
  useEffect(() => {
    if (app.scanUrls && app.scanUrls.length && app.selected && !running) {
      const urls = app.scanUrls
      app.setScanUrls(null)
      void start(urls)
    }
  }, [app.scanUrls]) // eslint-disable-line react-hooks/exhaustive-deps

  return (
    <div className="split split-scanner">
      <section className="pane pane-form" aria-labelledby="scan-h">
        <div className="pane-pad">
          <h1 className="h2" id="scan-h">Active scan</h1>
          <p className="note">Each rule runs baseline, mutate, observe, compare, verify. A result that cannot be verified is reported as Potential, not as a vulnerability.</p>

          <div className="field">
            <label htmlFor="scan-target">Target URL</label>
            <input
              id="scan-target"
              className="mono"
              value={target}
              onChange={e => setTarget(e.target.value)}
              placeholder={app.selected?.target ?? 'https://'}
              aria-describedby="scan-target-help"
              aria-invalid={outOfScope || targetInvalid}
              spellCheck={false}
            />
            <p id="scan-target-help" className={'help' + (outOfScope || targetInvalid ? ' help-bad' : '')}>
              {targetInvalid
                ? 'Enter a full URL with http:// or https://.'
                : outOfScope
                  ? `${targetHost} is outside this project's scope (${scopeHost}). Nothing will be sent.`
                  : noParams
                    ? 'This URL has no query parameters, so there is little to test. Add one, for example ?id=1.'
                    : 'Leave empty to scan the project target. Each query parameter is tested.'}
            </p>
          </div>

          <LoginPanel
            login={login}
            enabled={useLogin}
            onToggle={on => { setUseLogin(on); if (on && !login) saveLogin(blankLogin()) }}
            onChange={saveLogin}
          />

          <div className="field">
            <span className="field-label">Rules in this scan — untick to leave a rule out</span>
            <ul className="rule-list">
              {RULES.map(r => (
                <li key={r.id}>
                  <label className="check policy-row">
                    <input
                      type="checkbox"
                      checked={enabled.has(r.id)}
                      onChange={() => toggleRule(r.id)}
                      aria-label={r.name}
                    />
                    <span>
                      <span className="check-title">{r.name}</span>
                      <span className="check-note">{r.note}</span>
                    </span>
                  </label>
                </li>
              ))}
            </ul>
            {enabled.size !== RULES.length && (
              <p className="help">{RULES.length - enabled.size} rule{RULES.length - enabled.size === 1 ? '' : 's'} left out of this scan.</p>
            )}
          </div>

          <button
            type="button"
            className="btn btn-primary"
            disabled={!app.selected || !effectiveTarget || running || outOfScope || targetInvalid}
            onClick={() => start()}
          >
            <Play size={14} aria-hidden="true" /> {running ? 'Scanning' : 'Start scan'}
          </button>
          {running && (
            <button type="button" className="btn btn-ghost" disabled={cancelling} onClick={() => { void app.cancelScan() }}>
              {cancelling ? 'Stopping after this request' : 'Cancel scan'}
            </button>
          )}
          {!app.selected && <p className="help">Create a project first. A scan needs a scope.</p>}
          {running && <p className="help">You can leave this page. The scan keeps running, and results land in Findings.</p>}
        </div>
      </section>

      <section className="pane" aria-label="Scan progress and results" aria-busy={running}>
        <div className="pane-bar"><h2 className="pane-title">Pipeline</h2></div>
        <div className="scroll">
          <div className="scan-stage">
          <Lattice scanning={running} />
          {running && Object.keys(runs).length === 0 && (
            <p className="note" role="status">
              Scan in progress{phase ? ` — ${phase}` : ''}
              {progress != null ? ` (${Math.round(progress * 100)}%)` : ''}. Progress is kept in the core and survives navigation.
            </p>
          )}
          <ol className="pipeline">
            {RULES.map(r => {
              const run = runs[r.id]
              const at = run ? (run.done ? STAGES.length : Math.max(0, STAGES.indexOf(run.stage as typeof STAGES[number]))) : -1
              const indeterminate = run && !run.done && run.stage === 'running'
              return (
                <li key={r.id} className={'pipe-row' + (indeterminate ? ' is-running' : '')}>
                  <span className="pipe-name">{r.name}</span>
                  <span className="pipe-stages" aria-label={run ? (run.done ? 'complete' : `stage ${run.stage}`) : 'waiting'}>
                    {STAGES.map((s, i) => (
                      <span key={s} className={'pipe-seg' + (i < at || (i === at && !run?.done) ? ' is-on' : '') + (i === at && !run?.done ? ' is-now' : '')}>
                        <span className="pipe-label">{s}</span>
                      </span>
                    ))}
                  </span>
                  <span className="mono pipe-count">
                    {run?.done ? `${run.found} result${run.found === 1 ? '' : 's'}` : run ? 'running' : 'waiting'}
                  </span>
                </li>
              )
            })}
          </ol>
          </div>

          <h3 className="h3 pad">Results</h3>
          {error ? (
            <p className="inline-error" role="alert"><strong>Scan stopped.</strong> {error}</p>
          ) : results.length === 0 ? (
            <p className="note pad">
              {running ? 'Results appear here as each rule finishes.'
                : finished ? 'Nothing could be shown to be vulnerable. That is a valid result, not a failure.'
                : 'No scan has run yet.'}
            </p>
          ) : (
            <ul className="result-list">
              {results.map((f, i) => (
                <li key={i} className="result-row">
                  <StatusMark status={asStatus(f.status, f.confidence)} label />
                  <span className="result-title">{f.title}</span>
                  <SeverityTag severity={asSeverity(f.severity)} />
                  <span className="mono dim result-ev">{f.evidence}</span>
                </li>
              ))}
            </ul>
          )}
          {finished && results.length > 0 && (
            <div className="pad scan-next">
              <button type="button" className="btn btn-primary btn-sm" onClick={() => app.go('findings')}>Review in Findings</button>
              <span className="note">Confirmed results are proven. The rest wait for your decision.</span>
            </div>
          )}
        </div>
      </section>
    </div>
  )
}

/* Configure a sign-in step so the scan can reach authenticated areas. Stored
   per project in this browser. Credentials live only in what the user types
   here and in the request it sends; Sentinel never guesses them. */
function LoginPanel({ login, enabled, onToggle, onChange }: {
  login: LoginStep | null
  enabled: boolean
  onToggle: (on: boolean) => void
  onChange: (l: LoginStep) => void
}) {
  const set = (patch: Partial<LoginStep>) => { if (login) onChange({ ...login, ...patch }) }
  const signal = login?.logged_out
  const setSignal = (s: LoggedOutSignal) => set({ logged_out: s })

  return (
    <div className="field login-panel">
      <label className="check login-toggle">
        <input type="checkbox" checked={enabled} onChange={e => onToggle(e.target.checked)} />
        <span className="field-label">Sign in first (scan authenticated areas)</span>
      </label>
      {enabled && login && (
        <div className="login-form">
          <div className="num-row">
            <label style={{ flex: '0 0 110px' }}><span className="dim">Method</span>
              <select className="input" value={login.method} onChange={e => set({ method: e.target.value })}>
                <option>POST</option><option>GET</option><option>PUT</option>
              </select>
            </label>
            <label style={{ flex: '1 1 260px' }}><span className="dim">Login URL</span>
              <input className="input mono" value={login.url} onChange={e => set({ url: e.target.value })} placeholder="https://app.test/login" spellCheck={false} />
            </label>
          </div>
          <label className="field"><span className="dim">Body (credentials)</span>
            <textarea className="editor mono login-body" value={login.body ?? ''} onChange={e => set({ body: e.target.value })} placeholder="user=alice&pass=secret   or   {&quot;user&quot;:&quot;alice&quot;,&quot;pass&quot;:&quot;secret&quot;}" spellCheck={false} />
          </label>
          <div className="num-row">
            <label style={{ flex: '1 1 220px' }}><span className="dim">Content-Type</span>
              <input className="input mono" value={login.content_type ?? ''} onChange={e => set({ content_type: e.target.value || null })} spellCheck={false} />
            </label>
          </div>
          <fieldset className="field login-signal">
            <legend className="dim">How to tell the session dropped</legend>
            <div className="num-row">
              <label style={{ flex: '0 0 190px' }}><span className="dim">Signal</span>
                <select className="input" value={signal?.kind} onChange={e => {
                  const k = e.target.value as LoggedOutSignal['kind']
                  setSignal(k === 'status' ? { kind: 'status', codes: [401, 403] } : k === 'redirect-contains' ? { kind: 'redirect-contains', needle: '/login' } : { kind: 'body-contains', needle: 'Sign in' })
                }}>
                  <option value="status">Status code is</option>
                  <option value="redirect-contains">Redirects to</option>
                  <option value="body-contains">Body contains</option>
                </select>
              </label>
              <label style={{ flex: '1 1 200px' }}><span className="dim">Value</span>
                {signal?.kind === 'status'
                  ? <input className="input mono" value={signal.codes.join(', ')} onChange={e => setSignal({ kind: 'status', codes: e.target.value.split(',').map(x => parseInt(x.trim(), 10)).filter(n => !Number.isNaN(n)) })} placeholder="401, 403" />
                  : <input className="input mono" value={signal?.kind === 'redirect-contains' || signal?.kind === 'body-contains' ? signal.needle : ''} onChange={e => setSignal(signal?.kind === 'redirect-contains' ? { kind: 'redirect-contains', needle: e.target.value } : { kind: 'body-contains', needle: e.target.value })} placeholder={signal?.kind === 'redirect-contains' ? '/login' : 'Sign in'} />}
              </label>
            </div>
          </fieldset>
          <p className="note">Sentinel signs in on this request, then carries the session into every scan request. If it drops mid-scan, it signs in again once.</p>
        </div>
      )}
    </div>
  )
}
