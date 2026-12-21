import { useEffect, useMemo, useState } from 'react'
import { ArrowRight, Code, Warning } from '@phosphor-icons/react'
import { useApp } from '../state'
import { useLinks } from '../lib/useLinks'
import { hostnameOf } from '../lib/format'
import type { AttackLink, Severity, UiFinding } from '../lib/types'
import { SeverityTag, StatusMark } from '../components/Marks'
import { ErrorState } from '../components/States'

/* The attack surface as a star map. Each finding is a star: the glow is its
   severity, a white core means proven, a coloured core means not proven yet.
   Lines are links between findings. Click a line to see how the two connect,
   where in the code that probably is, the evidence, and what happens if both
   stay open. Solid = strong (matching facts), dashed = possible (a known
   pattern, not exercised end to end). */

const W = 860
const H = 600
const CX = W / 2
const CY = H / 2

const SEV_VAR: Record<Severity, string> = {
  Critical: 'var(--sev-critical)',
  High: 'var(--sev-high)',
  Medium: 'var(--sev-medium)',
  Low: 'var(--sev-low)',
  Informational: 'var(--sev-info)',
}

type Sel = { type: 'link' | 'node'; id: string } | null

function areaOf(f: UiFinding): string {
  const ep = f.endpoint ?? ''
  const path = (ep.split(' ')[1] ?? ep).split('?')[0]
  const seg = path.replace(/^\//, '').split('/')[0]
  return seg ? `/${seg}` : '/'
}

/* Deterministic radial layout: areas around the host, findings around their area. */
function layout(findings: UiFinding[]) {
  const areas = [...new Set(findings.map(areaOf))].sort()
  const areaPos = new Map<string, { x: number; y: number }>()
  areas.forEach((a, i) => {
    const t = (i / Math.max(areas.length, 1)) * Math.PI * 2 - Math.PI / 2 + 0.4
    areaPos.set(a, { x: CX + Math.cos(t) * 190, y: CY + Math.sin(t) * 150 })
  })
  const nodePos = new Map<string, { x: number; y: number }>()
  for (const a of areas) {
    const members = findings.filter(f => areaOf(f) === a)
    const p = areaPos.get(a)!
    const out = Math.atan2(p.y - CY, p.x - CX)
    members.forEach((f, i) => {
      const spread = members.length === 1 ? 0 : (i / (members.length - 1) - 0.5) * 2.3
      const t = out + spread
      nodePos.set(f.id, {
        x: Math.min(W - 60, Math.max(60, p.x + Math.cos(t) * 135)),
        y: Math.min(H - 50, Math.max(40, p.y + Math.sin(t) * 115)),
      })
    })
  }
  return { areas, areaPos, nodePos }
}

function curve(a: { x: number; y: number }, b: { x: number; y: number }, bend = 0.18) {
  const mx = (a.x + b.x) / 2
  const my = (a.y + b.y) / 2
  const dx = b.x - a.x
  const dy = b.y - a.y
  const cx = mx - dy * bend
  const cy = my + dx * bend
  // Label point: the curve at t = 0.5.
  const lx = 0.25 * a.x + 0.5 * cx + 0.25 * b.x
  const ly = 0.25 * a.y + 0.5 * cy + 0.25 * b.y
  return { d: `M${a.x} ${a.y} Q${cx} ${cy} ${b.x} ${b.y}`, lx, ly }
}

export function AttackGraph() {
  const app = useApp()
  const live = useMemo(() => app.findings.filter(f => !f.decision), [app.findings])
  const key = useMemo(() => app.findings.map(f => f.id + (f.decision ?? '')).join(','), [app.findings])
  const { links, error, loading } = useLinks(app.selected?.id ?? null, key)
  const [sel, setSel] = useState<Sel>(null)

  useEffect(() => {
    if (app.focusLink) { setSel({ type: 'link', id: app.focusLink }); app.setFocusLink(null) }
  }, [app])
  useEffect(() => {
    setSel(s => s ?? (links[0] ? { type: 'link', id: links[0].id } : live[0] ? { type: 'node', id: live[0].id } : null))
  }, [links, live])

  const { areas, areaPos, nodePos } = useMemo(() => layout(live), [live])
  const byId = useMemo(() => new Map(app.findings.map(f => [f.id, f])), [app.findings])
  const host = app.selected ? hostnameOf(app.selected.target) : ''

  if (!app.selected) {
    return (
      <div className="empty-page">
        <h1 className="h1">No project yet</h1>
        <p className="lead">The attack graph shows how a project's findings connect. Create a project to start.</p>
        <button type="button" className="btn btn-primary" onClick={app.openNewProject}>New project</button>
      </div>
    )
  }
  if (error) return <ErrorState title="The attack graph could not be loaded" detail={error} onRetry={app.refreshFindings} />

  const selLink = sel?.type === 'link' ? links.find(l => l.id === sel.id) ?? null : null
  const selNode = sel?.type === 'node' ? byId.get(sel.id) ?? null : null

  return (
    <div className="split split-graph">
      <section className="pane graph-pane" aria-labelledby="graph-title">
        <div className="pane-bar">
          <h1 className="pane-title" id="graph-title">Attack graph</h1>
          <span className="mono dim pane-sub">{links.length} link{links.length === 1 ? '' : 's'}</span>
          <span className="pane-sub push-end graph-legend">
            <span><svg width="26" height="8" aria-hidden="true"><line x1="0" y1="4" x2="26" y2="4" className="lg-strong" /></svg>Strong</span>
            <span><svg width="26" height="8" aria-hidden="true"><line x1="0" y1="4" x2="26" y2="4" className="lg-possible" /></svg>Possible, not tested end to end</span>
          </span>
        </div>
        <div className="graph-wrap">
          <div className="lattice" aria-hidden="true" />
          {live.length === 0 && !loading ? (
            <div className="empty graph-empty">
              <h2 className="h2">Nothing to connect yet</h2>
              <p className="lead">Links appear when two findings make each other worse or share a root cause. Run a scan first.</p>
              <button type="button" className="btn btn-primary" onClick={() => app.go('scanner')}>Start a scan</button>
            </div>
          ) : (
            <svg className="graph" viewBox={`0 0 ${W} ${H}`} role="group" aria-label={`Attack graph for ${host}`}>
              <defs>
                {(Object.keys(SEV_VAR) as Severity[]).map(s => (
                  <radialGradient key={s} id={`glow-${s}`}>
                    <stop offset="0" stopColor={SEV_VAR[s]} stopOpacity="0.75" />
                    <stop offset="1" stopColor={SEV_VAR[s]} stopOpacity="0" />
                  </radialGradient>
                ))}
              </defs>

              {/* host and areas: the constellation's frame */}
              {areas.map(a => {
                const p = areaPos.get(a)!
                return (
                  <g key={a} className="area">
                    <line x1={CX} y1={CY} x2={p.x} y2={p.y} />
                    {live.filter(f => areaOf(f) === a).map(f => {
                      const n = nodePos.get(f.id)!
                      return <line key={f.id} x1={p.x} y1={p.y} x2={n.x} y2={n.y} className="area-spoke" />
                    })}
                    <circle cx={p.x} cy={p.y} r="3.5" />
                    <text x={p.x + 8} y={p.y - 8} className="area-label">{a}</text>
                  </g>
                )
              })}
              <g className="host">
                <circle cx={CX} cy={CY} r="7" />
                <text x={CX} y={CY + 24} textAnchor="middle" className="host-label">{host}</text>
              </g>

              {/* links */}
              {links.map(l => {
                const a = nodePos.get(l.a)
                const b = nodePos.get(l.b)
                if (!a || !b) return null
                const c = curve(a, b)
                const on = selLink?.id === l.id
                const long = Math.hypot(b.x - a.x, b.y - a.y) > 150
                return (
                  <g key={l.id} className={`link link-${l.strength}${on ? ' is-on' : ''}`}>
                    <path d={c.d} className="link-line" />
                    <path
                      d={c.d}
                      className="link-hit"
                      role="button"
                      tabIndex={0}
                      aria-label={`${l.kind_label}: ${l.title}. ${l.strength === 'strong' ? 'Strong' : 'Possible'} link. Open details.`}
                      aria-pressed={on}
                      onClick={() => setSel({ type: 'link', id: l.id })}
                      onKeyDown={e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); setSel({ type: 'link', id: l.id }) } }}
                    />
                    {(long || on) && <text x={c.lx} y={c.ly - 8} textAnchor="middle" className="link-label">{l.kind_label}</text>}
                  </g>
                )
              })}

              {/* stars */}
              {live.map(f => {
                const p = nodePos.get(f.id)!
                const on = selNode?.id === f.id || selLink?.a === f.id || selLink?.b === f.id
                const proven = f.status === 'Confirmed'
                return (
                  <g
                    key={f.id}
                    className={'star' + (on ? ' is-on' : '')}
                    role="button"
                    tabIndex={0}
                    aria-label={`${f.title}, ${f.severity}, ${f.status}`}
                    onClick={() => setSel({ type: 'node', id: f.id })}
                    onKeyDown={e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); setSel({ type: 'node', id: f.id }) } }}
                  >
                    <circle cx={p.x} cy={p.y} r={f.severity === 'Critical' ? 30 : f.severity === 'High' ? 24 : 18} fill={`url(#glow-${f.severity})`} />
                    <circle cx={p.x} cy={p.y} r={proven ? 5.5 : 4.5} className="star-core" style={{ fill: proven ? 'var(--fg-1)' : SEV_VAR[f.severity] }} />
                    {on && <circle cx={p.x} cy={p.y} r="11" className="star-ring" />}
                    <text x={p.x} y={p.y + 30} textAnchor="middle" className="star-label">{(f.endpoint ?? f.title).replace(/^[A-Z]+ /, '').slice(0, 34)}</text>
                  </g>
                )
              })}
            </svg>
          )}
        </div>
        <p className="graph-key note">
          Glow is severity. A white core is proven; a coloured core is not proven yet. Rejected findings are left out.
        </p>
      </section>

      <aside className="pane detail graph-panel" aria-label="Selection details">
        {selLink ? <LinkPanel l={selLink} byId={byId} /> : selNode ? <NodePanel f={selNode} links={links} byId={byId} onPick={setSel} /> : (
          <div className="empty"><p className="lead">Select a star or a line.</p></div>
        )}
      </aside>
    </div>
  )
}

function FindingCard({ f, role }: { f: UiFinding | undefined; role: string }) {
  const app = useApp()
  if (!f) return null
  return (
    <button type="button" className="gp-card" onClick={() => { app.setFocusFinding(f.id); app.go('findings') }}>
      <span className="gp-card-role">{role}</span>
      <span className="gp-card-title">{f.title}</span>
      <span className="gp-card-meta"><SeverityTag severity={f.severity} compact /><StatusMark status={f.status} label />{f.endpoint && <span className="mono dim truncate">{f.endpoint}</span>}</span>
    </button>
  )
}

function LinkPanel({ l, byId }: { l: AttackLink; byId: Map<string, UiFinding> }) {
  const app = useApp()
  return (
    <div className="gp" key={l.id}>
      <div className="gp-pills">
        <span className="pill">{l.kind_label}</span>
        <span className={`pill pill-${l.strength}`}>{l.strength === 'strong' ? 'Strong' : 'Possible · not tested end to end'}</span>
      </div>
      <h2 className="h2 gp-title">{l.title}</h2>
      <p className="gp-together"><SeverityTag severity={(l.combined_severity as Severity) ?? 'High'} /> <span className="dim">together</span></p>

      <div className="gp-pair">
        <FindingCard f={byId.get(l.a)} role="A" />
        <FindingCard f={byId.get(l.b)} role="B" />
      </div>

      <section className="gp-sec"><h3 className="h3">How they connect</h3><p>{l.how}</p></section>

      <section className="gp-sec">
        <h3 className="h3"><Code size={15} aria-hidden="true" /> In the code</h3>
        {l.in_code.length ? (
          <ul className="gp-code">
            {l.in_code.map(c => <li key={c.location + c.from_finding}><code className="mono">{c.location}</code></li>)}
          </ul>
        ) : <p className="dim">No code location leaked in the stored responses.</p>}
        <p className="note">Inferred from responses, not source. Sentinel tests from the outside and never reads your code.</p>
      </section>

      <section className="gp-sec">
        <h3 className="h3">Evidence</h3>
        <ul className="gp-evidence">{l.evidence.map(e => <li key={e}>{e}</li>)}</ul>
      </section>

      <section className="gp-sec gp-unfixed">
        <h3 className="h3"><Warning size={15} aria-hidden="true" /> If left unfixed</h3>
        <p>{l.if_unfixed}</p>
        {l.breaks.length > 0 && <p className="dim">Breaks: {l.breaks.join(' · ')}</p>}
      </section>

      <section className="gp-sec"><h3 className="h3">Fix first</h3><p>{l.fix_first}</p></section>

      <div className="btn-row gp-actions">
        <button type="button" className="btn btn-primary" onClick={() => { app.setFocusFinding(l.a); app.go('findings') }}>Open finding A <ArrowRight size={14} aria-hidden="true" /></button>
        <button type="button" className="btn btn-ghost" onClick={() => { app.setFocusFinding(l.b); app.go('findings') }}>Open finding B</button>
      </div>
    </div>
  )
}

function NodePanel({ f, links, byId, onPick }: { f: UiFinding; links: AttackLink[]; byId: Map<string, UiFinding>; onPick: (s: Sel) => void }) {
  const app = useApp()
  const mine = links.filter(l => l.a === f.id || l.b === f.id)
  return (
    <div className="gp" key={f.id}>
      <div className="gp-pills"><SeverityTag severity={f.severity} /><StatusMark status={f.status} label /></div>
      <h2 className="h2 gp-title">{f.title}</h2>
      {f.endpoint && <p className="mono dim">{f.endpoint}{f.parameter ? ` (${f.parameter})` : ''}</p>}
      <p className="gp-desc">{f.description}</p>
      <section className="gp-sec">
        <h3 className="h3">Linked findings</h3>
        {mine.length ? (
          <ul className="gp-links">
            {mine.map(l => {
              const other = byId.get(l.a === f.id ? l.b : l.a)
              return (
                <li key={l.id}>
                  <button type="button" className="gp-link" onClick={() => onPick({ type: 'link', id: l.id })}>
                    <span className="pill">{l.kind_label}</span>
                    <span className="gp-link-title">{l.title}</span>
                    <span className="dim">with {other?.title ?? 'another finding'}</span>
                  </button>
                </li>
              )
            })}
          </ul>
        ) : <p className="dim">No links to other findings. It stands on its own.</p>}
      </section>
      <div className="btn-row gp-actions">
        <button type="button" className="btn btn-primary" onClick={() => { app.setFocusFinding(f.id); app.go('findings') }}>Open finding <ArrowRight size={14} aria-hidden="true" /></button>
      </div>
    </div>
  )
}
