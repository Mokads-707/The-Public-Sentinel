import { useMemo, useState } from 'react'
import { Lightning, Stop } from '@phosphor-icons/react'
import * as api from '../lib/bridge'
import type { IntruderReport, IntruderSpec, PayloadSpec } from '../lib/types'
import { useApp } from '../state'
import { Code } from '../components/Marks'
import { Tabs } from '../components/Tabs'

/* Intruder: one request template with §positions§, one payload set per
   position, sent at a capped rate inside the project scope only. Rows that
   differ from the median response are marked, never called vulnerable. */

const MARK = '§'
const DEFAULT_TEMPLATE = `GET /api/orders?id=${MARK}1${MARK} HTTP/1.1\r\nHost: portal.halden-freight.test\r\nAccept: application/json\r\n\r\n`

type SetDraft = { kind: 'list'; text: string } | { kind: 'numeric'; start: string; end: string; step: string }

function positions(t: string): number {
  // Pairs of markers with something between them; an empty "§§" is not a position.
  const parts = t.split(MARK)
  let n = 0
  for (let i = 1; i + 1 < parts.length; i += 2) if (parts[i].length > 0) n++
  return n
}

function toSpec(d: SetDraft): PayloadSpec {
  return d.kind === 'list'
    ? { kind: 'list', items: d.text.split(/\r?\n/).map(s => s.trim()).filter(Boolean) }
    : { kind: 'numeric', start: Number(d.start), end: Number(d.end), step: Number(d.step) || 1 }
}

export function Intruder() {
  const app = useApp()
  const [template, setTemplate] = useState(() => {
    if (!app.selected) return DEFAULT_TEMPLATE
    try {
      const host = new URL(/^https?:\/\//i.test(app.selected.target) ? app.selected.target : `https://${app.selected.target}`).host
      return DEFAULT_TEMPLATE.replace('portal.halden-freight.test', host)
    } catch { return DEFAULT_TEMPLATE }
  })
  const [mode, setMode] = useState<IntruderSpec['mode']>('sniper')
  const [encoding, setEncoding] = useState<IntruderSpec['encoding']>('none')
  const [sets, setSets] = useState<SetDraft[]>([{ kind: 'list', text: '1\n2\n3\n10442' }])
  const [rate, setRate] = useState(10)
  const [running, setRunning] = useState(false)
  const [error, setError] = useState('')
  const [report, setReport] = useState<IntruderReport | null>(null)
  const [onlyOdd, setOnlyOdd] = useState(false)

  const n = positions(template)
  const needed = mode === 'sniper' ? 1 : n
  const drafts = useMemo(() => {
    const d = [...sets]
    while (d.length < needed) d.push({ kind: 'list', text: '' })
    return d.slice(0, Math.max(needed, 1))
  }, [sets, needed])

  const problem = !app.selected ? 'Choose a project first. Intruder only sends inside its scope.'
    : n === 0 ? `Mark at least one position with ${MARK}value${MARK}.`
    : (template.split(MARK).length - 1) % 2 !== 0 ? `Every ${MARK} needs a closing ${MARK}.`
    : !/^host:\s*\S+/im.test(template) ? 'Add a Host header.'
    : drafts.some(d => d.kind === 'list' ? !d.text.trim() : Number.isNaN(Number(d.start)) || Number.isNaN(Number(d.end))) ? 'Every payload set needs values.'
    : ''

  // Sniper runs one set across each position in turn; the engine expects one set per position.
  const specSets = (): PayloadSpec[] => mode === 'sniper' ? Array.from({ length: n }, () => toSpec(drafts[0])) : drafts.map(toSpec)

  const run = async () => {
    if (problem || running || !app.selected) return
    setRunning(true); setError(''); setReport(null)
    try {
      const r = await api.intruderRun(app.selected.id, {
        template: template.replace(/\r?\n/g, '\r\n'), mode, encoding, sets: specSets(),
        concurrency: 4, rate_per_sec: rate, max_requests: 5000,
      })
      setReport(r)
    } catch (e) { setError(String(e).replace(/^Error:\s*/, '')) } finally { setRunning(false) }
  }

  const insertMark = () => {
    const ta = document.getElementById('intruder-template') as HTMLTextAreaElement | null
    if (!ta) return
    const { selectionStart: s, selectionEnd: e } = ta
    setTemplate(t => t.slice(0, s) + MARK + t.slice(s, e) + MARK + t.slice(e))
  }

  const rows = report ? (onlyOdd ? report.rows.filter(r => r.anomaly || r.error) : report.rows) : []

  return (
    <div className="split split-even">
      <section className="pane" aria-label="Intruder setup">
        <div className="pane-bar">
          <h1 className="pane-title">Intruder</h1>
          <span className="pane-sub dim">{n} position{n === 1 ? '' : 's'}</span>
          <span className="push-end btn-row">
            <button type="button" className="btn btn-ghost btn-sm" onClick={insertMark}>Mark {MARK} {MARK}</button>
            {running
              ? <button type="button" className="btn btn-ghost btn-sm" onClick={() => api.intruderCancel().catch(app.fail)}><Stop size={14} aria-hidden="true" /> Stop</button>
              : <button type="button" className="btn btn-primary btn-sm" onClick={run} disabled={!!problem}><Lightning size={14} aria-hidden="true" /> Start</button>}
          </span>
        </div>
        <div className="scroll pane-pad">
          <label className="field">
            <span className="field-label">Request template</span>
            <textarea id="intruder-template" className="editor mono intruder-template" value={template} onChange={e => setTemplate(e.target.value)} spellCheck={false} aria-invalid={!!problem} />
          </label>
          {problem && <p className="help-bad" role="status">{problem}</p>}
          <div className="field">
            <span className="field-label">Attack type</span>
            <Tabs label="Attack type" value={mode} onChange={setMode} options={[
              { id: 'sniper', label: 'Sniper' }, { id: 'pitchfork', label: 'Pitchfork' }, { id: 'cluster-bomb', label: 'Cluster bomb' },
            ]} />
            <p className="note">{mode === 'sniper' ? 'One set, tried in each position in turn.' : mode === 'pitchfork' ? 'One set per position, walked in step.' : 'One set per position, every combination.'}</p>
          </div>
          {drafts.map((d, i) => (
            <fieldset key={i} className="field payload-set">
              <legend className="field-label">{mode === 'sniper' ? 'Payloads' : `Payloads for position ${i + 1}`}</legend>
              <Tabs label="Payload kind" value={d.kind} onChange={k => setSets(s => { const c = [...drafts]; c[i] = k === 'list' ? { kind: 'list', text: '' } : { kind: 'numeric', start: '1', end: '100', step: '1' }; return c.length ? c : s })} options={[
                { id: 'list', label: 'List' }, { id: 'numeric', label: 'Numbers' },
              ]} />
              {d.kind === 'list' ? (
                <textarea className="editor mono payload-list" value={d.text} onChange={e => { const c = [...drafts]; c[i] = { kind: 'list', text: e.target.value }; setSets(c) }} placeholder="One value per line" spellCheck={false} />
              ) : (
                <div className="num-row">
                  {(['start', 'end', 'step'] as const).map(k => (
                    <label key={k}><span className="dim">{k}</span><input className="input mono" inputMode="numeric" value={d[k]} onChange={e => { const c = [...drafts]; c[i] = { ...d, [k]: e.target.value }; setSets(c) }} /></label>
                  ))}
                </div>
              )}
            </fieldset>
          ))}
          <div className="field num-row">
            <label><span className="field-label">Encoding</span>
              <select className="input" value={encoding} onChange={e => setEncoding(e.target.value as IntruderSpec['encoding'])}>
                <option value="none">None</option><option value="url">URL</option><option value="base64">Base64</option><option value="hex">Hex</option>
              </select>
            </label>
            <label><span className="field-label">Requests per second</span>
              <input className="input mono" type="number" min={1} max={50} value={rate} onChange={e => setRate(Math.max(1, Math.min(50, Number(e.target.value) || 1)))} />
            </label>
          </div>
          <p className="note">Only hosts in this project's scope are sent. Capped at 50 requests per second and 5,000 requests per run.</p>
        </div>
      </section>

      <section className="pane" aria-label="Intruder results" aria-busy={running}>
        <div className="pane-bar">
          <h2 className="pane-title">Results</h2>
          {report && <span className="pane-sub mono dim">{report.sent} sent · {report.skipped_out_of_scope} out of scope{report.cancelled ? ' · stopped' : ''}</span>}
          {report && (
            <label className="push-end check">
              <input type="checkbox" checked={onlyOdd} onChange={e => setOnlyOdd(e.target.checked)} /> Only different
            </label>
          )}
        </div>
        {error ? (
          <div className="inline-error" role="alert"><strong>Run not started.</strong> {error}</div>
        ) : report ? (
          <div className="scroll">
            <p className="note pad intruder-baseline">
              Median response: <Code code={report.baseline_status} /> {report.baseline_length} B, {report.baseline_ms} ms. Rows that differ are marked; a difference is a lead to check in Repeater, not a finding.
            </p>
            {report.problems.length > 0 && <p className="help-bad pad">{report.problems.join(' ')}</p>}
            <table className="grid-table">
              <thead><tr><th>#</th><th>Payload</th><th>Status</th><th>Length</th><th>Time</th><th /></tr></thead>
              <tbody>
                {rows.map(r => (
                  <tr key={r.index} className={r.anomaly ? 'is-odd' : r.error ? 'is-err' : undefined}>
                    <td className="mono dim">{r.index + 1}</td>
                    <td className="mono truncate">{r.payloads.filter(Boolean).join(' · ')}</td>
                    <td>{r.error ? <span className="dim">-</span> : <Code code={r.status} />}</td>
                    <td className="mono">{r.error ? '' : r.length}</td>
                    <td className="mono">{r.ms} ms</td>
                    <td className="mono dim">{r.error ? r.error : r.anomaly ? 'different' : ''}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="empty empty-quiet"><p>{running ? 'Sending' : 'Mark positions in the template, add payloads, then Start.'}</p></div>
        )}
      </section>
    </div>
  )
}
