import { useState } from 'react'
import { ArrowsLeftRight } from '@phosphor-icons/react'
import * as api from '../lib/bridge'
import type { CompareView } from '../lib/types'
import { useApp } from '../state'

/* Comparer: two messages side by side. Line diff, then header and JSON
   changes when both sides are HTTP messages or JSON. */
export function Comparer() {
  const app = useApp()
  const [left, setLeft] = useState('')
  const [right, setRight] = useState('')
  const [view, setView] = useState<CompareView | null>(null)
  const [busy, setBusy] = useState(false)

  const run = async () => {
    setBusy(true)
    try { setView(await api.compareMessages(left, right)) } catch (e) { app.fail(e) } finally { setBusy(false) }
  }

  return (
    <div className="split comparer">
      <section className="pane" aria-label="Messages">
        <div className="pane-bar">
          <h1 className="pane-title">Comparer</h1>
          <button type="button" className="btn btn-primary btn-sm push-end" onClick={run} disabled={busy || (!left && !right)}>
            <ArrowsLeftRight size={14} aria-hidden="true" /> Compare
          </button>
        </div>
        <div className="compare-inputs">
          <label className="field"><span className="field-label">A</span><textarea className="editor mono" value={left} onChange={e => setLeft(e.target.value)} placeholder="Paste a request or response" spellCheck={false} /></label>
          <label className="field"><span className="field-label">B</span><textarea className="editor mono" value={right} onChange={e => setRight(e.target.value)} placeholder="Paste the one to compare it with" spellCheck={false} /></label>
        </div>
      </section>
      <section className="pane" aria-label="Differences">
        <div className="pane-bar">
          <h2 className="pane-title">Differences</h2>
          {view && <span className="pane-sub mono"><span className="diff-add">+{view.text.added}</span> <span className="diff-del">-{view.text.removed}</span>{view.text.identical ? ' identical' : ''}{view.text.coarse ? ' (coarse: large input)' : ''}</span>}
        </div>
        {!view ? <div className="empty empty-quiet"><p>Paste two messages and compare.</p></div> : (
          <div className="scroll">
            {view.headers && !view.headers.identical && (
              <div className="pad diff-block">
                <h3 className="h3">Headers</h3>
                <ul className="diff-changes">{view.headers.changes.map(c => (
                  <li key={c.name + c.kind}><span className={`diff-kind k-${c.kind.toLowerCase()}`}>{c.kind}</span> <code className="mono">{c.name}</code>{c.left !== null && <> <span className="diff-del mono">{c.left}</span></>}{c.right !== null && <> → <span className="diff-add mono">{c.right}</span></>}</li>
                ))}</ul>
              </div>
            )}
            {view.json && !view.json.identical && (
              <div className="pad diff-block">
                <h3 className="h3">JSON fields</h3>
                <ul className="diff-changes">{view.json.changes.map(c => (
                  <li key={c.path + c.kind}><span className={`diff-kind k-${c.kind.toLowerCase()}`}>{c.kind}</span> <code className="mono">{c.path}</code>{c.left !== null && c.left !== undefined && <> <span className="diff-del mono">{JSON.stringify(c.left)}</span></>}{c.right !== null && c.right !== undefined && <> → <span className="diff-add mono">{JSON.stringify(c.right)}</span></>}</li>
                ))}</ul>
              </div>
            )}
            <pre className="http diff-lines">{view.text.lines.map((l, i) => (
              <span key={i} className={l.op === 'Insert' ? 'dl-add' : l.op === 'Delete' ? 'dl-del' : 'dl-eq'}>{l.op === 'Insert' ? '+ ' : l.op === 'Delete' ? '- ' : '  '}{l.text}{'\n'}</span>
            ))}</pre>
          </div>
        )}
      </section>
    </div>
  )
}
