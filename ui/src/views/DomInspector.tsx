import { useMemo, useState } from 'react'
import { MagnifyingGlass } from '@phosphor-icons/react'
import * as api from '../lib/bridge'
import { bytes } from '../lib/format'
import type { DomInspectorResult } from '../lib/types'
import { useApp } from '../state'
import { Banner } from '../components/States'
import { useToast } from '../components/Toast'

/** Renders a page with the same headless Chrome the engine uses for DOM XSS
    detection, so the rendered DOM — after JavaScript runs — can be inspected
    instead of the static server HTML. Scope is enforced by the core. */
export function DomInspector() {
  const app = useApp()
  const toast = useToast()
  const [url, setUrl] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [result, setResult] = useState<DomInspectorResult | null>(null)

  const origin = useMemo(() => {
    const target = app.selected?.target?.trim()
    if (!target) return ''
    try { return new URL(target.includes('://') ? target : `https://${target}`).origin } catch { return '' }
  }, [app.selected?.target])

  const run = async () => {
    if (!app.selected) { toast('Open or create a project first', 'bad'); return }
    const target = url.trim() || origin
    if (!target) { toast('Enter a URL', 'bad'); return }
    setBusy(true)
    setError(null)
    try {
      setResult(await api.renderDom(app.selected.id, target))
    } catch (e) {
      setError(String(e).replace(/^Error:\s*/, ''))
      setResult(null)
    } finally { setBusy(false) }
  }

  if (!app.selected) {
    return (
      <div className="empty-page">
        <h1 className="h1">No project yet</h1>
        <p className="lead">The inspector belongs to a project; scope is enforced against it.</p>
        <button type="button" className="btn btn-primary" onClick={app.openNewProject}>New project</button>
      </div>
    )
  }

  return (
    <div className="split split-findings">
      <section className="pane" aria-label="Render controls">
        <div className="pane-bar">
          <h1 className="pane-title">DOM Inspector</h1>
          <span className="mono dim pane-sub">headless Chrome</span>
        </div>
        <div className="pane-pad dom-form">
          <div className="field">
            <label htmlFor="dom-url">URL</label>
            <div className="dom-url-row">
              <input
                id="dom-url"
                value={url}
                onChange={e => setUrl(e.target.value)}
                placeholder={origin || 'https://app.example.test/'}
                spellCheck={false}
                onKeyDown={e => { if (e.key === 'Enter') { e.preventDefault(); run() } }}
              />
              <button type="button" className="btn btn-primary btn-sm" disabled={busy} onClick={run}>
                <MagnifyingGlass size={14} aria-hidden="true" /> {busy ? 'Rendering' : 'Render'}
              </button>
            </div>
            <p className="dim oast-note">
              Scope is enforced by the core: an out-of-scope URL is refused. Chrome is detected at runtime.
            </p>
          </div>

          {error && <Banner action={<button type="button" className="btn btn-ghost btn-sm" onClick={run}>Try again</button>}>{error}</Banner>}

          {result && (
            <div className="dom-meta">
              <div className="plugin-facts">
                <div><dt>URL</dt><dd className="mono truncate" title={result.url}>{result.url}</dd></div>
                <div><dt>Browser</dt><dd className="mono">{result.chrome}</dd></div>
                <div><dt>Bytes</dt><dd className="mono">{bytes(result.byte_count)}</dd></div>
                <div><dt>Candidate sinks</dt><dd className="mono">{result.candidate_sinks.length > 0 ? result.candidate_sinks.join(', ') : 'none'}</dd></div>
              </div>
              <p className="dim oast-note">
                Candidate sinks are strings found in the rendered DOM. They are a hint, not proof of a flow.
              </p>
            </div>
          )}
        </div>
      </section>

      <section className="pane" aria-label="Rendered DOM">
        <div className="pane-bar">
          <h2 className="pane-title">Rendered DOM</h2>
          {result && <span className="mono dim pane-sub">{bytes(result.byte_count)}</span>}
        </div>
        {result ? (
          <pre className="dom-view mono">{result.dom}</pre>
        ) : (
          <div className="empty empty-quiet">
            <p>Render a page to see its DOM after JavaScript executes.</p>
          </div>
        )}
      </section>
    </div>
  )
}
