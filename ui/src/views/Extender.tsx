import { useCallback, useEffect, useState } from 'react'
import { ArrowClockwise, FolderOpen, PuzzlePiece, WarningCircle } from '@phosphor-icons/react'
import * as api from '../lib/bridge'
import type { PluginInfo, PluginsView } from '../lib/types'
import { Banner, ErrorState } from '../components/States'
import { useToast } from '../components/Toast'

const SAMPLE = `{
  "metadata": {
    "id": "com.example.headers",
    "name": "Header Auditor",
    "version": "0.3.1",
    "author": "Example",
    "description": "Flags missing security headers as evidence.",
    "supported_api_version": "1.0"
  },
  "capabilities": ["EvidenceProvider", "Command"]
}`

/** The plugins the engine has discovered, exactly as their manifests declare
    them. Nothing is enabled from here yet; this screen shows what the core
    would load and what each plugin is allowed to touch. */
export function Extender() {
  const toast = useToast()
  const [view, setView] = useState<PluginsView | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [selId, setSelId] = useState<string | null>(null)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const v = await api.listPlugins()
      setView(v)
      setError(null)
      setSelId(prev => prev ?? v.plugins[0]?.id ?? null)
    } catch (e) {
      setError(String(e).replace(/^Error:\s*/, ''))
    } finally { setLoading(false) }
  }, [])

  useEffect(() => { load() }, [load])

  const copyDir = () => {
    if (!view) return
    if (!navigator.clipboard) { toast('Clipboard is not available here', 'bad'); return }
    navigator.clipboard.writeText(view.dir).then(() => toast('Folder path copied'), () => toast('Copy failed', 'bad'))
  }

  const sel: PluginInfo | null = view?.plugins.find(p => p.id === selId) ?? view?.plugins[0] ?? null
  const invalid = view?.plugins.filter(p => !p.valid).length ?? 0

  if (error && !view) {
    return <ErrorState title="Plugins could not be read" detail={error} onRetry={load} />
  }

  return (
    <div className="split split-findings">
      <section className="pane" aria-label="Installed plugins">
        <div className="pane-bar">
          <h1 className="pane-title">Extender</h1>
          <span className="mono dim pane-sub">
            {view ? `${view.plugins.length} manifest${view.plugins.length === 1 ? '' : 's'}` : 'reading…'}
            {invalid > 0 && <>, <span className="code-bad">{invalid} invalid</span></>}
          </span>
          <button type="button" className="btn btn-ghost btn-sm push-end" onClick={load} disabled={loading}>
            <ArrowClockwise size={14} aria-hidden="true" /> Reload
          </button>
        </div>

        {error && <Banner action={<button type="button" className="btn btn-ghost btn-sm" onClick={load}>Try again</button>}>{error}</Banner>}

        {view && (
          <div className="plugin-dir">
            <FolderOpen size={14} aria-hidden="true" />
            <code className="mono truncate" title={view.dir}>{view.dir}</code>
            <button type="button" className="btn btn-ghost btn-sm" onClick={copyDir}>Copy</button>
          </div>
        )}

        <div className="scroll">
          {loading && !view ? (
            <div className="skeleton-list" aria-label="Loading"><span /><span /><span /></div>
          ) : view && view.plugins.length === 0 ? (
            <div className="empty">
              <PuzzlePiece size={28} aria-hidden="true" className="dim" />
              <h2 className="h3">No plugins installed</h2>
              <p>Drop a manifest JSON into the folder above, then reload. The engine validates it before anything loads.</p>
            </div>
          ) : (
            <ul className="plugin-list">
              {view?.plugins.map(p => (
                <li key={p.id}>
                  <button
                    type="button"
                    className="f-row"
                    aria-current={sel?.id === p.id ? 'true' : undefined}
                    onClick={() => setSelId(p.id)}
                  >
                    <span className="f-title">{p.name || p.id || 'Unnamed plugin'}</span>
                    <span className="f-meta">
                      <span className={`pill ${p.valid ? 'pill-strong' : ''}`}>{p.valid ? 'Valid' : 'Invalid'}</span>
                      <span className="mono dim truncate">{p.id}</span>
                      {p.version && <span className="mono dim">v{p.version}</span>}
                    </span>
                  </button>
                </li>
              ))}
            </ul>
          )}
        </div>

        <div className="pane-foot mono">
          <span>API {view?.api_version ?? '—'}</span>
          <span className="push-end">Capabilities are enforced at registration</span>
        </div>
      </section>

      <section className="pane pane-pad" aria-label="Plugin details">
        {sel ? (
          <>
            <div className="org-head">
              <h2 className="h3">{sel.name || sel.id}</h2>
              <div className="org-meta">
                <span className={`pill ${sel.valid ? 'pill-strong' : ''}`}>{sel.valid ? 'Valid' : 'Invalid'}</span>
                <span className="mono dim">{sel.id}</span>
                {sel.version && <span className="mono dim">v{sel.version}</span>}
                {sel.author && <span className="dim">by {sel.author}</span>}
              </div>
            </div>

            {sel.error && (
              <div className="plugin-error">
                <WarningCircle size={16} aria-hidden="true" />
                <span>{sel.error}</span>
              </div>
            )}

            <div className="field">
              <span className="field-label">Description</span>
              <p className="plugin-desc">{sel.description || 'The manifest has no description.'}</p>
            </div>

            <div className="field">
              <span className="field-label">Capabilities</span>
              {sel.capabilities.length === 0 ? (
                <p className="dim">This plugin declares no capabilities, so it cannot touch traffic or evidence.</p>
              ) : (
                <ul className="cap-list">
                  {sel.capabilities.map(c => (
                    <li key={c.id} className="cap-row">
                      <span className="mono">{c.label}</span>
                      {c.privileged && <span className="pill pill-possible">Needs approval</span>}
                    </li>
                  ))}
                </ul>
              )}
              <p className="dim oast-note">
                A plugin may use only what its manifest declares. The privileged ones (session and token
                access, traffic mutation) stay off until you approve them explicitly.
              </p>
            </div>

            <div className="field">
              <span className="field-label">Manifest contract</span>
              <dl className="plugin-facts">
                <div><dt>API version</dt><dd className="mono">{sel.supported_api_version || '—'}</dd></div>
                <div><dt>Core version</dt><dd className="mono">{view?.api_version}</dd></div>
              </dl>
            </div>

            <details className="plugin-sample">
              <summary>Example manifest</summary>
              <pre className="mono">{SAMPLE}</pre>
            </details>
          </>
        ) : (
          <div className="empty empty-quiet">
            <p>Select a plugin to see what it declares.</p>
          </div>
        )}
      </section>
    </div>
  )
}
