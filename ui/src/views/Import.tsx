import { useMemo, useState } from 'react'
import { ArrowRight, Crosshair, FileArrowUp, TreeStructure } from '@phosphor-icons/react'
import * as api from '../lib/bridge'
import { bytes, clock } from '../lib/format'
import type { HarImport, OpenApiImport } from '../lib/types'
import { useApp } from '../state'
import { Tabs } from '../components/Tabs'
import { Banner } from '../components/States'
import { useToast } from '../components/Toast'

type Kind = 'openapi' | 'har'

const OPENAPI_SAMPLE = `{
  "openapi": "3.0.0",
  "info": { "title": "Example API", "version": "1.0.0" },
  "servers": [{ "url": "https://api.example.test" }],
  "paths": {
    "/users/{id}": {
      "get": {
        "summary": "Read a user",
        "parameters": [{ "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }],
        "responses": { "200": { "description": "OK" } }
      }
    }
  }
}`

/** Import an API description or a captured archive and turn it into work the
    engine can act on: endpoints and URLs for the scanner, entries for the
    Logger. Parsing happens in the core, so the UI cannot invent a result. */
export function Import() {
  const app = useApp()
  const toast = useToast()
  const [kind, setKind] = useState<Kind>('openapi')
  const [content, setContent] = useState('')
  const [baseUrl, setBaseUrl] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [openapi, setOpenapi] = useState<OpenApiImport | null>(null)
  const [har, setHar] = useState<HarImport | null>(null)

  const origin = useMemo(() => {
    const target = app.selected?.target?.trim()
    if (!target) return ''
    try {
      return new URL(target.includes('://') ? target : `https://${target}`).origin
    } catch { return '' }
  }, [app.selected?.target])

  const effectiveBase = baseUrl.trim() || origin
  const result = kind === 'openapi' ? openapi : har
  const urls = result?.urls ?? []

  const reset = (next: Kind) => {
    setKind(next)
    setError(null)
  }

  const run = async () => {
    if (!content.trim()) { toast('Paste a document first', 'bad'); return }
    setBusy(true)
    setError(null)
    try {
      if (kind === 'openapi') {
        if (!effectiveBase) {
          setError('A base URL is required: the spec paths are relative. Open a project or type one.')
          return
        }
        setOpenapi(await api.importOpenapi(content, effectiveBase))
        setHar(null)
      } else {
        setHar(await api.importHar(content))
        setOpenapi(null)
      }
    } catch (e) {
      setError(String(e).replace(/^Error:\s*/, ''))
    } finally { setBusy(false) }
  }

  const sendToScanner = () => {
    if (urls.length === 0) return
    app.toScanner(urls)
    app.go('scanner')
    toast(`${urls.length} URL${urls.length === 1 ? '' : 's'} queued for the next scan`)
  }

  const openLogger = async () => {
    await app.refreshTraffic()
    app.go('logger')
  }

  return (
    <div className="split split-findings">
      <section className="pane" aria-label="Import source">
        <div className="pane-bar">
          <h1 className="pane-title">Import</h1>
          <Tabs label="Document kind" value={kind} onChange={reset} options={[
            { id: 'openapi', label: 'OpenAPI' },
            { id: 'har', label: 'HAR' },
          ]} />
          <button type="button" className="btn btn-primary btn-sm push-end" disabled={busy || !content.trim()} onClick={run}>
            <FileArrowUp size={14} aria-hidden="true" /> {busy ? 'Importing' : 'Import'}
          </button>
        </div>

        <div className="pane-pad import-form">
          {kind === 'openapi' ? (
            <div className="field">
              <label htmlFor="imp-base">Base URL</label>
              <input
                id="imp-base"
                value={baseUrl}
                onChange={e => setBaseUrl(e.target.value)}
                placeholder={origin || 'https://api.example.test'}
                spellCheck={false}
              />
              <p className="dim oast-note">
                Paths in the spec are joined to this origin. It defaults to the project target.
                OpenAPI JSON is parsed today; YAML is not accepted yet.
              </p>
            </div>
          ) : (
            <p className="dim oast-note">
              Entries are added to this app's history, so they appear in the Logger, and their URLs can
              be queued for the scanner. The archive must be HAR 1.2 JSON.
            </p>
          )}

          <div className="field">
            <label htmlFor="imp-content">{kind === 'openapi' ? 'Specification JSON' : 'HAR JSON'}</label>
            <textarea
              id="imp-content"
              className="import-input mono"
              value={content}
              onChange={e => setContent(e.target.value)}
              placeholder={kind === 'openapi' ? OPENAPI_SAMPLE : '{ "log": { "version": "1.2", … } }'}
              spellCheck={false}
              rows={18}
            />
          </div>

          {error && <Banner action={<button type="button" className="btn btn-ghost btn-sm" onClick={run}>Try again</button>}>{error}</Banner>}
        </div>
      </section>

      <section className="pane" aria-label="Import result">
        <div className="pane-bar">
          <h2 className="pane-title">Result</h2>
          {urls.length > 0 && (
            <span className="mono dim pane-sub">{urls.length} URL{urls.length === 1 ? '' : 's'}</span>
          )}
          <button type="button" className="btn btn-primary btn-sm push-end" disabled={urls.length === 0} onClick={sendToScanner}>
            <Crosshair size={14} aria-hidden="true" /> Send to Scanner
          </button>
          {kind === 'har' && har && (
            <button type="button" className="btn btn-ghost btn-sm" onClick={openLogger}>
              <TreeStructure size={14} aria-hidden="true" /> Open Logger
            </button>
          )}
        </div>

        {!result ? (
          <div className="empty empty-quiet">
            <p>Paste a document on the left and import it. Endpoints and URLs land here, ready to scan.</p>
          </div>
        ) : kind === 'openapi' && openapi ? (
          <div className="scroll">
            <div className="imp-summary">
              <h3 className="h3">{openapi.title || 'Untitled API'}</h3>
              <div className="org-meta">
                {openapi.version && <span className="mono dim">v{openapi.version}</span>}
                <span className="mono dim">{openapi.endpoints.length} endpoint{openapi.endpoints.length === 1 ? '' : 's'}</span>
                {openapi.servers.map(s => <span key={s} className="mono dim truncate">{s}</span>)}
              </div>
            </div>
            {openapi.endpoints.length === 0 ? (
              <div className="empty empty-quiet"><p>The spec parsed, but it declares no paths.</p></div>
            ) : (
              <ul className="imp-list">
                {openapi.endpoints.map((e, i) => (
                  <li key={`${e.method}-${e.path}-${i}`} className="imp-row">
                    <span className="mono imp-method">{e.method}</span>
                    <span className="mono truncate">{e.path}</span>
                    <span className="dim truncate">{e.summary ?? ''}</span>
                    <span className="mono dim imp-count">
                      {e.parameters.length > 0 && `${e.parameters.length} param${e.parameters.length === 1 ? '' : 's'}`}
                      {e.request_body && ' · body'}
                    </span>
                  </li>
                ))}
              </ul>
            )}
          </div>
        ) : har ? (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th className="col-time">Time</th>
                  <th className="col-method">Method</th>
                  <th>URL</th>
                  <th className="num">Status</th>
                  <th>Type</th>
                  <th className="num">Size</th>
                </tr>
              </thead>
              <tbody>
                {har.entries.length === 0 && (
                  <tr><td colSpan={6} className="table-empty">The archive parsed, but it has no entries.</td></tr>
                )}
                {har.entries.map((e, i) => (
                  <tr key={`${e.url}-${i}`}>
                    <td className="mono dim col-time">{clock(e.at)}</td>
                    <td className="col-method mono">{e.method}</td>
                    <td className="mono truncate">{e.url}</td>
                    <td className="num mono">{e.status}</td>
                    <td className="mono truncate">{e.mime_type}</td>
                    <td className="num mono">{bytes(e.size)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            <div className="imp-foot">
              <span className="dim">Imported entries are now part of this app's history.</span>
              <button type="button" className="btn btn-ghost btn-sm" onClick={openLogger}>
                Open Logger <ArrowRight size={13} aria-hidden="true" />
              </button>
            </div>
          </div>
        ) : null}
      </section>
    </div>
  )
}
