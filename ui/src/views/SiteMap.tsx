import { useState } from 'react'
import { TreeStructure, MagnifyingGlass } from '@phosphor-icons/react'
import * as api from '../lib/bridge'
import type { SiteMap as SiteMapData } from '../lib/types'
import { useApp } from '../state'
import { Code, Method } from '../components/Marks'

/* The site map: endpoints the crawler found under the project scope. Read-only
   reconnaissance (GET only). Endpoints with parameters are flagged, because
   those are the ones worth sending to the scanner. */
export function SiteMap() {
  const app = useApp()
  const [map, setMap] = useState<SiteMapData | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [onlyParams, setOnlyParams] = useState(false)
  const [renderJs, setRenderJs] = useState(false)

  const run = async () => {
    if (!app.selected) return
    setBusy(true); setError('')
    try { setMap(await api.crawlSite(app.selected.id, renderJs)) } catch (e) { setError(String(e).replace(/^Error:\s*/, '')) } finally { setBusy(false) }
  }

  if (!app.selected) {
    return (
      <div className="empty-page">
        <h1 className="h1">No project yet</h1>
        <p className="lead">The site map crawls a project to list its endpoints. Create a project first.</p>
        <button type="button" className="btn btn-primary" onClick={app.openNewProject}>New project</button>
      </div>
    )
  }

  const pages = map ? (onlyParams ? map.pages.filter(p => p.has_params) : map.pages) : []
  const candidates = map ? map.pages.filter(p => p.has_params).map(p => p.url) : []
  const scanThese = () => { if (candidates.length) app.toScanner(candidates) }

  return (
    <div className="pane" aria-label="Site map">
      <div className="pane-bar">
        <h1 className="pane-title"><TreeStructure size={18} aria-hidden="true" /> Site map</h1>
        {map && <span className="pane-sub mono dim">{map.pages.length} endpoints · {map.fetched} fetched · {map.skipped_out_of_scope} out of scope{map.rendered ? ' · JS-rendered' : ''}</span>}
        <span className="push-end btn-row">
          <label className="check" title="Render each page with a headless browser so single-page-app routes are found (needs Chrome installed)"><input type="checkbox" checked={renderJs} onChange={e => setRenderJs(e.target.checked)} disabled={busy} /> Render JS</label>
          {map && <label className="check"><input type="checkbox" checked={onlyParams} onChange={e => setOnlyParams(e.target.checked)} /> Only with parameters</label>}
          {map && candidates.length > 0 && (
            <button type="button" className="btn btn-ghost btn-sm" onClick={scanThese} disabled={busy} title="Send every endpoint with parameters to the active scanner">
              <MagnifyingGlass size={14} aria-hidden="true" /> Scan {candidates.length} with params
            </button>
          )}
          <button type="button" className="btn btn-primary btn-sm" onClick={run} disabled={busy}>
            <MagnifyingGlass size={14} aria-hidden="true" /> {busy ? 'Crawling' : map ? 'Re-crawl' : 'Crawl'}
          </button>
        </span>
      </div>
      {error ? (
        <div className="inline-error" role="alert"><strong>Crawl failed.</strong> {error}</div>
      ) : !map ? (
        <div className="empty empty-quiet"><p>{busy ? 'Walking the site, in scope only' : 'Crawl the project to discover its endpoints. GET only, never outside scope.'}</p></div>
      ) : (
        <div className="scroll">
          <table className="grid-table">
            <thead><tr><th>Method</th><th>Endpoint</th><th>Status</th><th>Type</th><th>Depth</th></tr></thead>
            <tbody>
              {pages.map(p => (
                <tr key={p.url} className={p.has_params ? 'is-candidate' : undefined}>
                  <td><Method m={p.method} /></td>
                  <td className="mono truncate" title={p.url}>{p.url.replace(/^https?:\/\/[^/]+/, '')}{p.has_params && <span className="tag-param" title="Has parameters — a scan candidate">params</span>}</td>
                  <td><Code code={p.status} /></td>
                  <td className="mono dim truncate">{p.content_type.split(';')[0]}</td>
                  <td className="mono dim">{p.depth}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  )
}
