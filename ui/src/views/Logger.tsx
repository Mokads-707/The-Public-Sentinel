import { useEffect, useMemo, useRef, useState } from 'react'
import { Copy, DownloadSimple, Funnel, PaperPlaneRight } from '@phosphor-icons/react'
import { bytes, clock, hostnameOf, inScope, ms, statusClass } from '../lib/format'
import { useApp } from '../state'
import { Code, Kbd, Method } from '../components/Marks'
import { HttpView } from '../components/HttpView'
import { Tabs } from '../components/Tabs'
import { useToast } from '../components/Toast'
import { Banner } from '../components/States'
import type { HistoryEntry } from '../lib/types'

type StatusFilter = 'all' | '2xx' | '3xx' | '4xx' | '5xx'

/** A dedicated log of every request Sentinel has seen, with filters and export.
    It reads the same history the Proxy writes, so nothing is captured twice. */
export function Logger() {
  const app = useApp()
  const toast = useToast()
  const [filter, setFilter] = useState('')
  const [method, setMethod] = useState('all')
  const [status, setStatus] = useState<StatusFilter>('all')
  const [scopeOnly, setScopeOnly] = useState<'scope' | 'all'>('scope')
  const [selId, setSelId] = useState<string | null>(null)
  const [pane, setPane] = useState<'request' | 'response'>('request')
  const tbody = useRef<HTMLTableSectionElement>(null)

  const scopeHost = app.selected ? hostnameOf(app.selected.target) : ''

  const base = useMemo(() => {
    if (scopeOnly === 'scope' && scopeHost) return app.traffic.filter(t => inScope(t.host, scopeHost))
    return app.traffic
  }, [app.traffic, scopeOnly, scopeHost])

  const methods = useMemo(() => {
    const set = new Set(base.map(t => t.method.toUpperCase()))
    return Array.from(set).sort()
  }, [base])

  const rows = useMemo(() => {
    const q = filter.trim().toLowerCase()
    return base.filter(t => {
      if (method !== 'all' && t.method.toUpperCase() !== method) return false
      if (status !== 'all') {
        const cls = statusClass(t.status_code).replace('code-', '')
        const want = status.slice(0, 1)
        if (cls !== want) return false
      }
      if (!q) return true
      return `${t.method} ${t.host}${t.path}?${t.query} ${t.status_code} ${t.protocol}`.toLowerCase().includes(q)
    })
  }, [base, filter, method, status])

  const sel = rows.find(r => r.id === selId) ?? null
  const errors = base.filter(t => t.status_code >= 500).length
  const hosts = new Set(base.map(t => t.host)).size

  // J / K move through rows, Ctrl R sends the selection to Repeater.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const t = e.target as HTMLElement
      if (t.closest('input, textarea, select')) return
      if (e.key === 'j' || e.key === 'k') {
        const i = rows.findIndex(r => r.id === selId)
        const n = rows[Math.max(0, Math.min(rows.length - 1, i + (e.key === 'j' ? 1 : -1)))]
        if (n) {
          setSelId(n.id)
          tbody.current?.querySelector(`[data-id="${n.id}"]`)?.scrollIntoView({ block: 'nearest' })
        }
      }
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'r' && sel) {
        e.preventDefault()
        app.toRepeater(sel.request_headers)
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [rows, selId, sel, app])

  const exportJson = () => {
    if (rows.length === 0) { toast('Nothing to export', 'bad'); return }
    const payload = JSON.stringify(rows.map(({ request_headers, response_headers, ...rest }) => ({
      ...rest,
      request: request_headers,
      response: response_headers,
    })), null, 2)
    const blob = new Blob([payload], { type: 'application/json' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `sentinel-log-${new Date().toISOString().slice(0, 19).replace(/[:T]/g, '-')}.json`
    a.click()
    URL.revokeObjectURL(url)
    toast(`${rows.length} entr${rows.length === 1 ? 'y' : 'ies'} exported`)
  }

  const copyUrl = (t: HistoryEntry) => {
    if (!navigator.clipboard) { toast('Clipboard is not available here', 'bad'); return }
    navigator.clipboard.writeText(t.url).then(() => toast('URL copied'), () => toast('Copy failed', 'bad'))
  }

  return (
    <div className="split split-proxy">
      <section className="pane" aria-label="Request log">
        <div className="pane-bar">
          <h1 className="pane-title">Logger</h1>
          {scopeHost && (
            <Tabs label="Traffic shown" value={scopeOnly} onChange={setScopeOnly} options={[
              { id: 'scope', label: 'In scope', count: app.traffic.filter(t => inScope(t.host, scopeHost)).length },
              { id: 'all', label: 'All', count: app.traffic.length },
            ]} />
          )}
          <span className="mono dim pane-sub">
            {hosts} host{hosts === 1 ? '' : 's'}{errors > 0 && <>, <span className="code-bad">{errors} 5xx</span></>}
          </span>
          <button type="button" className="btn btn-ghost btn-sm push-end" onClick={exportJson}>
            <DownloadSimple size={14} aria-hidden="true" /> Export
          </button>
        </div>

        <div className="pane-bar pane-bar-filters">
          <label className="filter">
            <Funnel size={14} aria-hidden="true" />
            <span className="sr-only">Filter log</span>
            <input value={filter} onChange={e => setFilter(e.target.value)} placeholder="Filter by host, path, status or protocol" spellCheck={false} />
          </label>
          <label className="filter filter-select">
            <span className="sr-only">Method</span>
            <select value={method} onChange={e => setMethod(e.target.value)}>
              <option value="all">All methods</option>
              {methods.map(m => <option key={m} value={m}>{m}</option>)}
            </select>
          </label>
          <label className="filter filter-select">
            <span className="sr-only">Status</span>
            <select value={status} onChange={e => setStatus(e.target.value as StatusFilter)}>
              <option value="all">All statuses</option>
              <option value="2xx">2xx</option>
              <option value="3xx">3xx</option>
              <option value="4xx">4xx</option>
              <option value="5xx">5xx</option>
            </select>
          </label>
        </div>

        {app.trafficError && (
          <Banner action={<button type="button" className="btn btn-ghost btn-sm" onClick={app.refreshTraffic}>Try again</button>}>
            History could not be loaded: {app.trafficError}
          </Banner>
        )}

        {app.traffic.length === 0 ? (
          <div className="empty">
            <h2 className="h3">The log is empty</h2>
            <p>Every request the proxy and Repeater see is recorded here automatically.</p>
          </div>
        ) : (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th className="col-time">Time</th>
                  <th className="col-method">Method</th>
                  <th>Host</th>
                  <th>Path</th>
                  <th className="num">Status</th>
                  <th className="num">Size</th>
                  <th className="num">Time</th>
                </tr>
              </thead>
              <tbody ref={tbody}>
                {rows.length === 0 && (
                  <tr><td colSpan={7} className="table-empty">
                    No request matches these filters. {rows.length !== base.length && 'Try widening them.'}
                  </td></tr>
                )}
                {rows.map(t => (
                  <tr
                    key={t.id}
                    data-id={t.id}
                    className={(t.id === selId ? 'is-selected ' : '') + (app.freshIds.has(t.id) ? 'is-fresh' : '')}
                    onClick={() => setSelId(t.id)}
                    aria-selected={t.id === selId}
                  >
                    <td className="mono dim col-time">{clock(t.timestamp)}</td>
                    <td className="col-method"><Method m={t.method} /></td>
                    <td className="mono truncate col-host">{t.host}</td>
                    <td className="mono truncate col-path">{t.path}{t.query && <span className="dim">?{t.query}</span>}</td>
                    <td className="num"><Code code={t.status_code} /></td>
                    <td className="num mono">{bytes(t.response_size)}</td>
                    <td className={'num mono' + (t.duration_ms > 2000 ? ' code-warn' : '')}>{ms(t.duration_ms)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <div className="pane-foot mono">
          <span>{rows.length} of {base.length} shown</span>
          <span className="foot-keys"><Kbd>J</Kbd><Kbd>K</Kbd> move <Kbd>Ctrl R</Kbd> to Repeater</span>
        </div>
      </section>

      <section className="pane" aria-label="Log entry inspector">
        <div className="pane-bar">
          <Tabs label="Message part" value={pane} onChange={setPane} options={[
            { id: 'request', label: 'Request' },
            { id: 'response', label: 'Response' },
          ]} />
          <button
            type="button"
            className="btn btn-ghost btn-sm push-end"
            disabled={!sel}
            onClick={() => sel && copyUrl(sel)}
          >
            <Copy size={14} aria-hidden="true" /> Copy URL
          </button>
          <button
            type="button"
            className="btn btn-primary btn-sm"
            disabled={!sel}
            onClick={() => sel && app.toRepeater(sel.request_headers)}
          >
            <PaperPlaneRight size={14} aria-hidden="true" /> Repeater
          </button>
        </div>
        {sel ? (
          <>
            <div className="msg-meta mono">
              <span>{sel.protocol}</span>
              <span>{sel.tls_enabled ? 'TLS intercepted' : 'Plain HTTP'}</span>
              <span>{bytes(sel.request_size)} out, {bytes(sel.response_size)} in</span>
              <span>{ms(sel.duration_ms)}</span>
            </div>
            <div className="scroll">
              <HttpView
                text={pane === 'request' ? sel.request_headers : sel.response_headers}
                empty={pane === 'request' ? 'The request was not recorded.' : 'No response. The connection closed or timed out before the server answered.'}
              />
            </div>
          </>
        ) : (
          <div className="empty empty-quiet">
            <p>Select a log entry to inspect it. It can move to Repeater or be exported with the rest.</p>
          </div>
        )}
      </section>
    </div>
  )
}
