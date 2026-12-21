import { useCallback, useEffect, useMemo, useState } from 'react'
import { ArrowClockwise, Copy, Plugs, PlugsConnected, Trash } from '@phosphor-icons/react'
import * as api from '../lib/bridge'
import { clock } from '../lib/format'
import type { OastInteraction, OastProbe, OastStatus } from '../lib/types'
import { Banner } from '../components/States'
import { useToast } from '../components/Toast'

/** The out-of-band interaction server, shown as it is: the address it is bound
    to, the probes minted this session, and every request or DNS lookup that
    actually reached them. Nothing here is simulated. */
export function Collaborator() {
  const toast = useToast()
  const [status, setStatus] = useState<OastStatus | null>(null)
  const [probes, setProbes] = useState<OastProbe[]>([])
  const [hits, setHits] = useState<OastInteraction[]>([])
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [filter, setFilter] = useState('')
  const [selToken, setSelToken] = useState<string | null>(null)

  const loadStatus = useCallback(async () => {
    try {
      setStatus(await api.oastStatus())
      setError(null)
    } catch (e) {
      setError(String(e).replace(/^Error:\s*/, ''))
    }
  }, [])

  const loadHits = useCallback(async () => {
    try {
      setHits(await api.oastInteractions())
    } catch (e) {
      setError(String(e).replace(/^Error:\s*/, ''))
    }
  }, [])

  useEffect(() => { loadStatus() }, [loadStatus])

  // Poll only while the server is up: a stopped server has no live truth to show.
  useEffect(() => {
    if (!status?.running) return
    loadHits()
    const id = window.setInterval(loadHits, 1500)
    return () => window.clearInterval(id)
  }, [status?.running, loadHits])

  const start = async () => {
    setBusy(true)
    try {
      const s = await api.oastStart()
      setStatus(s)
      setError(null)
      toast('Interaction server listening')
    } catch (e) {
      toast(String(e).replace(/^Error:\s*/, ''), 'bad')
    } finally { setBusy(false) }
  }

  const stop = async () => {
    setBusy(true)
    try {
      const s = await api.oastStop()
      setStatus(s)
      // Probes bound to the stopped server are dead; showing them as live would lie.
      setProbes([])
      setHits([])
      setSelToken(null)
      toast('Interaction server stopped')
    } catch (e) {
      toast(String(e).replace(/^Error:\s*/, ''), 'bad')
    } finally { setBusy(false) }
  }

  const mint = async () => {
    try {
      const p = await api.oastMint()
      setProbes(prev => [p, ...prev])
      setSelToken(p.token)
    } catch (e) {
      toast(String(e).replace(/^Error:\s*/, ''), 'bad')
    }
  }

  const copy = (text: string, what: string) => {
    if (!navigator.clipboard) { toast('Clipboard is not available here', 'bad'); return }
    navigator.clipboard.writeText(text).then(() => toast(`${what} copied`), () => toast('Copy failed', 'bad'))
  }

  const hitsByToken = useMemo(() => {
    const map = new Map<string, number>()
    for (const h of hits) map.set(h.token, (map.get(h.token) ?? 0) + 1)
    return map
  }, [hits])

  const rows = useMemo(() => {
    const q = filter.trim().toLowerCase()
    return hits.filter(h => {
      if (selToken && h.token !== selToken) return false
      if (!q) return true
      return `${h.token} ${h.protocol} ${h.source} ${h.detail}`.toLowerCase().includes(q)
    })
  }, [hits, filter, selToken])

  const running = status?.running ?? false

  return (
    <div className="split split-findings">
      <section className="pane" aria-label="Interaction server">
        <div className="pane-bar">
          <h1 className="pane-title">Collaborator</h1>
          <span className={`pill ${running ? 'pill-strong' : 'pill-possible'}`}>
            {running ? <PlugsConnected size={13} aria-hidden="true" /> : <Plugs size={13} aria-hidden="true" />}
            {running ? 'Listening' : 'Stopped'}
          </span>
          <button
            type="button"
            className={`btn ${running ? 'btn-ghost' : 'btn-primary'} btn-sm push-end`}
            disabled={busy}
            onClick={running ? stop : start}
          >
            {running ? 'Stop' : 'Start'}
          </button>
        </div>

        {error && <Banner action={<button type="button" className="btn btn-ghost btn-sm" onClick={loadStatus}>Try again</button>}>{error}</Banner>}

        <div className="pane-pad oast-head">
          <div className="field">
            <span className="field-label">Server address</span>
            <div className="oast-address">
              <code className="mono">{running ? status?.base : 'Not running'}</code>
              {running && status?.base && (
                <button type="button" className="btn btn-ghost btn-sm" onClick={() => copy(status.base, 'Address')}>
                  <Copy size={13} aria-hidden="true" /> Copy
                </button>
              )}
            </div>
            <p className="dim oast-note">
              Bound to loopback. A target on this machine can reach it; a remote target can only reach it
              through a tunnel you control. Probes minted before a restart are gone.
            </p>
          </div>

          <div className="field">
            <div className="oast-probe-head">
              <span className="field-label">Probes this session</span>
              <button type="button" className="btn btn-primary btn-sm" disabled={!running} onClick={mint}>
                Mint probe
              </button>
            </div>
            {probes.length === 0 ? (
              <p className="dim oast-note">
                {running ? 'Mint a probe and place its URL where the target fetches a resource, or its host where a hostname is taken.' : 'Start the server to mint probes.'}
              </p>
            ) : (
              <ul className="oast-probes">
                {probes.map(p => {
                  const n = hitsByToken.get(p.token) ?? 0
                  return (
                    <li key={p.token} className={`oast-probe ${selToken === p.token ? 'is-selected' : ''}`}>
                      <button type="button" className="oast-probe-main" onClick={() => setSelToken(t => t === p.token ? null : p.token)}>
                        <span className="mono oast-token truncate">{p.token}</span>
                        <span className={`pill ${n > 0 ? 'pill-strong' : 'pill-possible'}`}>{n > 0 ? `${n} hit${n === 1 ? '' : 's'}` : 'No hit'}</span>
                      </button>
                      <div className="oast-probe-lines">
                        <div className="oast-line">
                          <span className="dim">URL</span>
                          <code className="mono truncate">{p.url}</code>
                          <button type="button" className="btn btn-ghost btn-sm" onClick={() => copy(p.url, 'URL')} aria-label="Copy probe URL">
                            <Copy size={13} aria-hidden="true" />
                          </button>
                        </div>
                        <div className="oast-line">
                          <span className="dim">Host</span>
                          <code className="mono truncate">{p.host}</code>
                          <button type="button" className="btn btn-ghost btn-sm" onClick={() => copy(p.host, 'Host')} aria-label="Copy probe host">
                            <Copy size={13} aria-hidden="true" />
                          </button>
                        </div>
                      </div>
                    </li>
                  )
                })}
              </ul>
            )}
          </div>
        </div>

        <div className="pane-foot mono">
          <span>{probes.length} probe{probes.length === 1 ? '' : 's'}</span>
          <span className="push-end">{hits.length} interaction{hits.length === 1 ? '' : 's'}</span>
        </div>
      </section>

      <section className="pane" aria-label="Interactions">
        <div className="pane-bar">
          <h2 className="pane-title">Interactions</h2>
          {selToken && (
            <button type="button" className="btn btn-ghost btn-sm" onClick={() => setSelToken(null)}>
              <Trash size={13} aria-hidden="true" /> Clear probe filter
            </button>
          )}
          <button type="button" className="btn btn-ghost btn-sm push-end" disabled={!running} onClick={loadHits}>
            <ArrowClockwise size={14} aria-hidden="true" /> Refresh
          </button>
        </div>
        <div className="pane-bar pane-bar-filters">
          <label className="filter">
            <span className="sr-only">Filter interactions</span>
            <input value={filter} onChange={e => setFilter(e.target.value)} placeholder="Filter by token, protocol, source or detail" spellCheck={false} />
          </label>
        </div>

        {!running ? (
          <div className="empty">
            <h2 className="h3">The server is stopped</h2>
            <p>Start it, mint a probe, and place that probe in a payload. A hit here is proof the target acted on it.</p>
          </div>
        ) : rows.length === 0 ? (
          <div className="empty empty-quiet">
            <p>{hits.length === 0 ? 'No interaction yet. This list fills the moment the target contacts a probe.' : 'No interaction matches this filter.'}</p>
          </div>
        ) : (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th className="col-time">Time</th>
                  <th>Protocol</th>
                  <th>Source</th>
                  <th>Token</th>
                  <th>Detail</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((h, i) => (
                  <tr key={`${h.token}-${h.at}-${i}`}>
                    <td className="mono dim col-time">{clock(h.at)}</td>
                    <td className="mono">{h.protocol}</td>
                    <td className="mono truncate">{h.source || '—'}</td>
                    <td className="mono truncate">{h.token}</td>
                    <td className="mono truncate">{h.detail}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  )
}
