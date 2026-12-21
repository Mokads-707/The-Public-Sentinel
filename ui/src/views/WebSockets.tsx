/* WebSocket inspector: open a connection to a ws:// or wss:// endpoint the
   tester names, watch every frame the server sends, and edit-and-resend a
   payload. The transport lives in src/websocket/client.rs; this view only
   drives it. Connections are per-session here (the engine keeps the log). */
import { useEffect, useRef, useState } from 'react'
import { Play, Stop, ArrowsOutSimple } from '@phosphor-icons/react'
import * as api from '../lib/bridge'
import type { WsFrameView, WsInfo } from '../lib/types'
import { useApp } from '../state'

export function WebSockets() {
  const app = useApp()
  const [url, setUrl] = useState('')
  const [cookie, setCookie] = useState('')
  const [info, setInfo] = useState<WsInfo | null>(null)
  const [frames, setFrames] = useState<WsFrameView[]>([])
  const [payload, setPayload] = useState('')
  const [error, setError] = useState('')
  const [note, setNote] = useState('')
  const [busy, setBusy] = useState(false)
  const framesEnd = useRef<HTMLDivElement>(null)

  // The engine's handshake header carries the project target as a hint; the
  // tester's own URL always wins.
  useEffect(() => {
    if (!url && app.selected?.target) {
      try { setUrl(`wss://${new URL(app.selected.target).host}/`) } catch { /* the tester types it */ }
    }
  }, [app.selected, url])

  const open = async () => {
    if (busy || !url.trim()) return
    setBusy(true)
    setError('')
    setNote('')
    setFrames([])
    try {
      const headers: [string, string][] = cookie.trim() ? [['Cookie', cookie.trim()]] : []
      const res = await api.wsConnect(url.trim(), headers)
      setInfo(res)
      setNote(`Connected (HTTP ${res.status}${res.subprotocol ? `, subprotocol ${res.subprotocol}` : ''})`)
    } catch (e) {
      setError(String(e).replace(/^Error:\s*/, ''))
      setInfo(null)
    } finally {
      setBusy(false)
    }
  }

  const close = async () => {
    if (!info) return
    try { await api.wsClose(info.connection_id) } catch (e) { setError(String(e).replace(/^Error:\s*/, '')) }
    setInfo(null)
    setNote('Closed')
  }

  // Poll the frame log while the connection is open.
  useEffect(() => {
    if (!info) return
    const id = info.connection_id
    let stop = false
    const tick = async () => {
      if (stop) return
      try {
        const open = await api.wsStatus(id)
        if (!open) { setInfo(null); setNote('Connection closed'); return }
        const fs = await api.wsFrames(id)
        setFrames(fs)
      } catch { /* a failed poll is not an error worth interrupting the view for */ }
    }
    tick()
    const timer = setInterval(tick, 700)
    return () => { stop = true; clearInterval(timer) }
  }, [info])

  const send = async () => {
    if (!info || !payload.trim()) return
    try {
      await api.wsSend(info.connection_id, payload)
      setNote('Sent (outgoing frames are not echoed back by the inspector; the server response appears in the log)')
    } catch (e) {
      setError(String(e).replace(/^Error:\s*/, ''))
    }
  }

  const resend = (f: WsFrameView) => {
    if (f.text != null) {
      setPayload(f.text)
      setNote(`Frame ${f.id.slice(0, 8)} loaded into the composer — edit it and send.`)
    } else {
      setNote('Binary frames cannot be edited as text; send a new text frame instead.')
    }
  }

  useEffect(() => { framesEnd.current?.scrollIntoView({ block: 'end' }) }, [frames])

  return (
    <div className="split split-scanner">
      <section className="pane pane-form" aria-labelledby="ws-h">
        <div className="pane-pad">
          <h1 className="h2" id="ws-h">WebSocket inspector</h1>
          <p className="note">Connect to a WebSocket endpoint, watch the frames the server sends, and resend a payload after editing it. Only endpoints you are authorised to test.</p>

          <div className="field">
            <label htmlFor="ws-url">Endpoint (ws:// or wss://)</label>
            <input
              id="ws-url"
              className="mono"
              value={url}
              onChange={e => setUrl(e.target.value)}
              placeholder="wss://echo.example.test/socket"
              spellCheck={false}
            />
          </div>
          <div className="field">
            <label htmlFor="ws-cookie">Cookie (handshake header)</label>
            <input
              id="ws-cookie"
              className="mono"
              value={cookie}
              onChange={e => setCookie(e.target.value)}
              placeholder="sid=… — optional"
              spellCheck={false}
              autoComplete="off"
            />
          </div>
          <div className="num-row">
            <button type="button" className="btn btn-primary" disabled={busy || !url.trim() || !!info} onClick={open}>
              <Play size={14} aria-hidden="true" /> {busy ? 'Connecting' : 'Connect'}
            </button>
            <button type="button" className="btn btn-ghost" disabled={!info} onClick={close}>
              <Stop size={14} aria-hidden="true" /> Close
            </button>
          </div>
          {note && <p className="help">{note}</p>}
          {error && <p className="help help-bad" role="alert">{error}</p>}
        </div>
      </section>

      <section className="pane" aria-label="WebSocket frames" aria-busy={busy}>
        <div className="pane-bar">
          <h2 className="pane-title">{info ? info.url : 'Frames'}</h2>
          {info && <span className="dim">{frames.length} frame{frames.length === 1 ? '' : 's'}</span>}
        </div>
        <div className="scroll">
          {!info && frames.length === 0 ? (
            <p className="note pad">Connect first. Frames the server sends appear here, oldest first.</p>
          ) : (
            <ul className="ws-frames">
              {frames.map(f => (
                <li key={f.id} className="ws-frame">
                  <span className={'ws-dir ' + f.direction}>{f.direction === 'in' ? '← in' : '→ out'}</span>
                  <span className="ws-op">{f.opcode}</span>
                  <span className="mono ws-payload">{f.text ?? f.preview}</span>
                  <span className="dim ws-len">{f.length} B</span>
                  {f.text != null && (
                    <button type="button" className="btn btn-ghost btn-sm" onClick={() => resend(f)} title="Load into the composer">
                      <ArrowsOutSimple size={12} aria-hidden="true" /> Resend
                    </button>
                  )}
                </li>
              ))}
              <div ref={framesEnd} />
            </ul>
          )}
          <div className="ws-composer">
            <textarea
              className="editor mono"
              value={payload}
              onChange={e => setPayload(e.target.value)}
              placeholder={info ? 'Text frame payload' : 'Connect first to send'}
              disabled={!info}
              spellCheck={false}
            />
            <button type="button" className="btn btn-primary btn-sm" disabled={!info || !payload.trim()} onClick={send}>
              Send frame
            </button>
          </div>
        </div>
      </section>
    </div>
  )
}
