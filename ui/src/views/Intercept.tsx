import { useCallback, useEffect, useState } from 'react'
import { ArrowRight, HandPalm, Trash } from '@phosphor-icons/react'
import * as api from '../lib/bridge'
import type { HeldRequest } from '../lib/types'
import { useApp } from '../state'
import { Kbd, Method } from '../components/Marks'

/* Interactive intercept. While on, every request through the proxy waits
   here. Forward it (edited or not) or drop it. Turning intercept off sends
   everything still waiting, unchanged. The head is always editable; the body
   is editable when it was buffered (a Content-Length body within the size
   cap) — Content-Length is recomputed from the edited body automatically. */
export function Intercept() {
  const app = useApp()
  const [enabled, setEnabled] = useState(false)
  const [held, setHeld] = useState<HeldRequest[]>([])
  const [selId, setSelId] = useState<string | null>(null)
  const [draft, setDraft] = useState('')
  const [draftBody, setDraftBody] = useState('')
  const [busy, setBusy] = useState(false)

  const refresh = useCallback(async () => {
    try { const q = await api.interceptQueue(); setEnabled(q.enabled); setHeld(q.held) } catch (e) { app.fail(e) }
  }, [app])

  useEffect(() => { refresh() }, [refresh])
  useEffect(() => api.onInterceptHeld(h => setHeld(list => list.some(x => x.id === h.id) ? list : [...list, h])), [])

  const sel = held.find(h => h.id === selId) ?? held[0] ?? null
  useEffect(() => {
    setDraft(sel ? sel.raw_head.replace(/\r\n/g, '\n').replace(/\n+$/, '\n') : '')
    setDraftBody(sel ? sel.raw_body : '')
  }, [sel?.id]) // eslint-disable-line react-hooks/exhaustive-deps

  const toggle = async () => {
    setBusy(true)
    try { const on = await api.interceptSet(!enabled); setEnabled(on); if (!on) setHeld([]); else await refresh() } catch (e) { app.fail(e) } finally { setBusy(false) }
  }

  const decide = async (action: 'forward' | 'drop') => {
    if (!sel) return
    const original = sel.raw_head.replace(/\r\n/g, '\n').replace(/\n+$/, '\n')
    const editedHead = action === 'forward' && draft !== original ? draft : undefined
    const editedBody = action === 'forward' && sel.body_editable && draftBody !== sel.raw_body ? draftBody : undefined
    try {
      await api.interceptDecide(sel.id, action, editedHead, editedBody)
      setHeld(list => list.filter(h => h.id !== sel.id))
      setSelId(null)
    } catch (e) { app.fail(e); refresh() }
  }

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (!(e.ctrlKey || e.metaKey) || !sel) return
      if (e.key === 'Enter') { e.preventDefault(); decide('forward') }
      if (e.key === 'Backspace') { e.preventDefault(); decide('drop') }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  })

  return (
    <div className="split split-proxy">
      <section className="pane" aria-label="Held requests">
        <div className="pane-bar">
          <h1 className="pane-title">Intercept</h1>
          <span className="pane-sub mono dim">{held.length} waiting</span>
          <button type="button" className={'btn btn-sm push-end ' + (enabled ? 'btn-primary' : 'btn-ghost')} onClick={toggle} disabled={busy} aria-pressed={enabled}>
            <HandPalm size={14} aria-hidden="true" /> {enabled ? 'Intercept is on' : 'Intercept is off'}
          </button>
        </div>
        {!enabled ? (
          <div className="empty"><p className="lead">Requests pass straight through. Turn intercept on to hold each request from the browser here before it is sent.</p></div>
        ) : held.length === 0 ? (
          <div className="empty empty-quiet"><p>Waiting for the next request through 127.0.0.1:{app.proxy?.port ?? 8080}.</p></div>
        ) : (
          <ul className="scroll held-list">
            {held.map(h => (
              <li key={h.id}>
                <button type="button" className="f-row" aria-current={sel?.id === h.id ? 'true' : undefined} onClick={() => setSelId(h.id)}>
                  <span className="f-title mono truncate"><Method m={h.method} /> {h.url}</span>
                  <span className="f-meta dim">held {new Date(h.held_at).toLocaleTimeString()}</span>
                </button>
              </li>
            ))}
          </ul>
        )}
      </section>
      <section className="pane" aria-label="Edit and decide">
        <div className="pane-bar">
          <h2 className="pane-title">Request head</h2>
          {sel && (
            <span className="push-end btn-row">
              <button type="button" className="btn btn-ghost btn-sm" onClick={() => decide('drop')}><Trash size={14} aria-hidden="true" /> Drop</button>
              <button type="button" className="btn btn-primary btn-sm" onClick={() => decide('forward')}>Forward <ArrowRight size={14} aria-hidden="true" /> <Kbd>Ctrl Enter</Kbd></button>
            </span>
          )}
        </div>
        {sel ? (
          <>
            <textarea className="editor mono" value={draft} onChange={e => setDraft(e.target.value)} spellCheck={false} aria-label="Request line and headers" />
            {sel.body_editable ? (
              <>
                <h2 className="pane-title" style={{ marginTop: '0.75rem' }}>Request body</h2>
                <textarea className="editor mono" value={draftBody} onChange={e => setDraftBody(e.target.value)} spellCheck={false} aria-label="Request body" />
                <p className="pane-hint note">Edit the head and body, then Forward. Content-Length is recomputed from the body automatically, so framing always stays correct.</p>
              </>
            ) : (
              <p className="pane-hint note">Edit the request line and headers, then Forward. This request's body is streamed (chunked, empty, or too large to buffer), so changing Content-Length or Transfer-Encoding in the head is refused and the original is sent.</p>
            )}
          </>
        ) : <div className="empty empty-quiet"><p>Nothing selected.</p></div>}
      </section>
    </div>
  )
}
