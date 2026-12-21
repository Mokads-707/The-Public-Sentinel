import { useCallback, useEffect, useMemo, useState } from 'react'
import { Plus, Tag, X } from '@phosphor-icons/react'
import * as api from '../lib/bridge'
import type { Organizer as OrganizerState, UiFinding } from '../lib/types'
import { useApp } from '../state'
import { SeverityTag, StatusMark } from '../components/Marks'
import { ErrorState } from '../components/States'
import { useToast } from '../components/Toast'

/** Tags and notes on findings. The data lives in the project database, so it
    survives restarts and travels with the project; nothing here is invented. */
export function Organizer() {
  const app = useApp()
  const toast = useToast()
  const [org, setOrg] = useState<OrganizerState>({ tags: {}, notes: {} })
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [filter, setFilter] = useState('')
  const [tagFilter, setTagFilter] = useState<string | null>(null)
  const [selId, setSelId] = useState<string | null>(null)
  const [tagDraft, setTagDraft] = useState('')
  const [noteDraft, setNoteDraft] = useState('')
  const [savingNote, setSavingNote] = useState(false)

  const selectedId = app.selected?.id ?? null

  const load = useCallback(async () => {
    if (!selectedId) { setOrg({ tags: {}, notes: {} }); setLoading(false); return }
    setLoading(true)
    try {
      setOrg(await api.listOrganizer(selectedId))
      setError(null)
    } catch (e) {
      setError(String(e).replace(/^Error:\s*/, ''))
    } finally {
      setLoading(false)
    }
  }, [selectedId])

  useEffect(() => { load() }, [load])

  const allTags = useMemo(() => {
    const set = new Set<string>()
    for (const list of Object.values(org.tags)) for (const t of list) set.add(t)
    return Array.from(set).sort((a, b) => a.localeCompare(b))
  }, [org.tags])

  const rows = useMemo(() => {
    const q = filter.trim().toLowerCase()
    return app.findings.filter(f => {
      if (tagFilter && !(org.tags[f.id] ?? []).includes(tagFilter)) return false
      if (!q) return true
      return `${f.title} ${f.endpoint ?? ''} ${f.parameter ?? ''}`.toLowerCase().includes(q)
    })
  }, [app.findings, org.tags, filter, tagFilter])

  const sel: UiFinding | null = rows.find(f => f.id === selId) ?? rows[0] ?? null

  useEffect(() => {
    if (sel) {
      setNoteDraft(org.notes[sel.id] ?? '')
      setTagDraft('')
    }
  }, [sel?.id, org.notes])

  const addTag = async () => {
    if (!sel) return
    const t = tagDraft.trim()
    if (!t) return
    try {
      await api.addFindingTag(sel.id, t)
      setOrg(o => ({ ...o, tags: { ...o.tags, [sel.id]: Array.from(new Set([...(o.tags[sel.id] ?? []), t])) } }))
      setTagDraft('')
    } catch (e) { toast(String(e).replace(/^Error:\s*/, ''), 'bad') }
  }

  const removeTag = async (tag: string) => {
    if (!sel) return
    try {
      await api.removeFindingTag(sel.id, tag)
      setOrg(o => ({ ...o, tags: { ...o.tags, [sel.id]: (o.tags[sel.id] ?? []).filter(x => x !== tag) } }))
      if (tagFilter === tag) setTagFilter(null)
    } catch (e) { toast(String(e).replace(/^Error:\s*/, ''), 'bad') }
  }

  const saveNote = async () => {
    if (!sel) return
    setSavingNote(true)
    try {
      await api.setFindingNote(sel.id, noteDraft)
      setOrg(o => ({ ...o, notes: { ...o.notes, [sel.id]: noteDraft } }))
      toast('Note saved')
    } catch (e) { toast(String(e).replace(/^Error:\s*/, ''), 'bad') } finally { setSavingNote(false) }
  }

  if (!app.selected && app.findingsLoading) return null
  if (!app.selected) {
    return (
      <div className="empty-page">
        <h1 className="h1">No project yet</h1>
        <p className="lead">The organizer belongs to a project. Create one to start.</p>
        <button type="button" className="btn btn-primary" onClick={app.openNewProject}>New project</button>
      </div>
    )
  }
  if (error && app.findings.length === 0) {
    return <ErrorState title="The organizer could not be loaded" detail={error} onRetry={load} />
  }
  if (!app.findingsLoading && app.findings.length === 0) {
    return (
      <div className="empty-page">
        <h1 className="h1">Nothing to organize yet</h1>
        <p className="lead">Run a scan or replay a request; findings appear here with tags and notes.</p>
        <button type="button" className="btn btn-primary" onClick={() => app.go('scanner')}>Start a scan</button>
      </div>
    )
  }

  return (
    <div className="split split-findings">
      <section className="pane" aria-label="Findings to organize">
        <div className="pane-bar">
          <h1 className="pane-title">Organizer</h1>
          <span className="mono dim pane-sub">{rows.length} of {app.findings.length}</span>
        </div>
        <div className="pane-bar pane-bar-filters">
          <label className="filter">
            <Tag size={14} aria-hidden="true" />
            <span className="sr-only">Filter findings</span>
            <input value={filter} onChange={e => setFilter(e.target.value)} placeholder="Filter by title, endpoint or parameter" spellCheck={false} />
          </label>
          <label className="filter filter-select">
            <span className="sr-only">Tag</span>
            <select value={tagFilter ?? ''} onChange={e => setTagFilter(e.target.value || null)}>
              <option value="">All tags</option>
              {allTags.map(t => <option key={t} value={t}>{t}</option>)}
            </select>
          </label>
        </div>
        <div className="scroll">
          {loading && app.findingsLoading ? (
            <div className="skeleton-list" aria-label="Loading"><span /><span /><span /></div>
          ) : rows.length === 0 ? (
            <div className="empty empty-quiet"><p>No finding matches these filters.</p></div>
          ) : (
            <ul className="org-list">
              {rows.map(f => {
                const tags = org.tags[f.id] ?? []
                const note = org.notes[f.id] ?? ''
                return (
                  <li key={f.id}>
                    <button
                      type="button"
                      className="f-row"
                      aria-current={sel?.id === f.id ? 'true' : undefined}
                      onClick={() => setSelId(f.id)}
                    >
                      <span className="f-title">{f.title || 'Untitled finding'}</span>
                      <span className="f-meta">
                        <SeverityTag severity={f.severity} compact />
                        <StatusMark status={f.status} />
                        {f.endpoint && <span className="mono dim truncate">{f.endpoint}</span>}
                      </span>
                      {(tags.length > 0 || note) && (
                        <span className="org-row-extra">
                          {tags.map(t => <span key={t} className="tag-chip">{t}</span>)}
                          {note && <span className="dim org-note-preview">{note.length > 48 ? note.slice(0, 48) + '…' : note}</span>}
                        </span>
                      )}
                    </button>
                  </li>
                )
              })}
            </ul>
          )}
        </div>
        <div className="pane-foot mono">
          <span>{allTags.length} tag{allTags.length === 1 ? '' : 's'}</span>
          <span>{Object.keys(org.notes).length} note{Object.keys(org.notes).length === 1 ? '' : 's'}</span>
        </div>
      </section>

      <section className="pane pane-pad" aria-label="Finding details">
        {sel ? (
          <>
            <div className="org-head">
              <h2 className="h3">{sel.title || 'Untitled finding'}</h2>
              <div className="org-meta">
                <SeverityTag severity={sel.severity} />
                <StatusMark status={sel.status} label />
                {sel.endpoint && <span className="mono dim">{sel.endpoint}</span>}
              </div>
            </div>

            <div className="field">
              <span className="field-label">Tags</span>
              <div className="tag-list">
                {(org.tags[sel.id] ?? []).length === 0 && <span className="dim">No tags yet.</span>}
                {(org.tags[sel.id] ?? []).map(t => (
                  <span key={t} className="tag-chip">
                    {t}
                    <button type="button" className="tag-x" aria-label={`Remove tag ${t}`} onClick={() => removeTag(t)}>
                      <X size={11} aria-hidden="true" />
                    </button>
                  </span>
                ))}
              </div>
              <div className="tag-add">
                <input
                  value={tagDraft}
                  onChange={e => setTagDraft(e.target.value)}
                  onKeyDown={e => { if (e.key === 'Enter') { e.preventDefault(); addTag() } }}
                  placeholder="Add a tag (e.g. auth, sqli, needs-retest)"
                  maxLength={40}
                  spellCheck={false}
                />
                <button type="button" className="btn btn-ghost btn-sm" disabled={!tagDraft.trim()} onClick={addTag}>
                  <Plus size={14} aria-hidden="true" /> Add
                </button>
              </div>
            </div>

            <div className="field">
              <label htmlFor="org-note">Note</label>
              <textarea
                id="org-note"
                className="note-editor"
                value={noteDraft}
                onChange={e => setNoteDraft(e.target.value)}
                placeholder="What did you learn? A reproduction step, a caveat, the fix owner…"
                rows={8}
                maxLength={4000}
              />
              <div className="org-note-foot">
                <span className="dim mono">{noteDraft.length}/4000</span>
                <button
                  type="button"
                  className="btn btn-primary btn-sm"
                  disabled={savingNote || noteDraft === (org.notes[sel.id] ?? '')}
                  onClick={saveNote}
                >
                  {savingNote ? 'Saving' : 'Save note'}
                </button>
              </div>
            </div>
          </>
        ) : (
          <div className="empty empty-quiet"><p>Select a finding to add tags and notes.</p></div>
        )}
      </section>
    </div>
  )
}
