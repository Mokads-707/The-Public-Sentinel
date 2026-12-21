import { useState } from 'react'
import { LinkBreak } from '@phosphor-icons/react'
import { useApp } from '../state'
import * as api from '../lib/bridge'
import type { AttackLink } from '../lib/types'

/* Correlate joins the findings already stored in this project into chains:
   attack chains, shared root causes and combinations that make each other
   worse. Every link names its evidence, where the code probably is, and what
   to fix first. Nothing here is inferred beyond stored facts. */

export function Correlate() {
  const app = useApp()
  const [links, setLinks] = useState<AttackLink[] | null>(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')

  if (!app.selected) {
    return (
      <div className="empty-page">
        <h1 className="h1">No project yet</h1>
        <p className="lead">Correlation reads this project's findings and links them into chains.</p>
        <button type="button" className="btn btn-primary" onClick={app.openNewProject}>New project</button>
      </div>
    )
  }

  const run = async () => {
    if (loading) return
    setLoading(true)
    setError('')
    try {
      const out = await api.correlateFindings(app.selected!.id)
      setLinks(out)
    } catch (e) {
      setError(String(e).replace(/^Error:\s*/, ''))
    } finally {
      setLoading(false)
    }
  }

  return (
    <div className="split split-scanner">
      <section className="pane pane-form" aria-labelledby="corr-h">
        <div className="pane-pad">
          <h1 className="h2" id="corr-h">Correlate</h1>
          <p className="note">
            Links stored findings into chains — attack chains, same root cause, one making the other
            worse — from the facts Sentinel already recorded. Nothing is inferred beyond stored
            responses, and every link names its evidence.
          </p>
          <p className="help">
            Correlation works on what is in this project. Run the scanner or ingest a report first;
            an empty project correlates to an empty list, and that is the honest answer.
          </p>
          <button type="button" className="btn btn-primary" onClick={run} disabled={loading}>
            <LinkBreak size={16} weight="fill" aria-hidden="true" />
            {loading ? 'Correlating…' : 'Correlate findings'}
          </button>
          {error && <p className="help help-bad" role="alert">{error}</p>}
        </div>
      </section>
      <section className="pane" aria-label="Correlations">
        <div className="pane-bar">
          <h2 className="pane-title">Links</h2>
          <span className="mono dim pane-sub">{links ? `${links.length} link${links.length === 1 ? '' : 's'}` : ''}</span>
        </div>
        <div className="scroll">
          {links === null ? (
            <div className="empty empty-quiet"><p>Run correlate to see how this project's findings connect.</p></div>
          ) : links.length === 0 ? (
            <div className="empty empty-quiet"><p>No links. Single findings stay single until facts connect them.</p></div>
          ) : (
            links.map(l => (
              <article key={l.id} className="pane-pad" aria-labelledby={`link-${l.id}`}>
                <h3 className="h3" id={`link-${l.id}`}>
                  {l.title}
                </h3>
                <p className="help">
                  <span className="mono dim">{l.kind_label}</span>
                  {' · '}
                  <span className="mono dim">{l.strength === 'strong' ? 'strong: matching facts' : 'possible: known pattern'}</span>
                  {' · '}
                  <span className="mono dim">{l.combined_severity}</span>
                </p>
                <p>{l.how}</p>
                {l.in_code.length > 0 && (
                  <p className="help">
                    In code: {l.in_code.map(c => c.location).join(', ')}
                  </p>
                )}
                {l.evidence.length > 0 && (
                  <ul className="list-tight">
                    {l.evidence.map((e, i) => <li key={i} className="help">{e}</li>)}
                  </ul>
                )}
                <p className="help">If unfixed: {l.if_unfixed}</p>
                <p className="help">Fix first: {l.fix_first}</p>
              </article>
            ))
          )}
        </div>
      </section>
    </div>
  )
}
