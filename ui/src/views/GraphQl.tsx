/* GraphQL editor: send a document to an endpoint the tester names, run the
   standard introspection query, and read the schema it returns. Documents are
   validated locally before anything is sent. Only endpoints you are
   authorised to test. */
import { useEffect, useState } from 'react'
import { Play, MagnifyingGlass } from '@phosphor-icons/react'
import * as api from '../lib/bridge'
import type { GraphqlResponse } from '../lib/types'
import { useApp } from '../state'

const SAMPLE = `query {\n  viewer {\n    id\n    login\n  }\n}`

export function GraphQl() {
  const app = useApp()
  const [url, setUrl] = useState('')
  const [cookie, setCookie] = useState('')
  const [query, setQuery] = useState(SAMPLE)
  const [variables, setVariables] = useState('')
  const [operation, setOperation] = useState('')
  const [response, setResponse] = useState<GraphqlResponse | null>(null)
  const [error, setError] = useState('')
  const [note, setNote] = useState('')
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    if (!url && app.selected?.target) {
      try { setUrl(`${app.selected.target.replace(/\/$/, '')}/graphql`) } catch { /* the tester types it */ }
    }
  }, [app.selected, url])

  const parseVars = (): { value: unknown | null; error: string } => {
    const text = variables.trim()
    if (!text) return { value: null, error: '' }
    try {
      return { value: JSON.parse(text), error: '' }
    } catch (e) {
      return { value: null, error: `Variables must be JSON: ${String(e).replace(/^.*?:\s*/, '')}` }
    }
  }

  const send = async () => {
    if (busy) return
    const vars = parseVars()
    if (vars.error) { setError(vars.error); return }
    setBusy(true)
    setError('')
    setNote('')
    try {
      const res = await api.graphqlSend({
        url: url.trim(),
        query,
        variables: vars.value,
        operation: operation.trim() || null,
        cookie: cookie.trim() || null,
      })
      setResponse(res)
      setNote(res.is_graphql ? 'Response looks like GraphQL.' : 'Response does not look like GraphQL — check the endpoint.')
    } catch (e) {
      setError(String(e).replace(/^Error:\s*/, ''))
    } finally {
      setBusy(false)
    }
  }

  const introspect = async () => {
    if (busy) return
    setBusy(true)
    setError('')
    setNote('')
    try {
      const res = await api.graphqlIntrospect(url.trim(), cookie.trim() || null)
      setResponse(res)
      if (res.schema) {
        setNote(`Introspection succeeded: ${res.schema.queries.length} queries, ${res.schema.mutations.length} mutations.`)
      } else {
        setNote('Introspection returned nothing usable — it may be disabled (that is a good sign).')
      }
    } catch (e) {
      setError(String(e).replace(/^Error:\s*/, ''))
    } finally {
      setBusy(false)
    }
  }

  const schema = response?.schema

  return (
    <div className="split split-scanner">
      <section className="pane pane-form" aria-labelledby="gql-h">
        <div className="pane-pad">
          <h1 className="h2" id="gql-h">GraphQL</h1>
          <p className="note">Send a document to an endpoint, or introspect its schema. The document is validated on this machine before it is sent.</p>

          <div className="field">
            <label htmlFor="gql-url">Endpoint</label>
            <input id="gql-url" className="mono" value={url} onChange={e => setUrl(e.target.value)} placeholder="https://app.test/graphql" spellCheck={false} />
            <p className="help">{api.graphqlCheck(url) ? 'The path matches a common GraphQL endpoint name.' : 'Not a common GraphQL path — that is fine if the endpoint is custom.'}</p>
          </div>
          <div className="field">
            <label htmlFor="gql-cookie">Cookie (optional)</label>
            <input id="gql-cookie" className="mono" value={cookie} onChange={e => setCookie(e.target.value)} placeholder="sid=…" spellCheck={false} autoComplete="off" />
          </div>
          <div className="field">
            <label htmlFor="gql-query">Document</label>
            <textarea id="gql-query" className="editor mono gql-query" value={query} onChange={e => setQuery(e.target.value)} spellCheck={false} />
          </div>
          <div className="field">
            <label htmlFor="gql-vars">Variables (JSON, optional)</label>
            <textarea id="gql-vars" className="editor mono" value={variables} onChange={e => setVariables(e.target.value)} placeholder='{"id": 1}' spellCheck={false} />
          </div>
          <div className="field">
            <label htmlFor="gql-op">Operation name (optional)</label>
            <input id="gql-op" className="mono" value={operation} onChange={e => setOperation(e.target.value)} spellCheck={false} />
          </div>
          <div className="num-row">
            <button type="button" className="btn btn-primary" disabled={busy || !url.trim() || !query.trim()} onClick={send}>
              <Play size={14} aria-hidden="true" /> {busy ? 'Sending' : 'Send'}
            </button>
            <button type="button" className="btn btn-ghost" disabled={busy || !url.trim()} onClick={introspect}>
              <MagnifyingGlass size={14} aria-hidden="true" /> Introspect
            </button>
          </div>
          {note && <p className="help">{note}</p>}
          {error && <p className="help help-bad" role="alert">{error}</p>}
        </div>
      </section>

      <section className="pane" aria-label="GraphQL response and schema">
        <div className="pane-bar">
          <h2 className="pane-title">{response ? `HTTP ${response.status} — ${response.duration_ms} ms` : 'Response'}</h2>
        </div>
        <div className="scroll">
          {response ? (
            <>
              <pre className="mono gql-body">{response.body || '(empty body)'}</pre>
              {schema && (
                <>
                  <h3 className="h3 pad">Schema</h3>
                  <div className="pad gql-schema">
                    <p className="field-label">Queries</p>
                    <ul className="gql-fields">
                      {schema.queries.map(f => <li key={f.name}><span className="mono">{f.name}</span><span className="dim mono"> → {f.returnType}</span></li>)}
                    </ul>
                    <p className="field-label">Mutations</p>
                    <ul className="gql-fields">
                      {schema.mutations.map(f => <li key={f.name}><span className="mono">{f.name}</span><span className="dim mono"> → {f.returnType}</span></li>)}
                    </ul>
                  </div>
                </>
              )}
            </>
          ) : (
            <p className="note pad">Send a document or introspect. Responses appear here with the schema when introspection succeeds.</p>
          )}
        </div>
      </section>
    </div>
  )
}
