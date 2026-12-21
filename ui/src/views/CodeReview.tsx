/* Local source-code review: point Sentinel at a folder on this machine and
   read the problems a scanner can honestly find by *reading* code — secrets,
   dangerous calls, weak crypto, disabled protections, vulnerable dependency
   pins. Findings are Potential with the matched line as evidence; secrets are
   redacted in evidence. Static analysis knows its limits and says so. */
import { useState } from 'react'
import { MagnifyingGlass } from '@phosphor-icons/react'
import * as api from '../lib/bridge'
import type { CodeFindingView } from '../lib/types'
import { useToast } from '../components/Toast'

const SEVERITY_ORDER = ['High', 'Medium', 'Low', 'Info']

export function CodeReview() {
  const toast = useToast()
  const [path, setPath] = useState('')
  const [findings, setFindings] = useState<CodeFindingView[] | null>(null)
  const [skipped, setSkipped] = useState(0)
  const [scanning, setScanning] = useState(false)
  const [error, setError] = useState('')

  const scan = async () => {
    if (scanning || !path.trim()) return
    setScanning(true)
    setError('')
    try {
      const res = await api.codeReview(path.trim())
      setFindings(res.findings)
      setSkipped(res.skipped)
      toast(`${res.findings.length} finding${res.findings.length === 1 ? '' : 's'}`)
    } catch (e) {
      setError(String(e).replace(/^Error:\s*/, ''))
    } finally {
      setScanning(false)
    }
  }

  const grouped = SEVERITY_ORDER.map(sev => ({
    sev,
    items: (findings ?? []).filter(f => f.severity === sev),
  })).filter(g => g.items.length > 0)

  return (
    <div className="split split-scanner">
      <section className="pane pane-form" aria-labelledby="cr-h">
        <div className="pane-pad">
          <h1 className="h2" id="cr-h">Code review</h1>
          <p className="note">
            Static analysis of a local checkout: secrets, dynamic execution, SQL built by strings,
            weak crypto, disabled protections, dependency advisories. Findings are Potential — the
            matched line is the evidence, and the tester decides.
          </p>
          <p className="help">
            Honest scope: this is pattern analysis, not dataflow. Full dependency coverage comes
            from the CI pipeline (npm audit / cargo audit / Trivy).
          </p>

          <div className="field">
            <label htmlFor="cr-path">Folder or file on this machine</label>
            <input
              id="cr-path"
              className="mono"
              value={path}
              onChange={e => setPath(e.target.value)}
              placeholder="D:\\projects\\the-app"
              spellCheck={false}
            />
          </div>
          <button type="button" className="btn btn-primary" disabled={scanning || !path.trim()} onClick={scan}>
            <MagnifyingGlass size={14} aria-hidden="true" /> {scanning ? 'Reviewing' : 'Review code'}
          </button>
          {error && <p className="help help-bad" role="alert">{error}</p>}
          {findings !== null && (
            <p className="help">
              {findings.length} finding{findings.length === 1 ? '' : 's'}
              {skipped > 0 && ` — ${skipped} file${skipped === 1 ? '' : 's'} skipped (binary or oversized)`}
            </p>
          )}
        </div>
      </section>

      <section className="pane" aria-label="Code review findings">
        <div className="pane-bar">
          <h2 className="pane-title">{findings === null ? 'Findings' : `${findings.length} findings`}</h2>
        </div>
        <div className="scroll">
          {findings === null ? (
            <p className="note pad">Point the reviewer at a folder and scan.</p>
          ) : findings.length === 0 ? (
            <p className="note pad">Nothing flagged. The pattern rules found nothing — that is a valid result, not a guarantee.</p>
          ) : (
            grouped.map(g => (
              <div key={g.sev}>
                <h3 className="h3 pad">{g.sev} — {g.items.length}</h3>
                <ul className="cr-list">
                  {g.items.map((f, i) => (
                    <li key={i} className="cr-row">
                      <span className="cr-file mono">{f.file}:{f.line}</span>
                      <span className="cr-title">{f.title}</span>
                      <span className="mono dim">{f.rule_id} · {f.confidence}</span>
                      <span className="mono dim cr-ev">{f.evidence}</span>
                      <span className="note">{f.recommendation}</span>
                    </li>
                  ))}
                </ul>
              </div>
            ))
          )}
        </div>
      </section>
    </div>
  )
}
