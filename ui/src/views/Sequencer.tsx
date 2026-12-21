import { useState } from 'react'
import { ChartBar } from '@phosphor-icons/react'
import * as api from '../lib/bridge'
import type { TokenAnalysis } from '../lib/types'

/* Sequencer: is a token unpredictable enough? Paste samples (one per line),
   get entropy per character and per position, and plain observations. */
export function Sequencer() {
  const [text, setText] = useState('')
  const [cls, setCls] = useState('session')
  const [res, setRes] = useState<TokenAnalysis | null>(null)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const samples = text.split(/\r?\n/).map(s => s.trim()).filter(Boolean)

  const run = async () => {
    setBusy(true); setError('')
    try { setRes(await api.sequencerAnalyze(samples, cls)) } catch (e) { setRes(null); setError(String(e).replace(/^Error:\s*/, '')) } finally { setBusy(false) }
  }
  const pct = res ? Math.round((res.shannon_entropy_bits_per_char / Math.max(res.ideal_entropy_bits_per_char, 0.0001)) * 100) : 0

  return (
    <div className="split split-even">
      <section className="pane" aria-label="Samples">
        <div className="pane-bar">
          <h1 className="pane-title">Sequencer</h1>
          <span className="pane-sub mono dim">{samples.length} sample{samples.length === 1 ? '' : 's'}</span>
          <span className="push-end btn-row">
            <select className="input input-sm" value={cls} onChange={e => setCls(e.target.value)} aria-label="Token type">
              <option value="session">Session token</option><option value="csrf">CSRF token</option><option value="password-reset">Password-reset token</option><option value="generic">Other</option>
            </select>
            <button type="button" className="btn btn-primary btn-sm" onClick={run} disabled={busy || samples.length === 0}><ChartBar size={14} aria-hidden="true" /> Analyze</button>
          </span>
        </div>
        <textarea className="editor mono" value={text} onChange={e => setText(e.target.value)} placeholder="Paste tokens, one per line. At least 8; 100 or more gives a real answer." spellCheck={false} aria-label="Token samples" />
      </section>
      <section className="pane" aria-label="Analysis">
        <div className="pane-bar"><h2 className="pane-title">Analysis</h2>{res && <span className="pane-sub mono dim">confidence {res.confidence}%</span>}</div>
        {error ? <div className="inline-error" role="alert"><strong>Not analysed.</strong> {error}</div> : !res ? <div className="empty empty-quiet"><p>Paste samples and analyse.</p></div> : (
          <div className="scroll pane-pad">
            <div className="seq-meter" role="img" aria-label={`${pct}% of the ideal entropy`}>
              <span className="seq-fill" style={{ width: `${Math.min(pct, 100)}%` }} />
            </div>
            <p className="lead">{res.shannon_entropy_bits_per_char.toFixed(2)} of {res.ideal_entropy_bits_per_char.toFixed(2)} bits per character ({pct}%), about {Math.round(res.total_entropy_bits)} bits per token.</p>
            <dl className="seq-facts">
              <div><dt>Samples</dt><dd className="mono">{res.sample_count} ({res.unique_count} unique)</dd></div>
              <div><dt>Length</dt><dd className="mono">{res.length.fixed ? res.length.min : `${res.length.min} to ${res.length.max}`}</dd></div>
              <div><dt>Alphabet</dt><dd className="mono">{res.alphabet_size} characters</dd></div>
            </dl>
            <h3 className="h3">Observations</h3>
            {res.observations.length ? (
              <ul className="seq-obs">{res.observations.map((o, i) => <li key={i} className={`obs-${o.severity.toLowerCase()}`}><span className="pill">{o.severity}</span> {o.detail}</li>)}</ul>
            ) : <p className="dim">Nothing stood out.</p>}
            {res.per_position.length > 0 && (
              <>
                <h3 className="h3">Entropy per position</h3>
                <div className="seq-bars" aria-label="Entropy per character position">
                  {res.per_position.map(p => (
                    <span key={p.position} title={`Position ${p.position + 1}: ${p.entropy_bits.toFixed(2)} of ${p.max_entropy_bits.toFixed(2)} bits`} style={{ height: `${Math.max(4, (p.entropy_bits / Math.max(p.max_entropy_bits, 0.0001)) * 100)}%` }} />
                  ))}
                </div>
              </>
            )}
            <p className="note">{res.methodology}</p>
          </div>
        )}
      </section>
    </div>
  )
}
