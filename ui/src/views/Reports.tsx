import { useMemo, useState } from 'react'
import { DownloadSimple, FilePdf } from '@phosphor-icons/react'
import { SEVERITY_ORDER, STATUS_ORDER } from '../lib/types'
import type { Assessment, AttackLink, UiFinding, VerificationStatus } from '../lib/types'
import { useLinks } from '../lib/useLinks'
import { slug } from '../lib/format'
import { useApp } from '../state'
import { StatusMark } from '../components/Marks'
import { Tabs } from '../components/Tabs'

type Format = 'pdf' | 'markdown' | 'json'

export function Reports() {
  const app = useApp()
  const [format, setFormat] = useState<Format>('pdf')
  const [include, setInclude] = useState<Record<VerificationStatus, boolean>>({
    Confirmed: true, Detected: false, 'Needs Manual Verification': false, Potential: false, Informational: false,
  })

  const picked = useMemo(() => app.findings
    // False positives never reach a report, whatever is ticked.
    .filter(f => include[f.status] && f.decision !== 'false-positive')
    .sort((a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity)), [app.findings, include])

  const key = app.findings.map(f => f.id + (f.decision ?? '')).join(',')
  const { links } = useLinks(app.selected?.id ?? null, key)
  // Only links whose two findings are both in the report.
  const pickedLinks = useMemo(() => {
    const ids = new Set(picked.map(f => f.id))
    return links.filter(l => ids.has(l.a) && ids.has(l.b))
  }, [links, picked])
  const text = app.selected
    ? format === 'markdown' ? toMarkdown(app.selected, picked) : format === 'json' ? toJson(app.selected, picked) : toHtml(app.selected, picked, pickedLinks)
    : ''

  /* PDF: the report is laid out as a print document and handed to the
     system print dialog, where "Save as PDF" writes the file. */
  const printPdf = () => {
    const frame = document.createElement('iframe')
    frame.setAttribute('aria-hidden', 'true')
    frame.style.cssText = 'position:fixed;right:0;bottom:0;width:0;height:0;border:0'
    document.body.appendChild(frame)
    const doc = frame.contentDocument
    if (!doc || !frame.contentWindow) { frame.remove(); return }
    doc.open(); doc.write(text); doc.close()
    frame.contentWindow.focus()
    setTimeout(() => {
      frame.contentWindow?.print()
      setTimeout(() => frame.remove(), 1000)
    }, 250)
  }

  const download = () => {
    if (!app.selected) return
    const blob = new Blob([text], { type: format === 'markdown' ? 'text/markdown' : 'application/json' })
    const a = document.createElement('a')
    a.href = URL.createObjectURL(blob)
    a.download = `${slug(app.selected.name)}-report.${format === 'markdown' ? 'md' : 'json'}`
    a.click()
    setTimeout(() => URL.revokeObjectURL(a.href), 1000)
  }

  if (!app.selected && app.findingsLoading) return null
  if (!app.selected) {
    return <div className="empty-page"><h1 className="h1">No project yet</h1><p className="lead">A report is built from one project's findings.</p><button type="button" className="btn btn-primary" onClick={app.openNewProject}>New project</button></div>
  }
  if (!app.findingsLoading && app.findings.length === 0) {
    return <div className="empty-page"><h1 className="h1">Nothing to report yet</h1><p className="lead">Reports contain proven findings. Test the target first.</p><button type="button" className="btn btn-primary" onClick={() => app.go('scanner')}>Start a scan</button></div>
  }

  return (
    <div className="split split-scanner">
      <section className="pane pane-form" aria-labelledby="rep-h">
        <div className="pane-pad">
          <h1 className="h2" id="rep-h">Report</h1>
          <p className="note">Only confirmed findings are included by default. False positives are always left out.</p>

          <div className="field">
            <span className="field-label">Format</span>
            <Tabs label="Report format" value={format} onChange={setFormat} options={[
              { id: 'pdf', label: 'PDF' },
              { id: 'markdown', label: 'Markdown' },
              { id: 'json', label: 'JSON' },
            ]} />
            <p className="help">{format === 'pdf' ? 'Opens the print dialog; choose Save as PDF. Attack chains between included findings are added.' : <>For CI, the command line writes JSON or SARIF: <code className="mono">sentinel scan --target URL --format sarif</code>.</>}</p>
          </div>

          <fieldset className="field">
            <legend>Include</legend>
            {STATUS_ORDER.map(s => {
              const n = app.findings.filter(f => f.status === s && f.decision !== 'false-positive').length
              return (
                <label key={s} className="check-row">
                  <input type="checkbox" checked={include[s]} onChange={e => setInclude({ ...include, [s]: e.target.checked })} />
                  <StatusMark status={s} label />
                  <span className="mono dim push-end">{n}</span>
                </label>
              )
            })}
          </fieldset>

          {format === 'pdf' ? (
            <button type="button" className="btn btn-primary" onClick={printPdf} disabled={picked.length === 0}>
              <FilePdf size={14} aria-hidden="true" /> Save {picked.length} finding{picked.length === 1 ? '' : 's'} as PDF
            </button>
          ) : (
            <button type="button" className="btn btn-primary" onClick={download} disabled={picked.length === 0}>
              <DownloadSimple size={14} aria-hidden="true" /> Export {picked.length} finding{picked.length === 1 ? '' : 's'}
            </button>
          )}
        </div>
      </section>
      <section className="pane" aria-label="Report preview">
        <div className="pane-bar"><h2 className="pane-title">Preview</h2><span className="mono dim pane-sub">{text.length.toLocaleString()} characters</span></div>
        <div className="scroll">{picked.length === 0
          ? <div className="empty empty-quiet"><p>No finding matches the statuses you picked. Include at least one status to see a preview.</p></div>
          : format === 'pdf'
            ? <iframe className="report-frame" title="PDF preview" srcDoc={text} sandbox="" />
            : <pre className="http report-preview">{text}</pre>}</div>
      </section>
    </div>
  )
}

function toMarkdown(a: Assessment, fs: UiFinding[]): string {
  const lines = [
    `# ${a.name}`,
    '',
    `Target: ${a.target}  `,
    `Environment: ${a.environment}  `,
    `Methodology: ${a.methodology}  `,
    `Generated: ${new Date().toISOString()}`,
    '',
    '## Summary',
    '',
    '| Severity | Status | Title |',
    '|---|---|---|',
    ...fs.map(f => `| ${f.severity} | ${f.status}${f.decision === 'accepted-risk' ? ' (risk accepted)' : ''} | ${f.title.replace(/\|/g, '\\|')} |`),
    '',
  ]
  for (const f of fs) {
    lines.push(`## ${f.title}`, '', `- Severity: ${f.severity}`, `- Verification status: ${f.status}`, `- Confidence: ${f.confidence}`)
    if (f.decision === 'accepted-risk') lines.push('- Decision: risk accepted by the tester')
    if (f.endpoint) lines.push(`- Endpoint: \`${f.endpoint}\``)
    if (f.parameter) lines.push(`- Parameter: \`${f.parameter}\``)
    lines.push('', f.description, '')
    if (f.gate) {
      lines.push('### Verification', '')
      f.gate.forEach((g, i) => lines.push(`${i + 1}. **${g.question}** ${g.answer} (${g.state === 'open' ? 'not established' : g.state})`))
      lines.push('')
    }
    if (f.reproduction) lines.push('### Reproduction', '', '```http', f.reproduction, '```', '')
    if (f.impact) lines.push('### Impact', '', f.impact, '')
    if (f.recommendation) lines.push('### Remediation', '', f.recommendation, '')
    if (f.references.length) lines.push('### References', '', ...f.references.map(r => `- ${r}`), '')
  }
  return lines.join('\n')
}

function toJson(a: Assessment, fs: UiFinding[]): string {
  return JSON.stringify({ project: { name: a.name, target: a.target, environment: a.environment, methodology: a.methodology }, generated_at: new Date().toISOString(), findings: fs }, null, 2)
}

const esc = (s: string) => s.replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]!))
const SEV_HEX: Record<string, string> = { Critical: '#C8253F', High: '#D2601E', Medium: '#A87D00', Low: '#2F6FC2', Informational: '#6B6880' }

/** A self-contained print document. No scripts, no remote assets. */
function toHtml(a: Assessment, fs: UiFinding[], links: AttackLink[]): string {
  const byId = new Map(fs.map(f => [f.id, f]))
  const counts = ['Critical', 'High', 'Medium', 'Low', 'Informational'].map(s => [s, fs.filter(f => f.severity === s).length] as const).filter(([, n]) => n)
  const finding = (f: UiFinding, i: number) => `
  <section class="finding">
    <p class="kicker"><span class="sev" style="--c:${SEV_HEX[f.severity] ?? '#6B6880'}">${esc(f.severity)}</span> · ${esc(f.status)}${f.decision === 'accepted-risk' ? ' · risk accepted' : ''}</p>
    <h2>${i + 1}. ${esc(f.title)}</h2>
    ${f.endpoint ? `<p class="mono">${esc(f.endpoint)}${f.parameter ? ` (${esc(f.parameter)})` : ''}</p>` : ''}
    <p>${esc(f.description)}</p>
    ${f.gate ? `<h3>Verification</h3><ol class="gate">${f.gate.map(g => `<li class="${g.state}"><b>${esc(g.question)}</b> ${esc(g.answer)} <i>${g.state === 'open' ? 'not established' : g.state}</i></li>`).join('')}</ol>` : ''}
    ${f.reproduction ? `<h3>Reproduction</h3><pre>${esc(f.reproduction)}</pre>` : ''}
    ${f.impact ? `<h3>Impact</h3><p>${esc(f.impact)}</p>` : ''}
    ${f.recommendation ? `<h3>Remediation</h3><p>${esc(f.recommendation)}</p>` : ''}
    ${f.references.length ? `<h3>References</h3><ul>${f.references.map(r => `<li>${esc(r)}</li>`).join('')}</ul>` : ''}
  </section>`
  const chain = (l: AttackLink) => `
  <section class="chain">
    <p class="kicker">${esc(l.kind_label)} · ${l.strength === 'strong' ? 'Strong' : 'Possible, not tested end to end'} · <span class="sev" style="--c:${SEV_HEX[l.combined_severity] ?? '#6B6880'}">${esc(l.combined_severity)} together</span></p>
    <h3>${esc(l.title)}</h3>
    <p>${esc(byId.get(l.a)?.title ?? '')} + ${esc(byId.get(l.b)?.title ?? '')}</p>
    <p>${esc(l.how)}</p>
    ${l.in_code.length ? `<p><b>In the code</b> (inferred from responses, not source): ${l.in_code.map(c => `<code>${esc(c.location)}</code>`).join(', ')}</p>` : ''}
    <p><b>If left unfixed:</b> ${esc(l.if_unfixed)}</p>
    <p><b>Fix first:</b> ${esc(l.fix_first)}</p>
  </section>`
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>${esc(a.name)} security report</title>
<style>
  @page { size: A4; margin: 18mm 16mm; }
  * { box-sizing: border-box; }
  body { font: 10.5pt/1.5 "IBM Plex Sans", "Segoe UI", system-ui, sans-serif; color: #1D1B26; margin: 0; }
  header { display: flex; align-items: center; gap: 10px; border-bottom: 1px solid #DDD9EA; padding-bottom: 10px; margin-bottom: 18px; }
  header b { font-size: 12pt; }
  h1 { font: 300 24pt/1.15 Sora, "IBM Plex Sans", sans-serif; margin: 0 0 6px; letter-spacing: -0.01em; }
  h2 { font-size: 13pt; margin: 4px 0 6px; }
  h3 { font-size: 10.5pt; margin: 12px 0 4px; }
  .meta { color: #5D5970; margin: 0 0 14px; }
  .mono, code, pre { font-family: "IBM Plex Mono", Consolas, monospace; font-size: 9pt; }
  pre { white-space: pre-wrap; word-break: break-all; background: #F5F3FA; border: 1px solid #E4E0EF; border-radius: 4px; padding: 8px; }
  table { width: 100%; border-collapse: collapse; margin: 6px 0 14px; }
  th, td { text-align: left; padding: 5px 6px; border-bottom: 1px solid #ECE9F4; vertical-align: top; }
  th { font-weight: 500; color: #5D5970; }
  .sev { color: var(--c); font-weight: 600; }
  .sev::before { content: ""; display: inline-block; width: 3px; height: 9pt; margin-right: 5px; background: var(--c); vertical-align: -1px; }
  .kicker { color: #5D5970; margin: 0; font-size: 9.5pt; }
  .finding, .chain { break-inside: avoid-page; border-top: 1px solid #ECE9F4; padding-top: 12px; margin-top: 14px; }
  .chain { border-left: 3px solid #8B5CF6; padding-left: 10px; border-top: 0; }
  .gate { padding-left: 18px; margin: 0; }
  .gate li { margin: 2px 0; }
  .gate i { color: #5D5970; font-style: normal; font-size: 9pt; }
  .gate li.open i { color: #A87D00; }
  .gate li.failed i { color: #C8253F; }
  footer { margin-top: 24px; color: #8A84A3; font-size: 8.5pt; }
  @media screen { body { padding: 28px 32px; max-width: 900px; } }
</style></head><body>
<header><svg width="22" height="22" viewBox="0 0 48 48" aria-hidden="true"><path d="M24 4A25.39 25.39 0 0 1 24 44A25.39 25.39 0 0 1 24 4Z" fill="none" stroke="#7A3CF0" stroke-width="3.4"/><circle cx="24" cy="24" r="4" fill="#1D1B26"/></svg><b>Sentinel</b></header>
<h1>${esc(a.name)}</h1>
<p class="meta">Target ${esc(a.target)} · ${esc(a.environment)} · ${esc(a.methodology)} · generated ${esc(new Date().toLocaleString())}</p>
<h2>Summary</h2>
<p>${fs.length} finding${fs.length === 1 ? '' : 's'}${counts.length ? ': ' + counts.map(([s, n]) => `${n} ${s.toLowerCase()}`).join(', ') : ''}.${links.length ? ` ${links.length} link${links.length === 1 ? '' : 's'} between them.` : ''}</p>
<table><thead><tr><th>#</th><th>Severity</th><th>Status</th><th>Finding</th></tr></thead><tbody>
${fs.map((f, i) => `<tr><td>${i + 1}</td><td><span class="sev" style="--c:${SEV_HEX[f.severity] ?? '#6B6880'}">${esc(f.severity)}</span></td><td>${esc(f.status)}</td><td>${esc(f.title)}</td></tr>`).join('')}
</tbody></table>
${links.length ? `<h2>Attack chains</h2>${links.map(chain).join('')}` : ''}
<h2>Findings</h2>
${fs.map(finding).join('')}
<footer>Statuses come from Sentinel's verification gate. "Not established" means the question was not answered by the engine or the tester.</footer>
</body></html>`
}
