import { useEffect, useState } from 'react'
import * as api from '../lib/bridge'
import { useApp } from '../state'
import { Tabs } from '../components/Tabs'
import type { MatchReplaceRule } from '../lib/types'

export function Settings({ theme, setTheme }: { theme: 'dark' | 'light'; setTheme: (t: 'dark' | 'light') => void }) {
  const app = useApp()
  const [tor, setTor] = useState(app.proxy?.tor_enabled ?? false)
  const [addr, setAddr] = useState(app.proxy?.tor_addr ?? '127.0.0.1:9050')
  const [up, setUp] = useState(app.proxy?.upstream_url ?? '')
  const [upBusy, setUpBusy] = useState(false)
  const [upSaved, setUpSaved] = useState(false)
  const [upError, setUpError] = useState('')
  const [caPath, setCaPath] = useState('')
  const [caError, setCaError] = useState('')
  const [caCopied, setCaCopied] = useState(false)
  const [busy, setBusy] = useState(false)
  const [saved, setSaved] = useState(false)
  const [error, setError] = useState('')

  useEffect(() => {
    if (app.proxy) { setTor(app.proxy.tor_enabled); setAddr(app.proxy.tor_addr); setUp(app.proxy.upstream_url ?? '') }
  }, [app.proxy])

  // The address only matters when routing is on.
  const addrOk = !tor || /^[\w.-]+:\d{2,5}$/.test(addr.trim())
  const dirty = !!app.proxy && (tor !== app.proxy.tor_enabled || addr.trim() !== app.proxy.tor_addr)

  const showCa = async () => {
    setCaError('')
    try { setCaPath((await api.caInfo()).path) } catch (e) { setCaError(String(e).replace(/^Error:[ ]*/, '')) }
  }
  const copyCa = async () => {
    try { await navigator.clipboard.writeText(caPath); setCaCopied(true); setTimeout(() => setCaCopied(false), 1800) } catch { /* path stays visible to copy by hand */ }
  }
  const upDirty = !!app.proxy && up.trim() !== (app.proxy.upstream_url ?? '')
  const applyUp = async () => {
    setUpBusy(true)
    setUpError('')
    try {
      app.setProxy(await api.setUpstreamProxy(up.trim()))
      setUpSaved(true)
      setTimeout(() => setUpSaved(false), 2400)
    } catch (e) { setUpError(String(e).replace(/^Error:[ ]*/, '')) } finally { setUpBusy(false) }
  }

  const apply = async () => {
    if (!addrOk) return
    setBusy(true)
    setError('')
    try {
      app.setProxy(await api.setProxyMode(tor, addr.trim()))
      setSaved(true)
      setTimeout(() => setSaved(false), 2400)
    } catch (e) { setError(String(e).replace(/^Error:[ ]*/, '')) } finally { setBusy(false) }
  }

  return (
    <div className="settings">
      <h1 className="h1">Settings</h1>

      <section className="set-group" aria-labelledby="set-proxy">
        <h2 className="h3" id="set-proxy">Proxy</h2>
        <div className="set-row">
          <div>
            <div className="set-title">Listening address</div>
            <p className="note">Point the browser at this address. The port is fixed in this build.</p>
          </div>
          <code className="mono set-value">127.0.0.1:{app.proxy?.port ?? 8080}</code>
        </div>
        <div className="set-row">
          <div>
            <label className="set-title" htmlFor="set-tor">Route outbound traffic through SOCKS5</label>
            <p className="note">Proxy, Repeater, Scanner and crawler all use it. DNS resolves through the SOCKS server too (socks5h). TLS verification is relaxed while it is on.</p>
          </div>
          <label className="switch">
            <input id="set-tor" type="checkbox" role="switch" checked={tor} onChange={e => setTor(e.target.checked)} />
            <span className="switch-track" aria-hidden="true"><span className="switch-thumb" /></span>
          </label>
        </div>
        <div className="set-row">
          <div className="field grow">
            <label htmlFor="set-addr">SOCKS5 address</label>
            <input
              id="set-addr"
              className="mono"
              value={addr}
              onChange={e => setAddr(e.target.value)}
              aria-invalid={!addrOk}
              aria-describedby="set-addr-help"
              spellCheck={false}
            />
            <p id="set-addr-help" className={'help' + (addrOk ? '' : ' help-bad')}>
              {addrOk ? 'Tor listens on 127.0.0.1:9050 by default. Sentinel does not start Tor for you.' : 'Use host:port, for example 127.0.0.1:9050.'}
            </p>
          </div>
        </div>
        <div className="set-actions">
          <button type="button" className="btn btn-primary" onClick={apply} disabled={!dirty || !addrOk || busy}>
            {busy ? 'Restarting proxy' : saved ? 'Applied' : 'Apply and restart proxy'}
          </button>
          {dirty && <span className="note">Restarting drops open connections through the proxy.</span>}
        </div>
        {error && <p className="inline-error inline-error-flush" role="alert"><strong>Proxy not restarted.</strong> {error} The previous settings are still active.</p>}
        <div className="set-row">
          <div className="field grow">
            <label htmlFor="set-upstream">Upstream proxy for Scanner, Repeater and crawler</label>
            <input
              id="set-upstream"
              className="mono"
              value={up}
              onChange={e => setUp(e.target.value)}
              placeholder="http://127.0.0.1:8081 (empty = direct)"
              spellCheck={false}
            />
            <p className="help">Use this for a corporate proxy or to chain another tool. Accepts http://, https://, socks5:// and socks5h://. Ignored while SOCKS5 routing above is on. The listening proxy on port {app.proxy?.port ?? 8080} is not affected.</p>
          </div>
        </div>
        <div className="set-actions">
          <button type="button" className="btn btn-primary" onClick={applyUp} disabled={!upDirty || upBusy}>
            {upBusy ? 'Applying' : upSaved ? 'Applied' : up.trim() ? 'Apply upstream proxy' : 'Use direct connection'}
          </button>
        </div>
        {upError && <p className="inline-error inline-error-flush" role="alert"><strong>Not applied.</strong> {upError}</p>}
        <div className="set-row">
          <div>
            <div className="set-title">HTTPS certificate</div>
            <p className="note">Install this CA in your browser once so Sentinel can read HTTPS without warnings. The same certificate is used every run. Its private key stays on this computer.</p>
            {caPath && (
              <>
                <code className="mono set-value">{caPath}</code>
                <p className="help">Brave, Chrome and Edge: Settings, then Privacy and security, Security, Manage certificates, Trusted Root Certification Authorities, Import. Or run <code className="mono">certutil -user -addstore Root "{caPath}"</code> and restart the browser.</p>
              </>
            )}
          </div>
          <div className="set-actions">
            {caPath && <button type="button" className="btn" onClick={copyCa}>{caCopied ? 'Copied' : 'Copy path'}</button>}
            <button type="button" className="btn btn-primary" onClick={showCa}>{caPath ? 'Refresh' : 'Show certificate'}</button>
          </div>
        </div>
        {caError && <p className="inline-error inline-error-flush" role="alert">{caError}</p>}
      </section>

      <MatchReplaceSettings />

      <section className="set-group" aria-labelledby="set-look">
        <h2 className="h3" id="set-look">Appearance</h2>
        <div className="set-row">
          <div>
            <div className="set-title">Theme</div>
            <p className="note">Dark is tuned for long sessions. Light is tuned for daylight and screen sharing.</p>
          </div>
          <Tabs label="Theme" value={theme} onChange={setTheme} options={[{ id: 'dark', label: 'Dark' }, { id: 'light', label: 'Light' }]} />
        </div>
      </section>
    </div>
  )
}

/* Match-and-replace rules rewrite each request as it passes through the proxy:
   add a header, rewrite a path, spoof a user agent. A rewrite that would change
   how the body is framed is dropped, so traffic never desyncs. */
function MatchReplaceSettings() {
  const [rules, setRules] = useState<MatchReplaceRule[]>([])
  const [loaded, setLoaded] = useState(false)
  useEffect(() => { api.matchReplaceGet().then(r => { setRules(r); setLoaded(true) }).catch(() => setLoaded(true)) }, [])
  const save = (next: MatchReplaceRule[]) => { setRules(next); api.matchReplaceSet(next).catch(() => {}) }
  const update = (i: number, patch: Partial<MatchReplaceRule>) => save(rules.map((r, j) => j === i ? { ...r, ...patch } : r))
  const add = () => save([...rules, { id: crypto.randomUUID(), enabled: true, name: 'New rule', match_text: '', replace_with: '', is_regex: false }])
  const remove = (i: number) => save(rules.filter((_, j) => j !== i))

  return (
    <section className="set-group" aria-labelledby="set-mr">
      <h2 className="h3" id="set-mr">Match &amp; replace</h2>
      <p className="note">Applied to every request head through the proxy. A rule that changes Content-Length or Transfer-Encoding is dropped so traffic never desyncs.</p>
      {loaded && rules.length === 0 && <p className="dim mr-empty">No rules. Add one to rewrite requests as they pass through.</p>}
      <div className="mr-list">
        {rules.map((r, i) => (
          <div key={r.id} className="mr-rule">
            <label className="check"><input type="checkbox" checked={r.enabled} onChange={e => update(i, { enabled: e.target.checked })} /></label>
            <input className="input" value={r.name} onChange={e => update(i, { name: e.target.value })} placeholder="Name" aria-label="Rule name" />
            <input className="input mono" value={r.match_text} onChange={e => update(i, { match_text: e.target.value })} placeholder={r.is_regex ? 'regex' : 'match text'} aria-label="Match" />
            <input className="input mono" value={r.replace_with} onChange={e => update(i, { replace_with: e.target.value })} placeholder="replace with" aria-label="Replace" />
            <label className="check" title="Treat match as a regular expression"><input type="checkbox" checked={r.is_regex} onChange={e => update(i, { is_regex: e.target.checked })} /> regex</label>
            <button type="button" className="btn btn-ghost btn-sm" onClick={() => remove(i)} aria-label="Delete rule">Remove</button>
          </div>
        ))}
      </div>
      <button type="button" className="btn btn-ghost btn-sm mr-add" onClick={add}>Add rule</button>
    </section>
  )
}
