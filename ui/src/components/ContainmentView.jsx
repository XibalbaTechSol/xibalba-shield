import { useEffect, useMemo, useState } from 'react'
import { Activity, LockKeyhole, Save, ShieldAlert, X } from 'lucide-react'
import { OutcomeTable } from './OutcomeTable'

const ACTIONS = [
  ['freeze_process', 'Freeze process', 'Pause a policy-matched process with SIGSTOP.', true],
  ['freeze_cgroup', 'Freeze cgroup', 'Pause a workload boundary after cgroup runtime proof.', true],
  ['kill_process', 'Kill process', 'Terminate only after an explicit destructive-action gate.', true],
  ['block_flow', 'Block network flow', 'Install a scoped network block after kernel runtime proof.', true],
]

export function ContainmentView({ outcomes, api, data }) {
  const [mode, setMode] = useState('approval')
  const [cooldown, setCooldown] = useState('60')
  const [message, setMessage] = useState('')
  const live = useMemo(() => (data.exporter || []).find((row) => row.status?.responders)?.status || {}, [data.exporter])
  const responderArray = Array.isArray(live.responders) ? live.responders : (Array.isArray(data.responders) ? data.responders : null)
  const capabilities = responderArray
    ? Object.fromEntries(responderArray.map((r) => [r.key, r.state === 'Ready' || r.reported === true]))
    : (live.responders?.capabilities || {})
  const readiness = live.responders?.readiness || {}

  useEffect(() => {
    let cancelled = false
    api.settings().then(({ settings = {} }) => {
      if (cancelled) return
      if (settings.containmentMode) setMode(settings.containmentMode)
      if (settings.containmentCooldown) setCooldown(String(settings.containmentCooldown))
    }).catch(() => {})
    return () => { cancelled = true }
  }, [api])

  const save = async (event) => {
    event.preventDefault()
    setMessage('Saving containment controls…')
    try {
      const current = await api.settings()
      const result = await api.createSettingsChangeRequest('containment', { ...(current.settings || {}), containmentMode: mode, containmentCooldown: Number(cooldown) })
      setMessage(`Approval requested (${result.request_id}).`)
    } catch (error) { setMessage(error instanceof Error ? error.message : String(error)) }
  }

  return <div className="containment-view">
    <section className="resource"><header><p className="eyebrow">RESPONSE CONTROL</p><h2>Containment</h2><span>Configure the approval boundary and inspect every recorded enforcement outcome.</span><small className="evidence-label">Destructive responders cannot be enabled from the UI without runtime proof.</small></header></section>
    <form className="settings-card" onSubmit={save}>
      <div className="settings-card-header"><div className="settings-card-title"><ShieldAlert size={18} /><h3>Containment policy</h3></div><span className="live-status-pill"><LockKeyhole size={13} /> Guarded</span></div>
      <div className="settings-fields-grid"><div className="field-group"><label htmlFor="containment-mode">Response mode</label><select id="containment-mode" value={mode} onChange={(event) => setMode(event.target.value)}><option value="approval">Human approval for proposals</option><option value="autonomous">Autonomous policy-approved freeze</option><option value="audit">Audit only</option></select></div><div className="field-group"><label htmlFor="containment-cooldown">Cooldown between actions</label><select id="containment-cooldown" value={cooldown} onChange={(event) => setCooldown(event.target.value)}><option value="30">30 seconds</option><option value="60">60 seconds</option><option value="300">5 minutes</option></select></div></div>
      <div className="settings-actions-footer"><button type="submit" className="primary-btn"><Save size={14} /> Save containment policy</button>{message && <span className="form-message" aria-live="polite">{message}</span>}</div>
    </form>
    <section className="settings-card"><div className="settings-card-header"><div className="settings-card-title"><Activity size={18} /><h3>Responder readiness</h3></div><span className="live-status-pill">Live agent report</span></div><div className="responder-grid">{ACTIONS.map(([key, label, description, fallback]) => { const enabled = capabilities[key] ?? fallback; const missing = readiness.missing?.[key] || []; return <article className={`responder-card ${enabled ? 'enabled' : 'disabled'}`} key={key}><div className="responder-card-top"><span className={`responder-status ${enabled ? 'ready' : 'locked'}`}>{enabled ? <><X size={13} /> Ready</> : <><LockKeyhole size={13} /> Proof required</>}</span></div><h4>{label}</h4><p>{description}</p>{!enabled && missing.length > 0 && <small className="responder-missing" title={missing.join(', ')}>{missing.length} missing proof{missing.length === 1 ? '' : 's'} · {missing.slice(0, 2).map((item) => item.replaceAll('_', ' ')).join(' · ')}</small>}</article> })}</div></section>
    <OutcomeTable outcomes={outcomes} />
  </div>
}
