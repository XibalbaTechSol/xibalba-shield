import React, { useState } from 'react'
import {
  X,
  Settings,
  ShieldCheck,
  Cloud,
  WifiOff,
  Wifi,
  Download,
  RefreshCw,
  KeyRound,
  Copy,
  AlertTriangle,
} from 'lucide-react'

const MODES = ['enforce', 'observe', 'quarantine']

export function SettingsModal({ isOpen, onClose, bridge, overview, onRefresh, onOpenEnroll, onExportAudit }) {
  const [busy, setBusy] = useState('')
  const [note, setNote] = useState(null)
  const [armedQuarantine, setArmedQuarantine] = useState(false)

  if (!isOpen) return null

  const info = overview?.device_info
  const mode = overview?.protection?.mode || 'unknown'
  const airGapped = Boolean(overview?.posture?.privacy_boundary?.air_gapped)
  const ks = overview?.kill_switches || {}
  const tenant = info?.tenant_id || 'not enrolled'
  const gateway = info?.backend_url || 'not configured'

  const run = async (key, action, successText) => {
    if (busy) return
    setBusy(key)
    setNote(null)
    try {
      const res = await action()
      await onRefresh?.()
      const extra = res && typeof res === 'object' && 'synced' in res
        ? res.synced
          ? ` (${res.source === 'demo' ? 'demo simulation' : 'gateway acknowledged'})`
          : ' (local snapshot only; gateway not contacted)'
        : ''
      setNote({ kind: 'ok', text: successText + extra })
    } catch (e) {
      setNote({ kind: 'error', text: typeof e === 'string' ? e : e?.message || String(e) })
    } finally {
      setBusy('')
    }
  }

  const changeMode = (next) => {
    if (next === 'quarantine' && mode !== 'quarantine' && !armedQuarantine) {
      setArmedQuarantine(true)
      setNote({ kind: 'warn', text: 'Quarantine blocks this host. Press "Confirm Quarantine" to proceed.' })
      return
    }
    setArmedQuarantine(false)
    run('mode', () => bridge.setProtectionMode(next), `Protection mode set to ${next.toUpperCase()}.`)
  }

  const copyDid = async () => {
    if (!info?.agent_did) return
    try {
      await navigator.clipboard?.writeText(info.agent_did)
      setNote({ kind: 'ok', text: 'Endpoint DID copied to clipboard.' })
    } catch {
      setNote({ kind: 'error', text: 'Clipboard permission denied; select the DID text to copy it.' })
    }
  }

  return (
    <div className="modal-backdrop" role="presentation" onMouseDown={(e) => { if (e.target === e.currentTarget) onClose?.() }}>
      <div
        className="modal-frame settings-modal"
        role="dialog"
        aria-modal="true"
        aria-label="Local Shield settings"
      >
        <div className="modal-header">
          <div className="settings-title-row">
            <Settings size={18} className="text-cyan" />
            <h3>LOCAL SHIELD SETTINGS</h3>
          </div>
          <button type="button" className="icon-btn" onClick={onClose} aria-label="Close settings">
            <X size={16} />
          </button>
        </div>

        <div className="settings-body">
          {note && (
            <div className={`settings-note ${note.kind}`} role="status">
              {note.kind === 'warn' && <AlertTriangle size={13} />}
              <span>{note.text}</span>
            </div>
          )}

          <section className="settings-section" aria-labelledby="settings-protection">
            <h4 id="settings-protection"><ShieldCheck size={13} /> Protection</h4>
            <div className="settings-row">
              <div className="settings-row-label">
                <span>Enforcement mode</span>
                <span className="hint">Current: <strong className="mono">{String(mode).toUpperCase()}</strong></span>
              </div>
              <div className="protection-toggle" role="group" aria-label="Protection mode">
                {MODES.map((m) => (
                  <button
                    key={m}
                    type="button"
                    className={mode === m ? 'primary' : 'secondary'}
                    disabled={!bridge?.setProtectionMode || Boolean(busy)}
                    onClick={() => changeMode(m)}
                  >
                    {armedQuarantine && m === 'quarantine' ? 'Confirm Quarantine' : m.charAt(0).toUpperCase() + m.slice(1)}
                  </button>
                ))}
              </div>
            </div>
            {mode === 'quarantine' && (
              <p className="hint">This host is quarantined: new agent actions are blocked until a different mode is selected.</p>
            )}
          </section>

          <section className="settings-section" aria-labelledby="settings-containment">
            <h4 id="settings-containment">{airGapped ? <WifiOff size={13} /> : <Wifi size={13} />} Network &amp; containment</h4>
            <div className="settings-row">
              <div className="settings-row-label">
                <span>Air-gap (local-only)</span>
                <span className="hint">{airGapped ? 'No cloud egress permitted.' : 'A2A envelopes may leave this device.'}</span>
              </div>
              <button
                type="button"
                className={airGapped ? 'primary' : 'secondary'}
                disabled={!bridge?.setAirGapped || Boolean(busy)}
                onClick={() => run('airgap', () => bridge.setAirGapped(!airGapped), airGapped ? 'Air-gap disabled.' : 'Air-gap enabled: cloud egress blocked.')}
              >
                {airGapped ? 'Go Online' : 'Enable Air-Gap'}
              </button>
            </div>
            <div className="settings-row">
              <div className="settings-row-label">
                <span>Tier 3 autonomous release</span>
                <span className="hint">Kill switch for autonomous agent releases. Currently <strong>{ks.tier3_disabled ? 'disabled' : 'enabled'}</strong>.</span>
              </div>
              <button
                type="button"
                className={ks.tier3_disabled ? 'primary' : 'secondary'}
                disabled={!bridge?.setKillSwitch || Boolean(busy)}
                onClick={() => run('tier3', () => bridge.setKillSwitch({ tier3_disabled: !ks.tier3_disabled }), ks.tier3_disabled ? 'Tier 3 releases re-enabled.' : 'Tier 3 releases disabled.')}
              >
                {ks.tier3_disabled ? 'Re-enable' : 'Disable'}
              </button>
            </div>
            <div className="settings-row">
              <div className="settings-row-label">
                <span>Remote A2A commands</span>
                <span className="hint">Kill switch for inbound remote commands. Currently <strong>{ks.remote_commands_disabled ? 'disabled' : 'enabled'}</strong>.</span>
              </div>
              <button
                type="button"
                className={ks.remote_commands_disabled ? 'primary' : 'secondary'}
                disabled={!bridge?.setKillSwitch || Boolean(busy)}
                onClick={() => run('remote', () => bridge.setKillSwitch({ remote_commands_disabled: !ks.remote_commands_disabled }), ks.remote_commands_disabled ? 'Remote commands re-enabled.' : 'Remote commands disabled.')}
              >
                {ks.remote_commands_disabled ? 'Re-enable' : 'Disable'}
              </button>
            </div>
          </section>

          <section className="settings-section" aria-labelledby="settings-cloud">
            <h4 id="settings-cloud"><Cloud size={13} /> Cloud uplink</h4>
            <div className="settings-grid">
              <div className="settings-kv"><span className="hint">Tenant</span><span className="mono">{tenant}</span></div>
              <div className="settings-kv"><span className="hint">Gateway</span><span className="mono settings-break">{gateway}</span></div>
              <div className="settings-kv"><span className="hint">A2A transport</span><span className="mono">{overview?.status?.a2a?.configured ? 'configured' : 'not configured'}</span></div>
              <div className="settings-kv"><span className="hint">Outbox pending</span><span className="mono">{overview?.status?.a2a?.outbox_pending ?? overview?.a2a?.outbox_pending ?? 0}</span></div>
            </div>
            <div className="settings-actions">
              <button type="button" className="secondary" onClick={() => { onOpenEnroll?.(); onClose?.() }}>
                <KeyRound size={13} /> Enroll Tenant
              </button>
              <button
                type="button"
                className="secondary"
                disabled={!bridge?.syncCloudGateway || Boolean(busy)}
                onClick={() => run('sync', () => bridge.syncCloudGateway(), 'Cloud sync requested.')}
              >
                <RefreshCw size={13} className={busy === 'sync' ? 'spin' : ''} /> Sync Gateway
              </button>
              <button type="button" className="secondary" onClick={() => onExportAudit?.()}>
                <Download size={13} /> Export Audit
              </button>
            </div>
          </section>

          <section className="settings-section" aria-labelledby="settings-endpoint">
            <h4 id="settings-endpoint">Endpoint</h4>
            <div className="settings-grid">
              <div className="settings-kv"><span className="hint">Device</span><span className="mono settings-break">{info?.device_id || 'unconfigured'}</span></div>
              <div className="settings-kv"><span className="hint">Transport</span><span className="mono">{bridge?.transport || 'none'}</span></div>
              <div className="settings-kv"><span className="hint">Loopback port</span><span className="mono">{info?.network?.loopback_port ?? 'unknown'}</span></div>
              <div className="settings-kv"><span className="hint">Source</span><span className="mono">{info?.source || 'unknown'}</span></div>
            </div>
            <div className="settings-kv">
              <span className="hint">Endpoint DID</span>
              <span className="settings-did-row">
                <span className="mono settings-break">{info?.agent_did || 'did:integrity:local'}</span>
                <button type="button" className="secondary" onClick={copyDid} disabled={!info?.agent_did}>
                  <Copy size={12} /> Copy
                </button>
              </span>
            </div>
          </section>
        </div>

        <div className="modal-actions">
          <button type="button" className="secondary" onClick={onClose}>Close</button>
        </div>
      </div>
    </div>
  )
}
