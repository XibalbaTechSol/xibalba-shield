import { useCallback, useEffect, useState } from 'react'

// Local-cockpit panels merged into the unified shell's views. These are the
// surfaces the inline cockpit HTML and the Tauri device-app served from
// /local/*; in the unified UI they live under the matching cloud nav ids
// (overview/agents/network/response/graph/settings) in local context.
// Actions are capability-gated by the parent: `canAct` is only true when
// the loopback server bootstrapped this page with its bearer token.
function Card({ title, badge, children }) {
  return (
    <section className="local-card">
      <header className="local-card-head">
        <h3>{title}</h3>
        {badge != null && badge !== '' && <span className="local-badge">{badge}</span>}
      </header>
      {children}
    </section>
  )
}

function Row({ label, children }) {
  return (
    <div className="local-row">
      <span>{label}</span>
      <span className="local-row-value">{children}</span>
    </div>
  )
}

export function LocalPanels({ section, api, canAct, cloudUrl }) {
  const [overview, setOverview] = useState(null)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [confirmPid, setConfirmPid] = useState(null)
  const [enrollToken, setEnrollToken] = useState('')
  const [syncResult, setSyncResult] = useState(null)

  const refresh = useCallback(async () => {
    if (!api) return
    try {
      setOverview(await api.overview())
      setError('')
    } catch (err) {
      setError(err?.message || String(err))
    }
  }, [api])

  useEffect(() => {
    if (!api) return undefined
    refresh()
    const timer = window.setInterval(refresh, 5000)
    return () => window.clearInterval(timer)
  }, [api, refresh])

  const act = async (fn, successText) => {
    setNotice('')
    setError('')
    try {
      const result = await fn()
      setNotice(successText || 'Done.')
      await refresh()
      return result
    } catch (err) {
      setError(err?.message || String(err))
      return null
    }
  }

  if (!api) {
    return (
      <div className="local-panels">
        <Card title="This device is not reachable from here" badge="UNAVAILABLE">
          <p className="local-note">
            No local cockpit bootstrapped this page, so live device panels cannot load.
            Open the loopback cockpit at <a href="http://127.0.0.1:8788/">127.0.0.1:8788</a> on this machine.
          </p>
        </Card>
      </div>
    )
  }

  const btn = (label, onClick, danger = false) => (
    <button
      type="button"
      className={danger ? 'local-btn danger' : 'local-btn'}
      disabled={!canAct}
      onClick={onClick}
    >
      {label}
    </button>
  )

  const status = overview?.status || {}
  const resources = overview?.resources?.current || {}
  const buckets = overview?.resources?.buckets || []
  const posture = overview?.posture || {}
  const privacy = posture.privacy_boundary || {}
  const vault = overview?.vault || {}
  const ks = overview?.kill_switches || {}

  const overviewPanel = (
    <>
      <Card title="Host resources" badge={overview ? `${buckets.length} buckets observed` : ''}>
        <Row label="CPU">{resources.cpu_pct != null ? `${resources.cpu_pct}% · ${resources.cpu_cores ?? '—'} cores` : 'Unavailable'}</Row>
        <Row label="Memory">{resources.ram_total_gb ? `${resources.ram_pct}% · ${resources.ram_used_gb} / ${resources.ram_total_gb} GB` : 'Unavailable'}</Row>
        <Row label="Load 1m / 5m / 15m">{resources.load_1m != null ? `${resources.load_1m} / ${resources.load_5m} / ${resources.load_15m}` : 'Unavailable'}</Row>
        <Row label="Network RX/TX">{resources.net_rx_kbps != null ? `${resources.net_rx_kbps} / ${resources.net_tx_kbps} KB/s` : 'Unavailable'}</Row>
        <Row label="Disk read/write">{resources.disk_read_kbps != null ? `${resources.disk_read_kbps} / ${resources.disk_write_kbps} KB/s` : 'Unavailable'}</Row>
        <Row label="TCP established/listen/wait">{resources.tcp_established != null ? `${resources.tcp_established} / ${resources.tcp_listen} / ${resources.tcp_time_wait}` : 'Unavailable'}</Row>
        <Row label="CPU/GPU temp (°C)">{resources.cpu_temp_c != null ? `${resources.cpu_temp_c} / ${resources.gpu_temp_c ?? '—'}` : 'Unavailable'}</Row>
        <Row label="Activity totals (allowed/blocked/redactions)">
          {overview ? `${overview.activitySeries?.totals?.allowed ?? 0} / ${overview.activitySeries?.totals?.blocked ?? 0} / ${overview.activitySeries?.totals?.redactions ?? 0}` : '—'}
        </Row>
      </Card>
      <Card title="Hardware posture & privacy boundary" badge={privacy.air_gapped ? 'AIR-GAPPED' : 'CONNECTED'}>
        <Row label="Enforcement mode">{String(overview?.protection?.mode || 'unknown').toUpperCase()}</Row>
        <Row label="Device quarantined">{overview?.protection?.device_quarantined ? 'Yes' : 'No'}</Row>
        <Row label="Self-integrity (reported)">{Object.entries(posture.self_integrity || {}).filter(([k]) => k !== 'source').map(([k, v]) => `${k}: ${v}`).join(' · ') || 'unavailable'}</Row>
        <Row label="Stays local">{(privacy.stays_local || []).join(' · ') || '—'}</Row>
        <Row label="Synced to cloud">{(privacy.synced_to_cloud || []).join(' · ') || 'nothing declared'}</Row>
      </Card>
    </>
  )

  const agentsPanel = (
    <>
      <Card title="Agents on this device" badge={overview ? `${overview.agents.length} detected` : ''}>
        {!overview || overview.agents.length === 0 ? <p className="local-note">No agents registered on this host.</p> : (
          <table className="local-table">
            <thead><tr><th>Agent</th><th>PID</th><th>Status</th><th>Egress profile</th><th>Action</th></tr></thead>
            <tbody>
              {overview.agents.map((a) => (
                <tr key={a.agent_id}>
                  <td>{a.name || a.handle || a.agent_id}<small>{a.agent_id}</small></td>
                  <td>{a.pid || '—'}</td>
                  <td>{a.status || '—'}</td>
                  <td>
                    <select
                      aria-label={`Egress profile for ${a.agent_id}`}
                      disabled={!canAct}
                      value={a.egress_profile || 'llm_apis_only'}
                      onChange={(e) => act(() => api.setAgentEgressProfile(a.agent_id, e.target.value), 'Egress profile updated.')}
                    >
                      <option value="llm_apis_only">llm_apis_only</option>
                      <option value="air_gapped">air_gapped</option>
                      <option value="standard">standard</option>
                    </select>
                  </td>
                  <td>
                    {a.status === 'quarantined'
                      ? btn('Release', () => act(() => api.releaseAgentQuarantine(a.agent_id), 'Quarantine released.'))
                      : btn('Quarantine', () => act(() => api.quarantineAgent(a.agent_id), 'Agent quarantined.'), true)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>
      <Card title="Malicious tasks" badge={overview ? `${overview.malicious_tasks.length}` : ''}>
        {!overview || overview.malicious_tasks.length === 0 ? <p className="local-note">None recorded.</p> : (
          <table className="local-table">
            <thead><tr><th>Task</th><th>Agent</th><th>Severity</th><th>Action taken</th></tr></thead>
            <tbody>
              {overview.malicious_tasks.map((t) => (
                <tr key={t.task_id}><td>{t.tool_name}<small>{t.task_id}</small></td><td>{t.agent_id}</td><td>{t.severity}</td><td>{t.action_taken} — {t.reason}</td></tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>
      <Card title="Sentry vault — protected paths" badge={`${(vault.protected_paths || []).length} paths · ${vault.total_redactions ?? 0} redactions`}>
        {(vault.protected_paths || []).length === 0 ? <p className="local-note">No protected paths reported (enforcement not verified from this catalog).</p> : (
          <table className="local-table">
            <thead><tr><th>Path</th><th>Label</th><th>State</th></tr></thead>
            <tbody>
              {(vault.protected_paths || []).map((p) => (
                <tr key={p.path}>
                  <td>{p.path}</td><td>{p.label}</td>
                  <td>{btn(p.locked ? 'Locked' : 'Unlocked', () => act(() => api.toggleVaultPath(p.path, !p.locked), 'Vault path updated.'))}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>
    </>
  )

  const networkPanel = (
    <>
      <Card title="Listening ports on this device" badge={overview ? `${overview.ports.listening_count ?? 0} · ${overview.ports.exposed_count ?? 0} exposed` : ''}>
        {!overview || (overview.ports.ports || []).length === 0 ? <p className="local-note">No listening ports reported.</p> : (
          <table className="local-table">
            <thead><tr><th>Port</th><th>Bind</th><th>Exposure</th><th>Process</th><th>Suspicious</th></tr></thead>
            <tbody>
              {overview.ports.ports.map((p) => (
                <tr key={`${p.protocol}-${p.bind_address}-${p.port}`}><td>{p.port}/{String(p.protocol || 'TCP').toLowerCase()}</td><td>{p.bind_address}</td><td>{p.exposure}</td><td>{p.process_name} ({p.pid})</td><td>{p.suspicious ? 'yes' : 'no'}</td></tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>
      <Card title="Agent network flows" badge={overview ? `${overview.agentNetwork.flows?.length ?? 0}` : ''}>
        {!overview || (overview.agentNetwork.flows || []).length === 0 ? <p className="local-note">No flows recorded.</p> : (
          <table className="local-table">
            <thead><tr><th>Agent</th><th>Destination</th><th>Verdict</th><th>Action</th></tr></thead>
            <tbody>
              {overview.agentNetwork.flows.map((f) => (
                <tr key={f.flow_id}>
                  <td>{f.agent_id}</td><td>{f.dst_host}:{f.dst_port}</td><td>{f.verdict}</td>
                  <td>{f.verdict !== 'BLOCKED' && btn('Block flow', () => act(() => api.blockFlow(f.dst_ip, f.dst_port, f.agent_id), 'Flow blocked.'), true)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>
    </>
  )

  const responsePanel = (
    <>
      <Card title="Frozen processes (OS-verified)" badge={overview ? `${overview.frozen.length} confined` : ''}>
        {!overview || overview.frozen.length === 0 ? <p className="local-note">No frozen processes.</p> : (
          <table className="local-table">
            <thead><tr><th>PID</th><th>Process</th><th>State</th><th>Action</th></tr></thead>
            <tbody>
              {overview.frozen.map((f) => (
                <tr key={`${f.pid}-${f.event_id || ''}`}>
                  <td>{f.pid}</td><td>{f.name}</td><td>{f.state}</td>
                  <td>
                    {f.state !== 'stopped' ? <span className="local-note">{f.state === 'running' ? 'Already running' : 'Exited'}</span>
                      : confirmPid === f.pid ? (<>
                        {btn('Confirm resume', () => act(() => api.resumeFrozen(f.pid), `Resumed pid ${f.pid}.`))}
                        {btn('Cancel', () => setConfirmPid(null))}
                      </>) : btn('Resume', () => setConfirmPid(f.pid))}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>
      <Card title="Pending local HITL approvals" badge={overview ? `${overview.hitl_pending.length} pending` : ''}>
        {!overview || overview.hitl_pending.length === 0 ? <p className="local-note">No pending approvals.</p> : overview.hitl_pending.map((h) => (
          <div className="local-row" key={h.request_id}>
            <span>{h.tool_name} — {h.reason}<small>{h.request_id}</small></span>
            <span className="local-row-value">
              {btn('Approve', () => act(() => api.decideHitl(h.request_id, 'approve'), 'Approved and signed.'))}
              {btn('Deny', () => act(() => api.decideHitl(h.request_id, 'deny'), 'Denied and signed.'), true)}
            </span>
          </div>
        ))}
      </Card>
      <Card title="Kill switches & protection" badge="BREAK-GLASS">
        <Row label="Tier 3 kill switch">
          {btn(ks.tier3_disabled ? 'Disabled — re-enable' : 'Active — kill', () => act(() => api.setKillSwitch({ tier3_disabled: !ks.tier3_disabled }), 'Tier 3 switch updated.'), true)}
        </Row>
        <Row label="Remote commands kill switch">
          {btn(ks.remote_commands_disabled ? 'Disabled — re-enable' : 'Active — kill', () => act(() => api.setKillSwitch({ remote_commands_disabled: !ks.remote_commands_disabled }), 'Remote command switch updated.'), true)}
        </Row>
        <Row label="Air-gap boundary">
          {btn(privacy.air_gapped ? 'Air-gapped — disable' : 'Connected — enable air-gap', () => act(() => api.setAirGapped(!privacy.air_gapped), 'Air-gap updated.'))}
        </Row>
        <Row label="Protection mode">
          {['enforce', 'observe', 'quarantine'].map((m) => (
            <span key={m}>{btn(m, () => act(() => api.setProtectionMode(m), `Protection mode: ${m}.`), m === 'quarantine')}</span>
          ))}
        </Row>
        <Row label="A2A outbox pending">{overview?.a2a?.outbox_pending ?? status.a2a?.outbox_pending ?? 0} messages</Row>
      </Card>
    </>
  )

  const graphPanel = (
    <Card title="Local topology — agents on this device" badge={overview ? `${overview.agents.length} agents` : ''}>
      {!overview || overview.agents.length === 0 ? <p className="local-note">No live topology source on this device yet.</p> : (
        <table className="local-table">
          <thead><tr><th>Node</th><th>Runtime</th><th>Status</th><th>Egress</th></tr></thead>
          <tbody>{overview.agents.map((a) => <tr key={a.agent_id}><td>{a.name || a.handle || a.agent_id}<small>{a.agent_id}</small></td><td>{a.runtime}</td><td>{a.status}</td><td>{a.egress_profile}</td></tr>)}</tbody>
        </table>
      )}
      <p className="local-note">Fleet-wide topology lives in the cloud console: <a href={`${cloudUrl || 'https://xibalba-shield.onrender.com'}/#graph`} target="_blank" rel="noopener noreferrer">open macro topology ↗</a></p>
    </Card>
  )

  const settingsPanel = (
    <>
      <Card title="Cloud enrollment & sync" badge={overview?.device_info?.tenant_id ? `tenant ${overview.device_info.tenant_id}` : 'not enrolled'}>
        <form
          className="local-enroll"
          onSubmit={(e) => {
            e.preventDefault()
            act(async () => {
              const res = await api.enrollCloudTenant(enrollToken.trim())
              setNotice(res.status === 'pending_verification'
                ? 'Enrollment recorded locally, pending cloud verification (not yet verified).'
                : res.enrolled ? `Enrolled${res.source === 'demo' ? ' (demo)' : ''} to tenant ${res.tenant_id || 'unknown'}.`
                : `Enrollment status: ${res.status || 'unknown'}.`)
              setEnrollToken('')
              return res
            })
          }}
        >
          <label>
            Enrollment token (from cloud console pairing)
            <textarea rows={3} value={enrollToken} onChange={(e) => setEnrollToken(e.target.value)} placeholder="Paste token here" />
          </label>
          <button type="submit" className="local-btn" disabled={!canAct || !enrollToken.trim()}>Enroll device</button>
        </form>
        <Row label="Cloud sync">
          {btn('Sync now', async () => { const r = await act(() => api.syncCloudGateway()); if (r) setSyncResult(r) })}
          {syncResult && <small>{syncResult.status}{syncResult.detail ? ` — ${syncResult.detail}` : ''}</small>}
        </Row>
      </Card>
      <Card title="Signed audit bundle">
        <p className="local-note">Exports this device's signed local audit bundle (posture, agents, vault, frozen processes).</p>
        {btn('Export signed audit', async () => {
          const bundle = await api.exportAuditBundle()
          const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: 'application/json' })
          const url = URL.createObjectURL(blob)
          const a = document.createElement('a')
          a.href = url
          a.download = `shield-audit-${status.device_id || 'local'}.json`
          a.click()
          URL.revokeObjectURL(url)
          setNotice('Signed audit bundle exported.')
        })}
      </Card>
      <Card title="Cortex & XNS (local planes)" badge={overview?.cortexStatus?.status || 'unavailable'}>
        <Row label="Super-Cortex">{overview?.cortexStatus?.status === 'online' ? `online · ${overview.cortexStatus.memories ?? '—'} memories` : 'offline'}</Row>
        <Row label="Scopes">{(overview?.cortexScopes || []).map((s) => s.scope_id || s.scope).filter(Boolean).join(' · ') || 'none reported'}</Row>
      </Card>
    </>
  )

  const sections = { overview: overviewPanel, agents: agentsPanel, network: networkPanel, response: responsePanel, graph: graphPanel, settings: settingsPanel }

  return (
    <div className="local-panels">
      <p className="local-context-note" role="status">
        This device · {status.device_id || overview?.device_info?.device_id || 'local cockpit'}
        {!canAct && ' · read-only here: local actions require the 127.0.0.1:8788 origin.'}
      </p>
      {error && <p className="form-message error" role="alert">{error}</p>}
      {notice && <p className="form-message success" role="status">{notice}</p>}
      {!overview && !error && <p className="local-note">Reading device state…</p>}
      {sections[section] || overviewPanel}
    </div>
  )
}
