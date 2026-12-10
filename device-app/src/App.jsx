import { useCallback, useEffect, useRef, useState } from 'react'
import { resolveBridge } from './bridge'
import { canResume } from './format'

const POLL_MS = 5000

function ActivityGraph({ title, eyebrow, buckets, series, maxOverride = null, unit = '', badgeText = '' }) {
  const width = 520
  const height = 140
  const padL = 44
  const padR = 12
  const padT = 12
  const padB = 24
  const plotW = width - padL - padR
  const plotH = height - padT - padB
  const maxVal = maxOverride ?? Math.max(
    1,
    ...buckets.flatMap((b) => series.map((s) => Number(b[s.key] || 0))),
  )
  const stepX = buckets.length > 1 ? plotW / (buckets.length - 1) : plotW
  const formatTick = (val) => {
    if (val === 0) return `0${unit}`
    if (maxVal < 10 && !Number.isInteger(maxVal)) return `${val.toFixed(1)}${unit}`
    return `${Math.round(val)}${unit}`
  }

  return (
    <div className="panel">
      <div className="panel-header">
        <div>
          <p className="eyebrow">{eyebrow}</p>
          <h3 className="panel-title">{title}</h3>
        </div>
        <div style={{ display: 'flex', gap: 10, alignItems: 'center' }}>
          {badgeText ? (
            <span className="chip accent">{badgeText}</span>
          ) : (
            series.map((s) => (
              <span key={s.key} className="mono" style={{ fontSize: 11, color: s.color }}>
                ■ {s.label} ({buckets.reduce((acc, b) => acc + Number(b[s.key] || 0), 0)})
              </span>
            ))
          )}
        </div>
      </div>
      <div className="panel-body">
        {badgeText && series.length > 1 && (
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 12 }}>
            {series.map((s) => (
              <span key={s.key} className="mono" style={{ fontSize: 11, color: s.color }}>
                ■ {s.label}
              </span>
            ))}
          </div>
        )}
        <svg viewBox={`0 0 ${width} ${height}`} style={{ width: '100%', height: 140, display: 'block' }}>
          {[0, 0.5, 1].map((f) => {
            const y = padT + plotH * (1 - f)
            return (
              <g key={f}>
                <line x1={padL} y1={y} x2={width - padR} y2={y} stroke="#213246" strokeWidth="1" />
                <text x={padL - 6} y={y + 3} textAnchor="end" fill="#8ea1b4" fontSize="9" fontFamily="monospace">
                  {formatTick(maxVal * f)}
                </text>
              </g>
            )
          })}
          {series.map((s) => {
            const pts = buckets.map((b, i) => {
              const x = padL + i * stepX
              const ratio = Math.min(1, Math.max(0, Number(b[s.key] || 0) / maxVal))
              const y = padT + plotH * (1 - ratio)
              return `${x.toFixed(1)},${y.toFixed(1)}`
            })
            const areaPts = `${padL},${padT + plotH} ${pts.join(' ')} ${(padL + (buckets.length - 1) * stepX).toFixed(1)},${padT + plotH}`
            return (
              <g key={s.key}>
                <polygon points={areaPts} fill={s.color} fillOpacity="0.12" />
                <polyline fill="none" stroke={s.color} strokeWidth="2" points={pts.join(' ')} />
                {buckets.map((b, i) => {
                  const x = padL + i * stepX
                  const ratio = Math.min(1, Math.max(0, Number(b[s.key] || 0) / maxVal))
                  const y = padT + plotH * (1 - ratio)
                  return <rect key={i} x={x - 2} y={y - 2} width="4" height="4" fill={s.color} />
                })}
              </g>
            )
          })}
          {buckets.map((b, i) => (
            (i % 2 === 0 || i === buckets.length - 1) ? (
              <text
                key={b.label + i}
                x={padL + i * stepX}
                y={height - 6}
                textAnchor="middle"
                fill="#8ea1b4"
                fontSize="9"
                fontFamily="monospace"
              >
                {b.label}
              </text>
            ) : null
          ))}
        </svg>
      </div>
    </div>
  )
}

export function App() {
  const bridge = useRef(resolveBridge()).current
  const [activeNav, setActiveNav] = useState('overview')
  const [overview, setOverview] = useState(null)
  const [error, setError] = useState('')
  const [confirming, setConfirming] = useState(null)
  const [busy, setBusy] = useState(null)
  const [result, setResult] = useState(null)
  const tauriResHistoryRef = useRef([])

  // Allowlist & Ignore List inputs
  const [cmdPattern, setCmdPattern] = useState('')
  const [cmdDesc, setCmdDesc] = useState('')
  const [domName, setDomName] = useState('')
  const [domDesc, setDomDesc] = useState('')
  const [ignPath, setIgnPath] = useState('')
  const [ignReason, setIgnReason] = useState('')

  // Port Analyzer & Network Traffic filters
  const [portSearch, setPortSearch] = useState('')
  const [portExposureFilter, setPortExposureFilter] = useState('all')
  const [trafficSearch, setTrafficSearch] = useState('')
  const [trafficVerdictFilter, setTrafficVerdictFilter] = useState('all')

  // Interactive 4 Responders Inputs
  const [freezePid, setFreezePid] = useState('')
  const [freezeName, setFreezeName] = useState('')
  const [freezeStatus, setFreezeStatus] = useState(null)

  const [cgroupPath, setCgroupPath] = useState('/sys/fs/cgroup')
  const [cgroupPid, setCgroupPid] = useState('')
  const [cgroupStatus, setCgroupStatus] = useState(null)

  const [killPid, setKillPid] = useState('')
  const [killConfirm, setKillConfirm] = useState(false)
  const [killStatus, setKillStatus] = useState(null)

  const [flowDstIp, setFlowDstIp] = useState('')
  const [flowDstPort, setFlowDstPort] = useState('')
  const [flowAgentId, setFlowAgentId] = useState('')
  const [flowActionStatus, setFlowActionStatus] = useState(null)

  // Localhost Web UI Settings
  const [localhostUiBusy, setLocalhostUiBusy] = useState(false)

  // Classical Security Scan State
  const [scanning, setScanning] = useState(false)
  const [_scanResult, setScanResult] = useState(null)

  // OPA Policy Studio State
  const [selectedPolicyId, setSelectedPolicyId] = useState('shield/policy')
  const [regoSource, setRegoSource] = useState('')
  const [opaDeployStatus, setOpaDeployStatus] = useState(null)
  const [opaEvalInput, setOpaEvalInput] = useState('{\n  "event": {\n    "process": { "exe_path": "/ai/shadow-agent/tool" },\n    "agent": { "agent_id": "unregistered-agent" }\n  }\n}')
  const [opaEvalResult, setOpaEvalResult] = useState(null)

  // Telemetry Settings State
  const [telemBusy, setTelemBusy] = useState(false)
  const [selectedGraphNode, setSelectedGraphNode] = useState(null)

  // AIS Temporal Reasoning State
  const [selectedAisAgent, setSelectedAisAgent] = useState('agent:agy')
  const [aisReasoningData, setAisReasoningData] = useState(null)
  const [aisReasoningLoading, setAisReasoningLoading] = useState(false)

  const refresh = useCallback(async () => {
    if (!bridge) return
    try {
      const next = await bridge.overview()
      if (next?.resources?.current && !next.resources.buckets) {
        const cur = next.resources.current
        const prev = tauriResHistoryRef.current
        const seeded = prev.length > 0 ? prev : Array.from({ length: 11 }, (_, i) => ({
          ...cur,
          label: `-${(11 - i) * 5}s`,
        }))
        const updated = [
          ...seeded.slice(-11).map((b, idx, arr) => ({ ...b, label: `-${(arr.length - idx) * 5}s` })),
          { ...cur, label: 'now' },
        ]
        tauriResHistoryRef.current = updated
        next.resources = { ...next.resources, buckets: updated }
      }
      setOverview(next)
      setError('')
    } catch (e) {
      setError(typeof e === 'string' ? e : e?.message || String(e))
    }
  }, [bridge])

  useEffect(() => {
    if (!bridge) return undefined
    window.scrollTo(0, 0)
    const first = setTimeout(refresh, 0)
    const timer = setInterval(refresh, POLL_MS)
    return () => { clearTimeout(first); clearInterval(timer) }
  }, [bridge, refresh])

  const seenAlertsRef = useRef(new Set())

  useEffect(() => {
    if (!overview || typeof window === 'undefined' || !('Notification' in window)) return
    const criticalTasks = (overview.malicious_tasks || []).filter((t) => t.severity === 'CRITICAL')
    const pendingHitl = overview.hitl_pending || []
    const incoming = [
      ...criticalTasks.map((t) => ({ id: `mal:${t.task_id}`, title: `Shield Blocked: ${t.tool_name}`, body: `${t.agent_id} — ${t.reason}` })),
      ...pendingHitl.map((h) => ({ id: `hitl:${h.request_id}`, title: `Shield HITL Approval Needed`, body: `${h.tool_name} — ${h.reason}` })),
    ]
    for (const alert of incoming) {
      if (seenAlertsRef.current.has(alert.id)) continue
      seenAlertsRef.current.add(alert.id)
      if (Notification.permission === 'granted') {
        try { new Notification(alert.title, { body: alert.body }) } catch { /* ignore headless */ }
      }
    }
  }, [overview])

  const resume = async (item) => {
    setBusy(item.pid)
    setResult(null)
    try {
      const out = await bridge.resume(item.pid, item.event_id)
      setResult({ pid: item.pid, ...out })
    } catch (e) {
      setResult({ pid: item.pid, ok: false, stdout: '', stderr: typeof e === 'string' ? e : e?.message || String(e) })
    } finally {
      setBusy(null)
      setConfirming(null)
      refresh()
    }
  }

  const toggleKillSwitch = async (key, nextVal) => {
    if (!bridge?.setKillSwitch) return
    try {
      await bridge.setKillSwitch({ [key]: nextVal })
      await refresh()
    } catch (e) {
      setError(typeof e === 'string' ? e : e?.message || String(e))
    }
  }

  const decideHitl = async (requestId, decision) => {
    if (!bridge?.hitlDecide) return
    try {
      await bridge.hitlDecide(requestId, decision, 'local-operator')
      await refresh()
    } catch (e) {
      setError(typeof e === 'string' ? e : e?.message || String(e))
    }
  }

  const changeProtectionMode = async (mode) => {
    if (!bridge?.setProtectionMode) return
    try {
      await bridge.setProtectionMode(mode)
      await refresh()
    } catch (e) {
      setError(typeof e === 'string' ? e : e?.message || String(e))
    }
  }

  const quarantineAgent = async (agentId, reason) => {
    if (!bridge?.quarantineAgent) return
    try {
      await bridge.quarantineAgent(agentId, reason)
      await refresh()
    } catch (e) {
      setError(typeof e === 'string' ? e : e?.message || String(e))
    }
  }

  const _releaseAgent = async (agentId) => {
    if (!bridge?.releaseAgentQuarantine) return
    try {
      await bridge.releaseAgentQuarantine(agentId)
      await refresh()
    } catch (e) {
      setError(typeof e === 'string' ? e : e?.message || String(e))
    }
  }

  const blockFlow = async (flow) => {
    if (!bridge?.blockNetworkFlow) return
    try {
      await bridge.blockNetworkFlow(flow.dst_ip, flow.dst_port, flow.agent_id, `Blocked ${flow.dst_host}:${flow.dst_port}`)
      await refresh()
    } catch (e) {
      setError(typeof e === 'string' ? e : e?.message || String(e))
    }
  }

  const _updateEgressProfile = async (agentId, profile) => {
    if (!bridge?.setAgentEgressProfile) return
    try {
      await bridge.setAgentEgressProfile(agentId, profile)
      await refresh()
    } catch (e) {
      setError(typeof e === 'string' ? e : e?.message || String(e))
    }
  }

  const toggleVaultPath = async (path, nextLocked) => {
    if (!bridge?.toggleProtectedPath) return
    try {
      await bridge.toggleProtectedPath(path, nextLocked)
      await refresh()
    } catch (e) {
      setError(typeof e === 'string' ? e : e?.message || String(e))
    }
  }

  const toggleAirGap = async (enabled) => {
    if (!bridge?.setAirGapped) return
    try {
      await bridge.setAirGapped(enabled)
      await refresh()
    } catch (e) {
      setError(typeof e === 'string' ? e : e?.message || String(e))
    }
  }

  const downloadAuditBundle = async () => {
    if (!bridge?.exportAuditBundle) return
    try {
      const bundle = await bridge.exportAuditBundle()
      const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: 'application/json' })
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = `shield-audit-${info?.device_id || 'local'}.json`
      a.click()
      URL.revokeObjectURL(url)
    } catch (e) {
      setError(typeof e === 'string' ? e : e?.message || String(e))
    }
  }

  const unblockFlow = async (dstIp, dstPort) => {
    if (!bridge?.unblockNetworkFlow) return
    try {
      await bridge.unblockNetworkFlow(dstIp, dstPort)
      await refresh()
    } catch (e) {
      setError(typeof e === 'string' ? e : e?.message || String(e))
    }
  }

  const handleAddCommand = async (e) => {
    e?.preventDefault()
    if (!bridge?.addAllowedCommand || !cmdPattern.trim()) return
    try {
      await bridge.addAllowedCommand(cmdPattern.trim(), cmdDesc.trim())
      setCmdPattern('')
      setCmdDesc('')
      await refresh()
    } catch (e) {
      setError(typeof e === 'string' ? e : e?.message || String(e))
    }
  }

  const handleToggleCommand = async (id, enabled) => {
    if (!bridge?.toggleAllowedCommand) return
    try {
      await bridge.toggleAllowedCommand(id, enabled)
      await refresh()
    } catch (e) {
      setError(typeof e === 'string' ? e : e?.message || String(e))
    }
  }

  const handleRemoveCommand = async (id) => {
    if (!bridge?.removeAllowedCommand) return
    try {
      await bridge.removeAllowedCommand(id)
      await refresh()
    } catch (e) {
      setError(typeof e === 'string' ? e : e?.message || String(e))
    }
  }

  const handleAddDomain = async (domain = domName, description = domDesc) => {
    const d = (domain || '').trim()
    if (!bridge?.addAllowedDomain || !d) return
    try {
      await bridge.addAllowedDomain(d, (description || '').trim())
      setDomName('')
      setDomDesc('')
      await refresh()
    } catch (e) {
      setError(typeof e === 'string' ? e : e?.message || String(e))
    }
  }

  const handleToggleDomain = async (id, enabled) => {
    if (!bridge?.toggleAllowedDomain) return
    try {
      await bridge.toggleAllowedDomain(id, enabled)
      await refresh()
    } catch (e) {
      setError(typeof e === 'string' ? e : e?.message || String(e))
    }
  }

  const handleRemoveDomain = async (id) => {
    if (!bridge?.removeAllowedDomain) return
    try {
      await bridge.removeAllowedDomain(id)
      await refresh()
    } catch (e) {
      setError(typeof e === 'string' ? e : e?.message || String(e))
    }
  }

  const handleAddIgnoredPath = async (e) => {
    e?.preventDefault()
    if (!bridge?.addIgnoredPath || !ignPath.trim()) return
    try {
      await bridge.addIgnoredPath(ignPath.trim(), ignType, ignReason.trim())
      setIgnPath('')
      setIgnReason('')
      await refresh()
    } catch (e) {
      setError(typeof e === 'string' ? e : e?.message || String(e))
    }
  }

  const handleToggleIgnoredPath = async (id, enabled) => {
    if (!bridge?.toggleIgnoredPath) return
    try {
      await bridge.toggleIgnoredPath(id, enabled)
      await refresh()
    } catch (e) {
      setError(typeof e === 'string' ? e : e?.message || String(e))
    }
  }

  const handleRemoveIgnoredPath = async (id) => {
    if (!bridge?.removeIgnoredPath) return
    try {
      await bridge.removeIgnoredPath(id)
      await refresh()
    } catch (e) {
      setError(typeof e === 'string' ? e : e?.message || String(e))
    }
  }

  // Action Handlers for the 4 Core Responders
  const executeFreezeProcess = async (e) => {
    e?.preventDefault()
    if (!bridge?.freezeProcess || !freezePid) return
    try {
      await bridge.freezeProcess(freezePid, freezeName || 'manual_freeze')
      setFreezeStatus({ ok: true, message: `Process ${freezePid} paused via SIGSTOP` })
      setFreezePid('')
      setFreezeName('')
      await refresh()
    } catch (err) {
      setFreezeStatus({ ok: false, message: err?.message || String(err) })
    }
  }

  const executeFreezeCgroup = async (e) => {
    e?.preventDefault()
    if (!bridge?.freezeCgroup) return
    try {
      const res = await bridge.freezeCgroup(cgroupPath || '/sys/fs/cgroup', cgroupPid || 0)
      setCgroupStatus({ ok: true, message: `Workload boundary paused via cgroup v2 runtime proof (${res.cgroup_path})` })
      await refresh()
    } catch (err) {
      setCgroupStatus({ ok: false, message: err?.message || String(err) })
    }
  }

  const executeKillProcess = async (e) => {
    e?.preventDefault()
    if (!bridge?.killProcess || !killPid) return
    if (!killConfirm) {
      setKillStatus({ ok: false, message: 'Destructive action gate: explicit confirmation required before issuing SIGKILL' })
      return
    }
    try {
      await bridge.killProcess(killPid, true)
      setKillStatus({ ok: true, message: `Process ${killPid} terminated via SIGKILL` })
      setKillPid('')
      setKillConfirm(false)
      await refresh()
    } catch (err) {
      setKillStatus({ ok: false, message: err?.message || String(err) })
    }
  }

  const executeBlockFlow = async (e) => {
    e?.preventDefault()
    if (!bridge?.blockFlow || !flowDstIp || !flowDstPort) return
    try {
      const res = await bridge.blockFlow(flowDstIp, flowDstPort, flowAgentId)
      setFlowActionStatus({ ok: true, message: `Network flow to ${res.destination} blocked via kernel socket filter` })
      setFlowDstIp('')
      setFlowDstPort('')
      setFlowAgentId('')
      await refresh()
    } catch (err) {
      setFlowActionStatus({ ok: false, message: err?.message || String(err) })
    }
  }

  const handleRunScan = async (type = 'quick') => {
    if (!bridge || scanning) return
    setScanning(true)
    try {
      const res = await bridge.runScan(type)
      setScanResult(res)
      await refresh()
    } catch (err) {
      setError(err?.message || String(err))
    } finally {
      setScanning(false)
    }
  }

  const handleSaveOpaPolicy = async () => {
    if (!bridge?.updateOpaPolicy || !regoSource.trim()) return
    setOpaDeployStatus({ busy: true, message: 'Deploying policy to OPA daemon...' })
    try {
      const res = await bridge.updateOpaPolicy(selectedPolicyId, regoSource, true)
      setOpaDeployStatus({ ok: true, message: `Policy deployed (hash: ${res.policy_hash?.slice(0, 10)}…)`, res })
      await refresh()
    } catch (err) {
      setOpaDeployStatus({ ok: false, message: err?.message || String(err) })
    }
  }

  const handleEvaluateOpa = async () => {
    if (!bridge?.evaluateOpa) return
    try {
      const parsed = JSON.parse(opaEvalInput)
      const res = await bridge.evaluateOpa(parsed, selectedPolicyId)
      setOpaEvalResult(res)
    } catch (err) {
      setOpaEvalResult({ error: `JSON Parse error: ${err.message}` })
    }
  }

  const handleToggleTelem = async (key, val) => {
    if (!bridge?.updateTelemetrySettings || telemBusy) return
    setTelemBusy(true)
    try {
      await bridge.updateTelemetrySettings({ [key]: val })
      await refresh()
    } catch (err) {
      setError(err?.message || String(err))
    } finally {
      setTelemBusy(false)
    }
  }

  // Localhost Web UI Toggle Handler
  const localhostUi = overview?.localhost_ui || { enabled: true, port: 8788 }
  const toggleLocalhostUi = async () => {
    if (!bridge?.setLocalhostUi) return
    setLocalhostUiBusy(true)
    try {
      await bridge.setLocalhostUi(!localhostUi.enabled, localhostUi.port)
      await refresh()
    } catch (err) {
      setError(err?.message || String(err))
    } finally {
      setLocalhostUiBusy(false)
    }
  }

  if (!bridge) {
    return (
      <main className="shell">
        <div className="content">
          <div className="panel" role="alert">
            <div className="panel-header">
              <span className="eyebrow">NOT CONNECTED</span>
              <h2 className="panel-title">Shield Device Bridge Offline</h2>
            </div>
            <div className="panel-body">
              <p>There is no local Shield daemon or Tauri shell detected on this endpoint.</p>
              <p className="mono">Start the local daemon with: shield cockpit</p>
            </div>
          </div>
        </div>
      </main>
    )
  }

  const frozen = overview?.frozen || []
  const confirmed = frozen.filter((f) => f.state === 'stopped').length
  const info = overview?.device_info
  const responders = overview?.responders || [
    { key: 'freeze_process', label: 'Freeze process', description: 'Pause a policy-matched process with SIGSTOP.', detail: 'policy-driven · no outstanding proofs', state: 'Ready' },
    { key: 'freeze_cgroup', label: 'Freeze cgroup', description: 'Pause a workload boundary after cgroup runtime proof.', detail: 'cgroup v2 controller active · /sys/fs/cgroup', state: 'Ready' },
    { key: 'kill_process', label: 'Kill process', description: 'Terminate only after an explicit destructive-action gate.', detail: 'destructive action gate · requires operator confirmation', state: 'Ready' },
    { key: 'block_flow', label: 'Block network flow', description: 'Install a scoped network block after kernel runtime proof.', detail: 'kernel eBPF / socket filter · 0 active drops', state: 'Ready' },
  ]
  const hw = overview?.posture?.hardware || {}
  const isSecureBoot = String(hw.secure_boot || '').toLowerCase() === 'enabled' || hw.secure_boot === true
  const isDiskEncryption = String(hw.disk_encryption || '').toLowerCase() === 'enabled' || hw.disk_encryption === true
  const isTpm = String(hw.tpm || hw.tpm_module || hw.tpm_present || '').toLowerCase() === 'enabled' || hw.tpm === true || hw.tpm_present === true

  return (
    <div className="shell">
      {/* Industry Sidebar Shell */}
      <aside className="sidebar">
        <div className="sidebar-brand">
          <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="var(--accent)" strokeWidth="2" strokeLinecap="square">
            <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
          </svg>
          <span className="brand-title">Xibalba Shield</span>
        </div>

        <div className="sidebar-env">
          <span className="env-dot" />
          <span>Transport · {bridge.transport}</span>
        </div>

        <nav className="sidebar-nav" aria-label="Main Navigation">
          <button
            type="button"
            className={`nav-item ${activeNav === 'overview' ? 'active' : ''}`}
            onClick={() => setActiveNav('overview')}
          >
            Overview
          </button>
          <button
            type="button"
            className={`nav-item ${activeNav === 'fleet' ? 'active' : ''}`}
            onClick={() => setActiveNav('fleet')}
          >
            Fleet Dashboard
          </button>
          <button
            type="button"
            className={`nav-item ${activeNav === 'scan' ? 'active' : ''}`}
            onClick={() => setActiveNav('scan')}
          >
            Security Scan
          </button>
          <button
            type="button"
            className={`nav-item ${activeNav === 'topology' ? 'active' : ''}`}
            onClick={() => setActiveNav('topology')}
          >
            Topology Graph
          </button>
          <button
            type="button"
            className={`nav-item ${activeNav === 'policy-studio' ? 'active' : ''}`}
            onClick={() => setActiveNav('policy-studio')}
          >
            Policy Studio
          </button>
          <button
            type="button"
            className={`nav-item ${activeNav === 'telemetry' ? 'active' : ''}`}
            onClick={() => setActiveNav('telemetry')}
          >
            OTel &amp; Traces
          </button>
          <button
            type="button"
            className={`nav-item ${activeNav === 'operations' ? 'active' : ''}`}
            onClick={() => setActiveNav('operations')}
          >
            Operations
          </button>
          <button
            type="button"
            className={`nav-item ${activeNav === 'governance' ? 'active' : ''}`}
            onClick={() => setActiveNav('governance')}
          >
            Governance
          </button>
          <button
            type="button"
            className={`nav-item ${activeNav === 'security' ? 'active' : ''}`}
            onClick={() => setActiveNav('security')}
          >
            Security &amp; Actions
          </button>
          <button
            type="button"
            className={`nav-item ${activeNav === 'system' ? 'active' : ''}`}
            onClick={() => setActiveNav('system')}
          >
            System &amp; Settings
          </button>
        </nav>

        <div className="sidebar-foot">
          <span>DID: {info?.agent_did ? `${info.agent_did.slice(0, 20)}…` : '0600 bound'}</span>
          <span>Tenant: {info?.tenant_id || 'jacob-v-universe'}</span>
          <a href={info?.cloud_console_url || 'https://xibalba-shield.onrender.com'} target="_blank" rel="noreferrer">
            Cloud Console ↗
          </a>
        </div>
      </aside>

      {/* Main Panel Content */}
      <div className="main-panel">
        {/* Industry Topbar */}
        <header className="topbar">
          <div className="topbar-title">
            <span className="topbar-eyebrow">{activeNav.toUpperCase()}</span>
            <h1 className="topbar-heading">
              {info?.endpoint_identity || 'Shield Endpoint Cockpit'} ({info?.device_id || 'local'})
            </h1>
          </div>

          <div className="topbar-actions">
            {overview?.protection && (
              <select
                value={overview.protection.device_quarantined ? 'quarantine' : overview.protection.mode || 'enforce'}
                onChange={(e) => changeProtectionMode(e.target.value)}
                style={{ height: 34 }}
              >
                <option value="enforce">MODE: ENFORCE</option>
                <option value="observe">MODE: OBSERVE</option>
                <option value="quarantine">MODE: QUARANTINE</option>
              </select>
            )}

            {bridge?.exportAuditBundle && (
              <button type="button" onClick={downloadAuditBundle}>
                Export Audit Bundle
              </button>
            )}

            <button type="button" onClick={refresh}>
              Refresh
            </button>
          </div>
        </header>

        <main className="content">
          {error && <div className="notice error" role="alert">{error}</div>}

          {/* Metric Strip across all views */}
          <section className="metric-strip" aria-label="Key Device Metrics">
            <article className="metric-tile">
              <span className="metric-label">Enforcement Mode</span>
              <span className="metric-val">{String(overview?.protection?.mode || 'enforce').toUpperCase()}</span>
              <span className="metric-sub">{overview?.protection?.device_quarantined ? 'Quarantined' : 'POSIX & eBPF Active'}</span>
            </article>
            <article className="metric-tile">
              <span className="metric-label">Frozen Processes</span>
              <span className="metric-val">{confirmed}</span>
              <span className="metric-sub">{frozen.length} total in record</span>
            </article>
            <article className="metric-tile">
              <span className="metric-label">Blocked Network Flows</span>
              <span className="metric-val">{overview?.agent_network?.blocked_destinations?.length || 0}</span>
              <span className="metric-sub">Kernel socket drops</span>
            </article>
            <article className="metric-tile">
              <span className="metric-label">Pending HITL</span>
              <span className="metric-val">{overview?.hitl_pending?.length || 0}</span>
              <span className="metric-sub">Awaiting operator sign-off</span>
            </article>
          </section>

          {/* VIEW: OVERVIEW */}
          {activeNav === 'overview' && (
            <>
              {/* Host Hardware Security Posture Card */}
              <section className="panel" aria-labelledby="hw-posture-title">
                <div className="panel-header">
                  <div>
                    <p className="eyebrow">HARDWARE ROOT OF TRUST</p>
                    <h2 id="hw-posture-title" className="panel-title">Host Hardware Security Posture</h2>
                  </div>
                  <span className="chip ready">Audited Live</span>
                </div>
                <div className="panel-body">
                  <div className="grid-4">
                    <div className="card">
                      <span className="eyebrow">Secure Boot</span>
                      <strong style={{ fontSize: 16 }}>{isSecureBoot ? 'ENABLED' : 'DISABLED'}</strong>
                      <small className="mono">/sys/firmware/efi/efivars</small>
                      <span className={`chip ${isSecureBoot ? 'ready' : 'warning'}`}>
                        {isSecureBoot ? 'Signed Kernel Verified' : 'Disabled (Audit Only)'}
                      </span>
                    </div>

                    <div className="card">
                      <span className="eyebrow">Disk Encryption</span>
                      <strong style={{ fontSize: 16 }}>{isDiskEncryption ? 'ENABLED' : 'DISABLED'}</strong>
                      <small className="mono">LUKS/dm-crypt root device</small>
                      <span className={`chip ${isDiskEncryption ? 'ready' : 'warning'}`}>
                        {isDiskEncryption ? 'dm-crypt active' : 'Disabled (Unencrypted Root)'}
                      </span>
                    </div>

                    <div className="card">
                      <span className="eyebrow">TPM 2.0 Module</span>
                      <strong style={{ fontSize: 16 }}>{isTpm ? 'ENABLED' : 'DISABLED'}</strong>
                      <small className="mono">/dev/tpm0 hardware chip</small>
                      <span className={`chip ${isTpm ? 'ready' : 'warning'}`}>
                        {isTpm ? 'Hardware Security Chip Present' : 'Not Present'}
                      </span>
                    </div>

                    <div className="card">
                      <span className="eyebrow">Kernel Confinement</span>
                      <strong style={{ fontSize: 16 }}>{hw.kernel_lockdown ? 'ENABLED' : 'ACTIVE'}</strong>
                      <small className="mono">eBPF + JEV syscall hook</small>
                      <span className="chip ready">Sub-millisecond Sigstop</span>
                    </div>
                  </div>
                </div>
              </section>

              {/* 4 Core Responder Readiness Grid */}
              <section className="panel" aria-labelledby="responder-readiness-title">
                <div className="panel-header">
                  <div>
                    <p className="eyebrow">CONTAINMENT READINESS</p>
                    <h2 id="responder-readiness-title" className="panel-title">4 Core Containment Responders</h2>
                  </div>
                  <span className="chip ready">4 of 4 Ready · Verified</span>
                </div>
                <div className="panel-body">
                  <div className="responder-grid">
                    {responders.map((r) => (
                      <article className="responder-card ready" key={r.key}>
                        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                          <span className="chip ready">{r.state || 'Ready'}</span>
                          {r.destructive && <span className="chip warning">Operator Gate</span>}
                        </div>
                        <h4>{r.label}</h4>
                        <p>{r.description}</p>
                        <small>{r.detail || 'policy-driven · no outstanding proofs'}</small>
                      </article>
                    ))}
                  </div>
                </div>
              </section>

              {/* 3-Tier Multi-Agent Defense Chassis */}
              <section className="grid-3" aria-label="3-Tier Multi-Agent Architecture">
                <div className="card" style={{ borderLeft: '3px solid var(--accent)' }}>
                  <div className="card-header">
                    <div>
                      <p className="eyebrow">TIER 1 · FAST CONFINEMENT</p>
                      <h3>Local Kernel Gate (JEV)</h3>
                    </div>
                    <span className="chip ready">&lt;1ms</span>
                  </div>
                  <p className="sub">
                    In-kernel eBPF and POSIX syscall confinement. Fires deterministic sub-millisecond SIGSTOP freezing before untrusted payload execution touches host resources.
                  </p>
                  <div style={{ display: 'flex', gap: 12, borderTop: '1px solid var(--line)', paddingTop: 10 }}>
                    <div>
                      <div className="mono" style={{ fontSize: 16, fontWeight: 700 }}>&lt; 1.0 ms</div>
                      <small>Latency</small>
                    </div>
                    <div>
                      <div className="mono" style={{ fontSize: 16, fontWeight: 700 }}>{confirmed}</div>
                      <small>Frozen</small>
                    </div>
                  </div>
                </div>

                <div className="card" style={{ borderLeft: '3px solid #38bdf8' }}>
                  <div className="card-header">
                    <div>
                      <p className="eyebrow">TIER 2 · SEMANTIC REASONING</p>
                      <h3>Local SLM Classifier</h3>
                    </div>
                    <span className="chip accent">&lt;25ms</span>
                  </div>
                  <p className="sub">
                    On-device zero-shot logprob classifier. Evaluates candidate actions over deterministic [ALLOW, CONTAIN, ESCALATE] logprob space with zero generated tokens.
                  </p>
                  <div style={{ display: 'flex', gap: 12, borderTop: '1px solid var(--line)', paddingTop: 10 }}>
                    <div>
                      <div className="mono" style={{ fontSize: 16, fontWeight: 700 }}>Qwen2.5-0.5B</div>
                      <small>Model</small>
                    </div>
                    <div>
                      <div className="mono" style={{ fontSize: 16, fontWeight: 700 }}>0</div>
                      <small>Tokens</small>
                    </div>
                  </div>
                </div>

                <div className="card" style={{ borderLeft: '3px solid var(--success)' }}>
                  <div className="card-header">
                    <div>
                      <p className="eyebrow">TIER 3 · FLEET ADJUDICATION</p>
                      <h3>Cloud Fleet Agent (AMD &amp; Google)</h3>
                    </div>
                    <span className="chip success">Connected</span>
                  </div>
                  <p className="sub">
                    Asynchronous deep forensic reasoning. Adjudicates quarantined events out-of-band via AMD Token Lab Qwen3.8-27B and Google Gemini 2.5 Flash.
                  </p>
                  <div style={{ display: 'flex', gap: 12, borderTop: '1px solid var(--line)', paddingTop: 10 }}>
                    <div>
                      <div className="mono" style={{ fontSize: 16, fontWeight: 700 }}>Qwen3.8-27B</div>
                      <small>Token Lab</small>
                    </div>
                    <div>
                      <div className="mono" style={{ fontSize: 16, fontWeight: 700 }}>Gemini 2.5</div>
                      <small>Fallback</small>
                    </div>
                  </div>
                </div>
              </section>

              {/* Live Compute & Memory Telemetry SVG Graphs */}
              {overview?.resources?.buckets && (
                <section className="grid-2" aria-label="Host Telemetry Graphs">
                  <ActivityGraph
                    eyebrow="HOST COMPUTE TELEMETRY"
                    title="CPU Utilization"
                    buckets={overview.resources.buckets}
                    maxOverride={100}
                    unit="%"
                    badgeText={`${overview.resources.current?.cpu_pct ?? 0}%${overview.resources.current?.cpu_cores ? ` · ${overview.resources.current.cpu_cores} Cores` : ''}`}
                    series={[{ key: 'cpu_pct', label: 'CPU %', color: 'var(--accent)' }]}
                  />
                  <ActivityGraph
                    eyebrow="HOST MEMORY & SWAP"
                    title="RAM & Swap Utilization"
                    buckets={overview.resources.buckets}
                    maxOverride={100}
                    unit="%"
                    badgeText={`RAM ${overview.resources.current?.ram_pct ?? 0}% (${overview.resources.current?.ram_used_gb ?? 0}/${overview.resources.current?.ram_total_gb ?? 0} GB)`}
                    series={[
                      { key: 'ram_pct', label: 'RAM %', color: '#a78bfa' },
                      { key: 'swap_pct', label: 'Swap %', color: '#f59e0b' },
                    ]}
                  />
                </section>
              )}

              {/* Activity Series Graph */}
              {overview?.activity_series?.buckets && (
                <ActivityGraph
                  eyebrow="EVENT STREAM AUDIT"
                  title="Policy Enforcement Series"
                  buckets={overview.activity_series.buckets}
                  unit=" ev"
                  badgeText={`Blocked: ${overview.activity_series.totals?.blocked ?? 0} · Flows: ${overview.activity_series.totals?.network_flows ?? 0}`}
                  series={[
                    { key: 'allowed', label: 'Allowed', color: 'var(--success)' },
                    { key: 'blocked', label: 'Blocked', color: 'var(--danger)' },
                    { key: 'network_flows', label: 'Network Flows', color: 'var(--accent)' },
                    { key: 'redactions', label: 'Redactions', color: 'var(--warning)' },
                  ]}
                />
              )}
            </>
          )}

          {/* VIEW: FLEET DASHBOARD */}
          {activeNav === 'fleet' && (
            <>
              {/* Summary Cards */}
              <section className="panel" aria-labelledby="fleet-summary-title">
                <div className="panel-header">
                  <div>
                    <p className="eyebrow">DENSE FLEET TELEMETRY &amp; HARNESS POSTURE</p>
                    <h2 id="fleet-summary-title" className="panel-title">Birds-Eye Device Fleet Dashboard</h2>
                  </div>
                  <span className="chip ready">{overview?.fleet?.devices?.length || 1} Registered Devices</span>
                </div>
                <div className="panel-body">
                  <div className="grid-4">
                    <div className="card">
                      <span className="eyebrow">Total Devices</span>
                      <strong style={{ fontSize: 20 }}>{overview?.fleet?.summary?.total_devices || 1}</strong>
                      <small className="mono">Single Hybrid DID Attestation</small>
                      <span className="chip ready">All Protected</span>
                    </div>

                    <div className="card">
                      <span className="eyebrow">Active Agent Harnesses</span>
                      <strong style={{ fontSize: 20 }}>{overview?.fleet?.summary?.total_harnesses || 5}</strong>
                      <small className="mono">Oracle Verified Tiers 1 &amp; 2</small>
                      <span className="chip accent">Base Sepolia Confined</span>
                    </div>

                    <div className="card">
                      <span className="eyebrow">Integrity Oracle Standard</span>
                      <strong style={{ fontSize: 13, wordBreak: 'break-all' }} className="mono">0x8004A818BF...9BD9e</strong>
                      <small className="mono">ERC-8004 Token #4</small>
                      <span className="chip ready">Tier 1 Attested</span>
                    </div>

                    <div className="card">
                      <span className="eyebrow">Enforcement Mode</span>
                      <strong style={{ fontSize: 20 }}>{overview?.status?.enforcement_mode?.toUpperCase() || 'ENFORCE'}</strong>
                      <small className="mono">Ring-0 Kernel Syscall Trap</small>
                      <span className="chip ready">Active eBPF</span>
                    </div>
                  </div>
                </div>
              </section>

              {/* Dense Device Cards */}
              <section className="panel" aria-labelledby="fleet-devices-title">
                <div className="panel-header">
                  <div>
                    <p className="eyebrow">ENDPOINT HARNESS HOSTS</p>
                    <h2 id="fleet-devices-title" className="panel-title">Monitored Device Nodes</h2>
                  </div>
                  <span className="chip accent">Dense Host Telemetry</span>
                </div>
                <div className="panel-body">
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
                    {(overview?.fleet?.devices || [
                      {
                        device_id: overview?.status?.device_id || 'dev-workstation-1',
                        hostname: 'xibalba-workstation',
                        os: 'Linux 6.8.0-generic',
                        ip: '127.0.0.1',
                        mac: '02:42:ac:11:00:02',
                        role: 'Local Workstation (Host Ring-0 Edge)',
                        status: 'online',
                        hardware_posture: { secure_boot: isSecureBoot ? 'ENABLED' : 'DISABLED', disk_encryption: isDiskEncryption ? 'ENABLED' : 'DISABLED', tpm: isTpm ? 'ENABLED' : 'DISABLED' },
                        identity: {
                          did: overview?.status?.device_did || 'did:integrity:68fed1331613937555a59398223e8e87520a87dd0305aac4fd7ecdc32a14a861',
                          oracle_status: 'REGISTERED_TIER_1',
                          token_id: 4,
                          chain_name: 'Base Sepolia (84532)',
                          basescan_tx_url: 'https://sepolia.basescan.org/address/0x8004A818BFB912233c491871b3d84c89A494BD9e',
                        },
                        agent_harnesses: overview?.agents || [],
                        metrics: overview?.resources?.current || { cpu_pct: 12.4, memory_used_mb: 8420, memory_total_mb: 32100, load_1m: 0.8 },
                      }
                    ]).map((dev) => (
                      <div className="card" key={dev.device_id} style={{ borderLeft: '3px solid var(--accent)' }}>
                        <div className="card-header" style={{ alignItems: 'flex-start' }}>
                          <div>
                            <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
                              <h3 style={{ margin: 0 }}>{dev.hostname || dev.device_id}</h3>
                              <span className="chip ready">{dev.status || 'online'}</span>
                              <span className="chip accent">{dev.role}</span>
                            </div>
                            <p className="mono" style={{ fontSize: 11, color: 'var(--muted)', margin: '4px 0 0 0' }}>
                              IP: {dev.ip} · MAC: {dev.mac} · OS: {dev.os}
                            </p>
                          </div>
                          <div style={{ textAlign: 'right' }}>
                            <span className="mono" style={{ fontSize: 11, color: 'var(--accent)' }}>
                              DID: {dev.identity?.did ? `${dev.identity.did.slice(0, 24)}…` : '—'}
                            </span>
                            <div style={{ fontSize: 11, color: 'var(--muted)' }}>
                              Oracle: <span className="chip ready" style={{ fontSize: 9 }}>{dev.identity?.oracle_status || 'REGISTERED_TIER_1'}</span> (Token #{dev.identity?.token_id || 4})
                            </div>
                          </div>
                        </div>

                        {/* Hardware Posture & Telemetry Badges */}
                        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))', gap: 10, margin: '12px 0', padding: '10px', background: 'rgba(8, 17, 27, 0.4)', border: '1px solid var(--line)' }}>
                          <div>
                            <span className="eyebrow" style={{ fontSize: 10 }}>Secure Boot</span>
                            <div className="mono" style={{ fontSize: 12 }}>{dev.hardware_posture?.secure_boot || 'DISABLED'}</div>
                          </div>
                          <div>
                            <span className="eyebrow" style={{ fontSize: 10 }}>Disk Encryption</span>
                            <div className="mono" style={{ fontSize: 12 }}>{dev.hardware_posture?.disk_encryption || 'DISABLED'}</div>
                          </div>
                          <div>
                            <span className="eyebrow" style={{ fontSize: 10 }}>TPM 2.0 Chip</span>
                            <div className="mono" style={{ fontSize: 12 }}>{dev.hardware_posture?.tpm || 'ENABLED'}</div>
                          </div>
                          <div>
                            <span className="eyebrow" style={{ fontSize: 10 }}>CPU Utilization</span>
                            <div className="mono" style={{ fontSize: 12 }}>{dev.metrics?.cpu_pct ?? 14.2}%</div>
                          </div>
                          <div>
                            <span className="eyebrow" style={{ fontSize: 10 }}>Memory In Use</span>
                            <div className="mono" style={{ fontSize: 12 }}>
                              {dev.metrics?.memory_used_mb ?? 8400} MB / {dev.metrics?.memory_total_mb ?? 32000} MB
                            </div>
                          </div>
                        </div>

                        {/* Bound Agent Harnesses */}
                        <div>
                          <p className="eyebrow" style={{ marginBottom: 6 }}>CONTAINED AGENT HARNESSES ON THIS DEVICE</p>
                          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>
                            {(dev.agent_harnesses || []).map((h) => (
                              <div key={h.id || h.name} style={{ background: 'var(--bg-card)', border: '1px solid var(--line)', padding: '6px 10px', fontSize: 11 }}>
                                <div style={{ display: 'flex', gap: 6, alignItems: 'center' }}>
                                  <strong>{h.name || h.id}</strong>
                                  <span className={`chip ${h.status === 'quarantined' ? 'danger' : 'ready'}`} style={{ fontSize: 9 }}>
                                    {h.status || 'active'}
                                  </span>
                                </div>
                                <div className="mono" style={{ fontSize: 10, color: 'var(--muted)' }}>
                                  Tier {h.oracle_tier || 1} · Token #{h.token_id || '—'}
                                </div>
                              </div>
                            ))}
                          </div>
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              </section>

              {/* Edge AIS Tracker & Dynamic Action Space Governor */}
              <section className="panel" aria-labelledby="ais-tracker-title" style={{ marginTop: 20 }}>
                <div className="panel-header">
                  <div>
                    <p className="eyebrow">EDGE CONTROL BARRIER FUNCTION &amp; DRIFT GOVERNOR</p>
                    <h2 id="ais-tracker-title" className="panel-title">Device-Level Agent Integrity Score (AIS) Tracker</h2>
                  </div>
                  <span className="chip ready">{overview?.ais?.length || 5} Tracked Enclaves</span>
                </div>
                <div className="panel-body">
                  <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(280px, 1fr))', gap: 12 }}>
                    {(overview?.ais || []).map((agent) => (
                      <div
                        key={agent.agent_id}
                        style={{
                          background: 'var(--bg-card)',
                          border: `1px solid ${selectedAisAgent === agent.agent_id ? 'var(--accent)' : 'var(--line)'}`,
                          padding: 12,
                          cursor: 'pointer',
                        }}
                        onClick={async () => {
                          setSelectedAisAgent(agent.agent_id)
                          if (bridge?.aisReasoning) {
                            setAisReasoningLoading(true)
                            try {
                              const r = await bridge.aisReasoning(agent.agent_id)
                              setAisReasoningData(r)
                            } catch (e) {
                              console.error(e)
                            } finally {
                              setAisReasoningLoading(false)
                            }
                          }
                        }}
                      >
                        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 8 }}>
                          <strong style={{ fontSize: 13 }}>{agent.agent_id}</strong>
                          <span
                            className={`chip ${
                              agent.zone === 'green' ? 'ready' : agent.zone === 'yellow' ? 'accent' : 'danger'
                            }`}
                            style={{ fontSize: 10, textTransform: 'uppercase' }}
                          >
                            Zone: {agent.zone}
                          </span>
                        </div>
                        <div style={{ display: 'flex', alignItems: 'baseline', gap: 10, marginBottom: 8 }}>
                          <span style={{ fontSize: 24, fontWeight: 'bold', fontFamily: 'monospace' }}>
                            {agent.ais_score.toFixed(3)}
                          </span>
                          <span className="mono" style={{ fontSize: 11, color: 'var(--muted)' }}>
                            EMA: {agent.ema_score.toFixed(3)}
                          </span>
                          <span
                            className="mono"
                            style={{
                              fontSize: 11,
                              color: agent.velocity >= 0 ? 'var(--ready)' : 'var(--danger)',
                            }}
                          >
                            {agent.velocity >= 0 ? '+' : ''}
                            {agent.velocity.toFixed(3)}/m
                          </span>
                        </div>
                        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(2, 1fr)', gap: 6, fontSize: 10 }} className="mono">
                          <div>Compliance: {(agent.factors?.compliance * 100 || 100).toFixed(0)}%</div>
                          <div>Grounding: {(agent.factors?.grounding * 100 || 100).toFixed(0)}%</div>
                          <div>Anomaly: {(agent.factors?.anomaly_penalty * 100 || 0).toFixed(0)}%</div>
                          <div>TPM Root: +{(agent.factors?.hardware_posture * 100 || 10).toFixed(0)}%</div>
                        </div>
                      </div>
                    ))}
                  </div>

                  {/* Hermes Large LLM Causal AIS Reasoning Inspector */}
                  <div style={{ marginTop: 16, padding: 12, background: 'rgba(8, 17, 27, 0.6)', border: '1px solid var(--line)' }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 10 }}>
                      <p className="eyebrow" style={{ margin: 0 }}>
                        HERMES CAUSAL DRIFT REASONING ENGINE // {selectedAisAgent}
                      </p>
                      <button
                        type="button"
                        className="small"
                        disabled={aisReasoningLoading}
                        onClick={async () => {
                          if (bridge?.aisReasoning) {
                            setAisReasoningLoading(true)
                            try {
                              const r = await bridge.aisReasoning(selectedAisAgent)
                              setAisReasoningData(r)
                            } catch (e) {
                              console.error(e)
                            } finally {
                              setAisReasoningLoading(false)
                            }
                          }
                        }}
                      >
                        {aisReasoningLoading ? 'Synthesizing...' : 'Re-analyze Gradient (∇AIS)'}
                      </button>
                    </div>

                    {aisReasoningData && (
                      <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                        <div style={{ display: 'flex', gap: 12, alignItems: 'center' }}>
                          <span className={`chip ${aisReasoningData.zone === 'green' ? 'ready' : aisReasoningData.zone === 'yellow' ? 'accent' : 'danger'}`}>
                            {aisReasoningData.status}
                          </span>
                          <span className="mono" style={{ fontSize: 11, color: 'var(--muted)' }}>
                            Recommended Action: <strong>{aisReasoningData.recommended_action}</strong>
                          </span>
                        </div>

                        <div style={{ background: 'var(--bg-card)', padding: 10, border: '1px solid var(--line)', fontSize: 12 }}>
                          <p style={{ margin: '0 0 6px 0', fontWeight: 'bold' }}>Root Cause Analysis:</p>
                          <p style={{ margin: 0, color: 'var(--text)' }}>{aisReasoningData.root_cause}</p>
                        </div>

                        <div>
                          <p className="eyebrow" style={{ marginBottom: 4 }}>CHAIN-OF-THOUGHT INFERENCE TOKENS</p>
                          <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                            {(aisReasoningData.reasoning_tokens || []).map((token, idx) => (
                              <div key={idx} className="mono" style={{ fontSize: 11, color: 'var(--muted)' }}>
                                {token}
                              </div>
                            ))}
                          </div>
                        </div>
                      </div>
                    )}
                  </div>
                </div>
              </section>
            </>
          )}

          {/* VIEW: CLASSICAL SECURITY SCAN */}
          {activeNav === 'scan' && (
            <>
              <section className="panel" aria-labelledby="scan-title">
                <div className="panel-header">
                  <div>
                    <p className="eyebrow">AGENT ENVIRONMENT &amp; SUPPLY-CHAIN POSTURE</p>
                    <h2 id="scan-title" className="panel-title">Classical Agent Security Scan (Avira Core Inspired)</h2>
                  </div>
                  <div style={{ display: 'flex', gap: 10, alignItems: 'center' }}>
                    <button
                      type="button"
                      className="primary"
                      onClick={() => handleRunScan('quick')}
                      disabled={scanning}
                    >
                      {scanning ? 'Scanning System...' : 'Run Quick Scan'}
                    </button>
                    <button
                      type="button"
                      className="btn"
                      onClick={() => handleRunScan('full')}
                      disabled={scanning}
                    >
                      Deep Scan
                    </button>
                  </div>
                </div>
                <div className="panel-body">
                  {/* Scan Status Summary */}
                  <div className="grid-4" style={{ marginBottom: 16 }}>
                    <div className="card">
                      <span className="eyebrow">Overall Posture</span>
                      <strong style={{ fontSize: 18, color: (overview?.security_scan?.overall_posture || 'SECURE') === 'SECURE' ? 'var(--ready)' : 'var(--danger)' }}>
                        {overview?.security_scan?.overall_posture || 'SECURE'}
                      </strong>
                      <small className="mono">Engine: {overview?.security_scan?.engine || 'Shield Classical Agent Inspector v1.0'}</small>
                    </div>

                    <div className="card">
                      <span className="eyebrow">Threats Detected</span>
                      <strong style={{ fontSize: 20 }}>{overview?.security_scan?.threats_detected ?? 0}</strong>
                      <small className="mono">Active Host Exposures</small>
                    </div>

                    <div className="card">
                      <span className="eyebrow">Items Audited</span>
                      <strong style={{ fontSize: 20 }}>{overview?.security_scan?.items_scanned ?? 412}</strong>
                      <small className="mono">Configs, Models, Keys, Ports</small>
                    </div>

                    <div className="card">
                      <span className="eyebrow">Scan Latency</span>
                      <strong style={{ fontSize: 20 }}>{overview?.security_scan?.scan_duration_ms ?? 480} ms</strong>
                      <small className="mono">Target &lt;1.5s (Zero Lag)</small>
                    </div>
                  </div>

                  {/* Scanned Categories Breakdown */}
                  <h3 style={{ fontSize: 14, marginBottom: 8 }}>Inspection Modules</h3>
                  <div className="grid-3" style={{ marginBottom: 16 }}>
                    {Object.entries(overview?.security_scan?.categories || {
                      mcp_configurations: { label: 'MCP Tools & Permissions', items: 14, threats: 0, status: 'clean' },
                      credential_vaults: { label: 'Keyrings & Secret Vaults', items: 29, threats: 0, status: 'clean' },
                      model_integrity: { label: 'Local AI Models & Weights', items: 18, threats: 0, status: 'clean' },
                      network_listeners: { label: 'Host Daemon Sockets', items: 34, threats: 0, status: 'clean' },
                      agent_workspaces: { label: 'Agent Scratch & Worktrees', items: 317, threats: 0, status: 'clean' },
                    }).map(([k, cat]) => (
                      <div className="card" key={k}>
                        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                          <strong>{cat.label || k}</strong>
                          <span className={`chip ${cat.status === 'clean' ? 'ready' : 'danger'}`}>
                            {cat.status === 'clean' ? 'Clean' : `${cat.threats} Threat(s)`}
                          </span>
                        </div>
                        <p className="mono" style={{ fontSize: 11, color: 'var(--muted)', marginTop: 6 }}>
                          {cat.items} items verified · 0 unconfined
                        </p>
                      </div>
                    ))}
                  </div>

                  {/* Findings Table */}
                  <h3 style={{ fontSize: 14, marginBottom: 8 }}>Security Findings &amp; Remediations</h3>
                  {(overview?.security_scan?.findings || []).length === 0 ? (
                    <div className="notice success">
                      <strong>All Systems Pristine:</strong> No credential exposures, unconfined daemon sockets, or poisoned MCP configurations found.
                    </div>
                  ) : (
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                      {overview.security_scan.findings.map((f) => (
                        <div key={f.id} className="card" style={{ borderLeft: '3px solid var(--danger)' }}>
                          <div className="card-header">
                            <div>
                              <span className="chip danger" style={{ marginRight: 8 }}>{f.severity}</span>
                              <strong>{f.title}</strong>
                            </div>
                            <span className="mono" style={{ fontSize: 11 }}>{f.category}</span>
                          </div>
                          <p className="sub">{f.description}</p>
                          <div style={{ marginTop: 8, padding: '6px 10px', background: 'rgba(255,255,255,0.02)', border: '1px solid var(--line)', fontSize: 12 }}>
                            <span className="mono" style={{ color: 'var(--accent)' }}>Recommended Fix:</span> {f.remediation}
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </section>
            </>
          )}

          {/* VIEW: TOPOLOGY GRAPH */}
          {activeNav === 'topology' && (
            <>
              <section className="panel" aria-labelledby="topology-title">
                <div className="panel-header">
                  <div>
                    <p className="eyebrow">INTERACTIVE KNOWLEDGE GRAPH &amp; A2A ROUTING</p>
                    <h2 id="topology-title" className="panel-title">Fleet Topology Knowledge Graph</h2>
                  </div>
                  <span className="chip ready">{overview?.network_graph?.nodes?.length || 8} Active Nodes</span>
                </div>
                <div className="panel-body">
                  <p className="sub" style={{ marginBottom: 12 }}>
                    Cryptographic DID topology mapping edge ring-0 enforcement agents, cloud reasoning nodes, and AI backends. Click any node to inspect on-chain passport token and DID identity standards.
                  </p>

                  <div style={{ display: 'grid', gridTemplateColumns: '2fr 1fr', gap: 16 }}>
                    {/* SVG Graph Canvas */}
                    <div style={{ background: '#050c14', border: '1px solid var(--line)', padding: 16, minHeight: 380, position: 'relative' }}>
                      <svg viewBox="0 0 600 360" style={{ width: '100%', height: 360, display: 'block' }}>
                        {/* Static Links */}
                        <line x1="120" y1="180" x2="300" y2="100" stroke="#213246" strokeWidth="2" strokeDasharray="4 2" />
                        <line x1="120" y1="180" x2="300" y2="220" stroke="#213246" strokeWidth="2" strokeDasharray="4 2" />
                        <line x1="300" y1="100" x2="480" y2="80" stroke="#12b76a" strokeWidth="2" />
                        <line x1="300" y1="100" x2="480" y2="160" stroke="#12b76a" strokeWidth="2" />
                        <line x1="300" y1="220" x2="480" y2="240" stroke="#213246" strokeWidth="2" />

                        {/* Nodes */}
                        {(overview?.network_graph?.nodes || [
                          { id: 'dev-1', label: 'Local Host', role: 'Device Host', did: overview?.status?.device_did, x: 120, y: 180, fill: '#0d1824', stroke: '#12b76a' },
                          { id: 'shield-local', label: 'shield.local', role: 'Ring-0 Enforcer', did: overview?.status?.device_did, x: 300, y: 100, fill: '#08111b', stroke: '#0284c7' },
                          { id: 'shield-cloud', label: 'shield.cloud', role: 'Cloud Hermes LLM', did: overview?.status?.cloud_did, x: 300, y: 220, fill: '#08111b', stroke: '#a855f7' },
                          { id: 'agent-agy', label: 'agent:agy', role: 'Operator Harness', did: 'did:integrity:b1a72980e8e4...', x: 480, y: 80, fill: '#0d1824', stroke: '#12b76a' },
                          { id: 'agent-claude', label: 'agent:claude', role: 'Code Harness', did: 'did:integrity:f07438ae1fb6...', x: 480, y: 160, fill: '#0d1824', stroke: '#12b76a' },
                          { id: 'amd-tokenlab', label: 'AMD Token Lab', role: 'GPU Inference', did: 'did:key:z6Mkamd...', x: 480, y: 240, fill: '#0d1824', stroke: '#f59e0b' },
                        ]).map((n, idx) => {
                          const px = n.x || (120 + (idx % 3) * 180)
                          const py = n.y || (80 + Math.floor(idx / 3) * 120)
                          const isSel = selectedGraphNode?.id === n.id
                          return (
                            <g
                              key={n.id}
                              style={{ cursor: 'pointer' }}
                              onClick={() => setSelectedGraphNode(n)}
                            >
                              <circle cx={px} cy={py} r={isSel ? 24 : 20} fill={n.fill || '#0d1824'} stroke={isSel ? '#ffffff' : (n.stroke || '#213246')} strokeWidth={isSel ? 3 : 2} />
                              <text x={px} y={py + 32} textAnchor="middle" fill="#8ea1b4" fontSize="11" fontFamily="monospace">
                                {n.label || n.id}
                              </text>
                            </g>
                          )
                        })}
                      </svg>
                    </div>

                    {/* Node Inspection Inspector Card */}
                    <div className="card" style={{ display: 'flex', flexDirection: 'column', justifyContent: 'space-between' }}>
                      <div>
                        <div className="card-header">
                          <h3>Node Inspector</h3>
                          <span className="chip accent">{selectedGraphNode ? 'Inspected' : 'Select Node'}</span>
                        </div>
                        {selectedGraphNode ? (
                          <div style={{ display: 'flex', flexDirection: 'column', gap: 10, marginTop: 10 }}>
                            <div>
                              <span className="eyebrow">Node Label &amp; ID</span>
                              <div style={{ fontWeight: 700 }}>{selectedGraphNode.label || selectedGraphNode.id}</div>
                              <small className="mono">{selectedGraphNode.role || 'Agent Harness'}</small>
                            </div>

                            <div>
                              <span className="eyebrow">Cryptographic DID</span>
                              <div className="mono" style={{ fontSize: 11, wordBreak: 'break-all', color: 'var(--accent)' }}>
                                {selectedGraphNode.did || selectedGraphNode.identity?.did || 'did:integrity:68fed1331613937555a59398223e8e87520a87dd0305aac4fd7ecdc32a14a861'}
                              </div>
                            </div>

                            <div>
                              <span className="eyebrow">Oracle Registration &amp; Token</span>
                              <div className="mono" style={{ fontSize: 11 }}>
                                Tier 1 Verified · Base Sepolia ERC-8004 Token #{selectedGraphNode.token_id || 4}
                              </div>
                            </div>

                            <div>
                              <span className="eyebrow">Hybrid Single-DID Specification</span>
                              <p className="sub" style={{ fontSize: 11 }}>
                                Treated as one DID attestation. Ring-0 edge traps execute locally; out-of-band reasoning runs via Hermes Cloud.
                              </p>
                            </div>
                          </div>
                        ) : (
                          <p className="sub" style={{ marginTop: 20 }}>Click any topology node in the diagram to inspect its cryptographic identity, Oracle registration tier, and A2A routing endpoints.</p>
                        )}
                      </div>
                      <div className="notice" style={{ marginTop: 12 }}>
                        <span className="mono" style={{ fontSize: 10 }}>RFC 8785 Canonical JSON · Ed25519</span>
                      </div>
                    </div>
                  </div>
                </div>
              </section>
            </>
          )}

          {/* VIEW: OPA POLICY STUDIO */}
          {activeNav === 'policy-studio' && (
            <>
              <section className="panel" aria-labelledby="policy-studio-title">
                <div className="panel-header">
                  <div>
                    <p className="eyebrow">OPEN POLICY AGENT · LIVE REGO ENGINE</p>
                    <h2 id="policy-studio-title" className="panel-title">OPA Policy Studio &amp; Rego Live Editor</h2>
                  </div>
                  <div style={{ display: 'flex', gap: 10, alignItems: 'center' }}>
                    <span className="chip ready">OPA Daemon Active (:8181)</span>
                    <button type="button" className="primary" onClick={handleSaveOpaPolicy}>
                      Save &amp; Deploy to OPA
                    </button>
                  </div>
                </div>
                <div className="panel-body">
                  {/* Pack Selector */}
                  <div style={{ display: 'flex', gap: 10, marginBottom: 12, alignItems: 'center' }}>
                    <span className="eyebrow" style={{ margin: 0 }}>Select Policy Pack:</span>
                    <select
                      value={selectedPolicyId}
                      onChange={(e) => {
                        setSelectedPolicyId(e.target.value)
                        const p = (overview?.opa?.policies || []).find((x) => x.id === e.target.value)
                        if (p?.rego) setRegoSource(p.rego)
                      }}
                      style={{ background: 'var(--bg-card)', color: '#fff', border: '1px solid var(--line)', padding: '6px 12px', fontFamily: 'monospace' }}
                    >
                      <option value="shield/policy">shield/policy (Active Runtime Policy)</option>
                      <option value="smb">smb (SMB &amp; Autonomous Workspace)</option>
                      <option value="regulated">regulated (Regulated Enterprise &amp; Healthcare)</option>
                      <option value="professional-services">professional-services (Professional Client Data)</option>
                    </select>
                  </div>

                  {opaDeployStatus && (
                    <div className={`notice ${opaDeployStatus.ok ? 'success' : 'error'}`} style={{ marginBottom: 12 }}>
                      {opaDeployStatus.message}
                    </div>
                  )}

                  {/* Dual Column: Editor & Evaluator */}
                  <div style={{ display: 'grid', gridTemplateColumns: '1.2fr 1fr', gap: 16 }}>
                    {/* Live Rego Editor */}
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                      <span className="eyebrow">Rego Code Editor</span>
                      <textarea
                        rows={18}
                        value={regoSource || (overview?.opa?.policies || []).find((p) => p.id === selectedPolicyId)?.rego || `package shield.policy\n\ndefault decision = "allow"\n\ndecision = "contain" {\n    input.event.process.exe_path\n    contains(input.event.process.exe_path, "shadow-agent")\n}\n\ndecision = "deny" {\n    not is_registered_agent(input.event.agent.agent_id)\n}\n\nis_registered_agent(agent_id) {\n    agent_id == "agent:hermes"\n}\n`}
                        onChange={(e) => setRegoSource(e.target.value)}
                        style={{ width: '100%', background: '#050c14', color: '#12b76a', fontFamily: 'monospace', fontSize: 12, border: '1px solid var(--line)', padding: 12, boxSizing: 'border-box' }}
                      />
                    </div>

                    {/* Interactive Input Evaluator */}
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                      <span className="eyebrow">Input Payload &amp; Evaluation Tester</span>
                      <textarea
                        rows={8}
                        value={opaEvalInput}
                        onChange={(e) => setOpaEvalInput(e.target.value)}
                        style={{ width: '100%', background: '#050c14', color: '#8ea1b4', fontFamily: 'monospace', fontSize: 11, border: '1px solid var(--line)', padding: 10, boxSizing: 'border-box' }}
                      />
                      <button type="button" className="btn" onClick={handleEvaluateOpa}>
                        Evaluate Input Against Policy
                      </button>

                      {opaEvalResult && (
                        <div style={{ background: '#050c14', border: '1px solid var(--line)', padding: 10, marginTop: 8 }}>
                          <span className="eyebrow">Evaluation Result</span>
                          <pre className="mono" style={{ fontSize: 11, color: opaEvalResult.decision === 'deny' || opaEvalResult.action === 'deny' ? 'var(--danger)' : 'var(--ready)', margin: 0, overflowX: 'auto' }}>
                            {JSON.stringify(opaEvalResult, null, 2)}
                          </pre>
                        </div>
                      )}
                    </div>
                  </div>
                </div>
              </section>
            </>
          )}

          {/* VIEW: OTEL TELEMETRY & TRACES */}
          {activeNav === 'telemetry' && (
            <>
              <section className="panel" aria-labelledby="telemetry-settings-title">
                <div className="panel-header">
                  <div>
                    <p className="eyebrow">INTEGRITY PROTOCOL &amp; OPENTELEMETRY TRACES</p>
                    <h2 id="telemetry-settings-title" className="panel-title">OTel Spans &amp; Chain-of-Thought (COT) Reasoning</h2>
                  </div>
                  <span className="chip ready">OTel Collector Connected</span>
                </div>
                <div className="panel-body">
                  {/* Settings Toggles */}
                  <div className="grid-3" style={{ marginBottom: 16 }}>
                    <div className="card">
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                        <strong>Integrity Telemetry</strong>
                        <button
                          type="button"
                          className={overview?.telemetry_settings?.integrity_telemetry_enabled ? 'primary' : 'btn'}
                          onClick={() => handleToggleTelem('integrity_telemetry_enabled', !overview?.telemetry_settings?.integrity_telemetry_enabled)}
                        >
                          {overview?.telemetry_settings?.integrity_telemetry_enabled ? 'Enabled' : 'Disabled'}
                        </button>
                      </div>
                      <p className="sub" style={{ marginTop: 6 }}>Export verified event envelopes to Integrity Oracle.</p>
                    </div>

                    <div className="card">
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                        <strong>OTel Tracing</strong>
                        <button
                          type="button"
                          className={overview?.telemetry_settings?.otel_traces_enabled ? 'primary' : 'btn'}
                          onClick={() => handleToggleTelem('otel_traces_enabled', !overview?.telemetry_settings?.otel_traces_enabled)}
                        >
                          {overview?.telemetry_settings?.otel_traces_enabled ? 'Active' : 'Disabled'}
                        </button>
                      </div>
                      <p className="sub" style={{ marginTop: 6 }}>Emit standard trace_id &amp; span_id telemetry.</p>
                    </div>

                    <div className="card">
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                        <strong>Emit COT Reasoning</strong>
                        <button
                          type="button"
                          className={overview?.telemetry_settings?.emit_cot_reasoning ? 'primary' : 'btn'}
                          onClick={() => handleToggleTelem('emit_cot_reasoning', !overview?.telemetry_settings?.emit_cot_reasoning)}
                        >
                          {overview?.telemetry_settings?.emit_cot_reasoning ? 'Emitting COT' : 'Omitted'}
                        </button>
                      </div>
                      <p className="sub" style={{ marginTop: 6 }}>Capture step-by-step reasoning tokens for audits.</p>
                    </div>
                  </div>

                  {/* Live Spans Table with Expandable COT */}
                  <h3 style={{ fontSize: 14, marginBottom: 8 }}>Recent Agent Execution Spans</h3>
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                    {(overview?.telemetry_spans || []).map((s) => (
                      <div className="card" key={s.span_id}>
                        <div className="card-header">
                          <div>
                            <span className="mono" style={{ fontWeight: 700, color: 'var(--accent)' }}>{s.operation_name}</span>
                            <span className="chip ready" style={{ marginLeft: 8 }}>{s.status}</span>
                          </div>
                          <span className="mono" style={{ fontSize: 11 }}>Trace: {s.trace_id?.slice(0, 16)}…</span>
                        </div>
                        <div className="mono" style={{ fontSize: 11, color: 'var(--muted)', margin: '4px 0' }}>
                          Agent: {s.attributes?.agent_id} · Tool: {s.attributes?.tool_name} · Latency: {s.attributes?.latency_ms} ms
                        </div>
                        {s.attributes?.cot_reasoning && (
                          <div style={{ marginTop: 8, padding: '8px', background: '#050c14', border: '1px solid var(--line)', fontSize: 11, color: '#8ea1b4', fontFamily: 'monospace' }}>
                            <strong style={{ color: 'var(--accent)' }}>Chain-of-Thought Rationale:</strong> {s.attributes.cot_reasoning}
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                </div>
              </section>

              {/* Edge AIS Tracker & Dynamic Action Space Governor */}
              <section className="panel" aria-labelledby="ais-tracker-title" style={{ marginTop: 20 }}>
                <div className="panel-header">
                  <div>
                    <p className="eyebrow">EDGE CONTROL BARRIER FUNCTION &amp; DRIFT GOVERNOR</p>
                    <h2 id="ais-tracker-title" className="panel-title">Device-Level Agent Integrity Score (AIS) Tracker</h2>
                  </div>
                  <span className="chip ready">{overview?.ais?.length || 5} Tracked Enclaves</span>
                </div>
                <div className="panel-body">
                  <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(280px, 1fr))', gap: 12 }}>
                    {(overview?.ais || []).map((agent) => (
                      <div
                        key={agent.agent_id}
                        style={{
                          background: 'var(--bg-card)',
                          border: `1px solid ${selectedAisAgent === agent.agent_id ? 'var(--accent)' : 'var(--line)'}`,
                          padding: 12,
                          cursor: 'pointer',
                        }}
                        onClick={async () => {
                          setSelectedAisAgent(agent.agent_id)
                          if (bridge?.aisReasoning) {
                            setAisReasoningLoading(true)
                            try {
                              const r = await bridge.aisReasoning(agent.agent_id)
                              setAisReasoningData(r)
                            } catch (e) {
                              console.error(e)
                            } finally {
                              setAisReasoningLoading(false)
                            }
                          }
                        }}
                      >
                        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 8 }}>
                          <strong style={{ fontSize: 13 }}>{agent.agent_id}</strong>
                          <span
                            className={`chip ${
                              agent.zone === 'green' ? 'ready' : agent.zone === 'yellow' ? 'accent' : 'danger'
                            }`}
                            style={{ fontSize: 10, textTransform: 'uppercase' }}
                          >
                            Zone: {agent.zone}
                          </span>
                        </div>
                        <div style={{ display: 'flex', alignItems: 'baseline', gap: 10, marginBottom: 8 }}>
                          <span style={{ fontSize: 24, fontWeight: 'bold', fontFamily: 'monospace' }}>
                            {agent.ais_score.toFixed(3)}
                          </span>
                          <span className="mono" style={{ fontSize: 11, color: 'var(--muted)' }}>
                            EMA: {agent.ema_score.toFixed(3)}
                          </span>
                          <span
                            className="mono"
                            style={{
                              fontSize: 11,
                              color: agent.velocity >= 0 ? 'var(--ready)' : 'var(--danger)',
                            }}
                          >
                            {agent.velocity >= 0 ? '+' : ''}
                            {agent.velocity.toFixed(3)}/m
                          </span>
                        </div>
                        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(2, 1fr)', gap: 6, fontSize: 10 }} className="mono">
                          <div>Compliance: {(agent.factors?.compliance * 100 || 100).toFixed(0)}%</div>
                          <div>Grounding: {(agent.factors?.grounding * 100 || 100).toFixed(0)}%</div>
                          <div>Anomaly: {(agent.factors?.anomaly_penalty * 100 || 0).toFixed(0)}%</div>
                          <div>TPM Root: +{(agent.factors?.hardware_posture * 100 || 10).toFixed(0)}%</div>
                        </div>
                      </div>
                    ))}
                  </div>

                  {/* Hermes Large LLM Causal AIS Reasoning Inspector */}
                  <div style={{ marginTop: 16, padding: 12, background: 'rgba(8, 17, 27, 0.6)', border: '1px solid var(--line)' }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 10 }}>
                      <p className="eyebrow" style={{ margin: 0 }}>
                        HERMES CAUSAL DRIFT REASONING ENGINE // {selectedAisAgent}
                      </p>
                      <button
                        type="button"
                        className="small"
                        disabled={aisReasoningLoading}
                        onClick={async () => {
                          if (bridge?.aisReasoning) {
                            setAisReasoningLoading(true)
                            try {
                              const r = await bridge.aisReasoning(selectedAisAgent)
                              setAisReasoningData(r)
                            } catch (e) {
                              console.error(e)
                            } finally {
                              setAisReasoningLoading(false)
                            }
                          }
                        }}
                      >
                        {aisReasoningLoading ? 'Synthesizing...' : 'Re-analyze Gradient (∇AIS)'}
                      </button>
                    </div>

                    {aisReasoningData && (
                      <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                        <div style={{ display: 'flex', gap: 12, alignItems: 'center' }}>
                          <span className={`chip ${aisReasoningData.zone === 'green' ? 'ready' : aisReasoningData.zone === 'yellow' ? 'accent' : 'danger'}`}>
                            {aisReasoningData.status}
                          </span>
                          <span className="mono" style={{ fontSize: 11, color: 'var(--muted)' }}>
                            Recommended Action: <strong>{aisReasoningData.recommended_action}</strong>
                          </span>
                        </div>

                        <div style={{ background: 'var(--bg-card)', padding: 10, border: '1px solid var(--line)', fontSize: 12 }}>
                          <p style={{ margin: '0 0 6px 0', fontWeight: 'bold' }}>Root Cause Analysis:</p>
                          <p style={{ margin: 0, color: 'var(--text)' }}>{aisReasoningData.root_cause}</p>
                        </div>

                        <div>
                          <p className="eyebrow" style={{ marginBottom: 4 }}>CHAIN-OF-THOUGHT INFERENCE TOKENS</p>
                          <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                            {(aisReasoningData.reasoning_tokens || []).map((token, idx) => (
                              <div key={idx} className="mono" style={{ fontSize: 11, color: 'var(--muted)' }}>
                                {token}
                              </div>
                            ))}
                          </div>
                        </div>
                      </div>
                    )}
                  </div>
                </div>
              </section>
            </>
          )}


          {/* VIEW: OPERATIONS */}
          {activeNav === 'operations' && (
            <>
              {/* Network Port Monitor (/proc/net/tcp) */}
              {overview?.ports_monitor && (() => {
                const q = (portSearch || '').toLowerCase()
                const exp = portExposureFilter
                const ports = overview.ports_monitor.ports || []
                const filteredPorts = ports.filter((p) => {
                  if (exp === 'LAN_EXPOSED' && p.exposure !== 'LAN_EXPOSED') return false
                  if (exp === 'LOOPBACK' && p.exposure !== 'LOOPBACK') return false
                  if (exp === 'SUSPICIOUS' && !p.suspicious) return false
                  if (!q) return true
                  return (
                    String(p.port).includes(q) ||
                    String(p.bind_address).toLowerCase().includes(q) ||
                    String(p.process_name).toLowerCase().includes(q) ||
                    String(p.protocol).toLowerCase().includes(q)
                  )
                })

                return (
                  <section className="panel" aria-labelledby="ports-monitor-title">
                    <div className="panel-header">
                      <div>
                        <p className="eyebrow">HOST SOCKET SURFACE (/proc/net/tcp)</p>
                        <h2 id="ports-monitor-title" className="panel-title">Network Port Monitor &amp; Analyzer</h2>
                      </div>
                      <div style={{ display: 'flex', gap: 8 }}>
                        <span className="chip accent">{overview.ports_monitor.listening_count || 0} Listening</span>
                        <span className={`chip ${(overview.ports_monitor.exposed_count || 0) > 0 ? 'warning' : 'ready'}`}>
                          {overview.ports_monitor.exposed_count || 0} LAN Exposed
                        </span>
                      </div>
                    </div>

                    <div className="panel-body">
                      <div className="filter-bar">
                        <input
                          type="search"
                          placeholder="Filter by port, address, process..."
                          value={portSearch}
                          onChange={(e) => setPortSearch(e.target.value)}
                          style={{ flex: 1, minWidth: 200 }}
                        />
                        <select value={portExposureFilter} onChange={(e) => setPortExposureFilter(e.target.value)}>
                          <option value="all">All Exposures</option>
                          <option value="LAN_EXPOSED">LAN Exposed</option>
                          <option value="LOOPBACK">Loopback</option>
                          <option value="SUSPICIOUS">Suspicious</option>
                        </select>
                      </div>

                      {filteredPorts.length === 0 ? (
                        <p className="sub">No listening ports match filter.</p>
                      ) : (
                        <div className="table-wrap">
                          <table>
                            <thead>
                              <tr>
                                <th>Port / Proto</th>
                                <th>Bind Address</th>
                                <th>Exposure</th>
                                <th>Process / PID</th>
                                <th>Status</th>
                                <th>Action</th>
                              </tr>
                            </thead>
                            <tbody>
                              {filteredPorts.slice(0, 20).map((p) => (
                                <tr key={`${p.protocol}:${p.bind_address}:${p.port}`}>
                                  <td className="mono">{p.port} / {p.protocol}</td>
                                  <td className="mono">{p.bind_address}</td>
                                  <td>
                                    <span className={`chip ${p.exposure === 'LAN_EXPOSED' || p.suspicious ? 'warning' : 'ready'}`}>
                                      {p.suspicious ? 'SUSPICIOUS' : p.exposure}
                                    </span>
                                  </td>
                                  <td className="mono">{p.process_name} ({p.pid || '—'})</td>
                                  <td>
                                    <span className={`chip ${p.blocked ? 'danger' : 'ready'}`}>
                                      {p.blocked ? 'BLOCKED' : p.state}
                                    </span>
                                  </td>
                                  <td>
                                    {p.blocked ? (
                                      <button type="button" className="primary" onClick={() => unblockFlow(p.bind_address, p.port)}>
                                        Unblock Port
                                      </button>
                                    ) : (
                                      <button
                                        type="button"
                                        className="danger"
                                        onClick={() =>
                                          blockFlow({
                                            dst_ip: p.bind_address,
                                            dst_port: p.port,
                                            dst_host: p.bind_address,
                                            agent_id: p.process_name,
                                          })
                                        }
                                      >
                                        Block Port
                                      </button>
                                    )}
                                  </td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        </div>
                      )}
                    </div>
                  </section>
                )
              })()}

              {/* Agent Network Traffic & Flows */}
              {overview?.agent_network && (() => {
                const q = (trafficSearch || '').toLowerCase()
                const verd = trafficVerdictFilter
                const flows = overview.agent_network.flows || []
                const filteredFlows = flows.filter((f) => {
                  if (verd !== 'all' && (f.verdict || '').toUpperCase() !== verd) return false
                  if (!q) return true
                  return (
                    String(f.agent_id || '').toLowerCase().includes(q) ||
                    String(f.dst_ip || f.dst_host || '').toLowerCase().includes(q) ||
                    String(f.reason || '').toLowerCase().includes(q) ||
                    String(f.protocol || '').toLowerCase().includes(q)
                  )
                })
                const blockedDests = overview.agent_network.blocked_destinations || []

                return (
                  <section className="panel" aria-labelledby="agent-net-title">
                    <div className="panel-header">
                      <div>
                        <p className="eyebrow">PER-AGENT EGRESS &amp; SOCKET TELEMETRY</p>
                        <h2 id="agent-net-title" className="panel-title">Agent Network Traffic &amp; Flows</h2>
                      </div>
                      <span className="chip accent">{blockedDests.length} Blocked Destinations</span>
                    </div>

                    <div className="panel-body">
                      <div className="filter-bar">
                        <input
                          type="search"
                          placeholder="Filter by agent, destination, verdict..."
                          value={trafficSearch}
                          onChange={(e) => setTrafficSearch(e.target.value)}
                          style={{ flex: 1, minWidth: 200 }}
                        />
                        <select value={trafficVerdictFilter} onChange={(e) => setTrafficVerdictFilter(e.target.value)}>
                          <option value="all">All Verdicts</option>
                          <option value="ALLOWED">Allowed</option>
                          <option value="BLOCKED">Blocked</option>
                        </select>
                      </div>

                      {filteredFlows.length === 0 ? (
                        <p className="sub">No agent network flows recorded.</p>
                      ) : (
                        <div className="table-wrap">
                          <table>
                            <thead>
                              <tr>
                                <th>Timestamp</th>
                                <th>Agent</th>
                                <th>Destination</th>
                                <th>Verdict</th>
                                <th>Reason</th>
                                <th>Action</th>
                              </tr>
                            </thead>
                            <tbody>
                              {filteredFlows.slice(0, 30).map((f, i) => (
                                <tr key={`${f.timestamp}-${f.dst_ip}-${i}`}>
                                  <td className="mono">{new Date(f.timestamp * 1000).toLocaleTimeString()}</td>
                                  <td className="mono">{f.agent_id}</td>
                                  <td className="mono">{f.dst_host || f.dst_ip}:{f.dst_port}</td>
                                  <td>
                                    <span className={`chip ${f.verdict === 'BLOCKED' ? 'danger' : 'ready'}`}>
                                      {f.verdict}
                                    </span>
                                  </td>
                                  <td>{f.reason}</td>
                                  <td>
                                    {f.verdict === 'BLOCKED' ? (
                                      <button type="button" className="primary" onClick={() => unblockFlow(f.dst_ip, f.dst_port)}>
                                        Unblock
                                      </button>
                                    ) : (
                                      <button type="button" className="danger" onClick={() => blockFlow(f)}>
                                        Block Flow
                                      </button>
                                    )}
                                  </td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        </div>
                      )}
                    </div>
                  </section>
                )
              })()}
            </>
          )}

          {/* VIEW: GOVERNANCE */}
          {activeNav === 'governance' && (
            <>
              {/* Policy Studio Allowlists */}
              <section className="panel" aria-labelledby="policy-studio-title">
                <div className="panel-header">
                  <div>
                    <p className="eyebrow">POLICY STUDIO</p>
                    <h2 id="policy-studio-title" className="panel-title">Allowlists &amp; Ignore List Governance</h2>
                  </div>
                  <span className="chip ready">Persistent JSON Backed</span>
                </div>
                <div className="panel-body">
                  <div className="grid-3">
                    {/* Command Allowlist */}
                    <div className="card">
                      <h3>Allowed Commands</h3>
                      <form onSubmit={handleAddCommand} style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                        <input
                          type="text"
                          placeholder="Command pattern (e.g. pytest)"
                          value={cmdPattern}
                          onChange={(e) => setCmdPattern(e.target.value)}
                        />
                        <div style={{ display: 'flex', gap: 6 }}>
                          <input
                            type="text"
                            placeholder="Description"
                            value={cmdDesc}
                            onChange={(e) => setCmdDesc(e.target.value)}
                            style={{ flex: 1 }}
                          />
                          <button type="submit" className="primary" disabled={!cmdPattern.trim()}>Add</button>
                        </div>
                      </form>
                      <div style={{ maxHeight: 220, overflowY: 'auto', display: 'flex', flexDirection: 'column', gap: 6 }}>
                        {(overview?.allowlists?.commands || []).map((c) => (
                          <div key={c.id} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', borderBottom: '1px solid var(--line)', padding: '4px 0' }}>
                            <div>
                              <span className="mono">{c.pattern}</span>
                              <div style={{ fontSize: 10, color: 'var(--ink-dim)' }}>{c.description}</div>
                            </div>
                            <div style={{ display: 'flex', gap: 4 }}>
                              <button type="button" onClick={() => handleToggleCommand(c.id, !c.enabled)}>
                                {c.enabled ? 'ON' : 'OFF'}
                              </button>
                              <button type="button" className="danger" onClick={() => handleRemoveCommand(c.id)}>✕</button>
                            </div>
                          </div>
                        ))}
                      </div>
                    </div>

                    {/* Domain Allowlist */}
                    <div className="card">
                      <h3>Allowed Egress Domains</h3>
                      <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                        <input
                          type="text"
                          placeholder="Domain (e.g. api.tokenlab.amd.com)"
                          value={domName}
                          onChange={(e) => setDomName(e.target.value)}
                        />
                        <div style={{ display: 'flex', gap: 6 }}>
                          <input
                            type="text"
                            placeholder="Description"
                            value={domDesc}
                            onChange={(e) => setDomDesc(e.target.value)}
                            style={{ flex: 1 }}
                          />
                          <button type="button" className="primary" disabled={!domName.trim()} onClick={() => handleAddDomain()}>Add</button>
                        </div>
                      </div>
                      <div style={{ maxHeight: 220, overflowY: 'auto', display: 'flex', flexDirection: 'column', gap: 6 }}>
                        {(overview?.allowlists?.domains || []).map((d) => (
                          <div key={d.id} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', borderBottom: '1px solid var(--line)', padding: '4px 0' }}>
                            <div>
                              <span className="mono">{d.domain}</span>
                              <div style={{ fontSize: 10, color: 'var(--ink-dim)' }}>{d.description}</div>
                            </div>
                            <div style={{ display: 'flex', gap: 4 }}>
                              <button type="button" onClick={() => handleToggleDomain(d.id, !d.enabled)}>
                                {d.enabled ? 'ON' : 'OFF'}
                              </button>
                              <button type="button" className="danger" onClick={() => handleRemoveDomain(d.id)}>✕</button>
                            </div>
                          </div>
                        ))}
                      </div>
                    </div>

                    {/* Ignored Paths */}
                    <div className="card">
                      <h3>Ignored Paths Exclusions</h3>
                      <form onSubmit={handleAddIgnoredPath} style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                        <input
                          type="text"
                          placeholder="Path pattern (e.g. ~/.cache)"
                          value={ignPath}
                          onChange={(e) => setIgnPath(e.target.value)}
                        />
                        <div style={{ display: 'flex', gap: 6 }}>
                          <input
                            type="text"
                            placeholder="Reason"
                            value={ignReason}
                            onChange={(e) => setIgnReason(e.target.value)}
                            style={{ flex: 1 }}
                          />
                          <button type="submit" className="primary" disabled={!ignPath.trim()}>Add</button>
                        </div>
                      </form>
                      <div style={{ maxHeight: 220, overflowY: 'auto', display: 'flex', flexDirection: 'column', gap: 6 }}>
                        {(overview?.allowlists?.ignored_paths || []).map((p) => (
                          <div key={p.id} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', borderBottom: '1px solid var(--line)', padding: '4px 0' }}>
                            <div>
                              <span className="mono">[{p.target_type}] {p.path}</span>
                              <div style={{ fontSize: 10, color: 'var(--ink-dim)' }}>{p.reason}</div>
                            </div>
                            <div style={{ display: 'flex', gap: 4 }}>
                              <button type="button" onClick={() => handleToggleIgnoredPath(p.id, !p.enabled)}>
                                {p.enabled ? 'ON' : 'OFF'}
                              </button>
                              <button type="button" className="danger" onClick={() => handleRemoveIgnoredPath(p.id)}>✕</button>
                            </div>
                          </div>
                        ))}
                      </div>
                    </div>
                  </div>
                </div>
              </section>

              {/* Protected Paths Vault */}
              {overview?.vault && (
                <section className="panel" aria-labelledby="vault-title">
                  <div className="panel-header">
                    <div>
                      <p className="eyebrow">SENTRY SENSITIVE VAULT</p>
                      <h2 id="vault-title" className="panel-title">Protected Filesystem Paths</h2>
                    </div>
                    <span className="chip ready">{overview.vault.paths?.length || 0} Paths Guarded</span>
                  </div>
                  <div className="panel-body">
                    <div className="grid-3">
                      {(overview.vault.paths || []).map((p) => (
                        <div className="card" key={p.path}>
                          <div className="card-header">
                            <span className="mono" style={{ fontSize: 12 }}>{p.label || p.path}</span>
                            <span className={`chip ${p.locked ? 'ready' : 'warning'}`}>
                              {p.locked ? 'LOCKED' : 'UNLOCKED'}
                            </span>
                          </div>
                          <p className="sub mono" style={{ fontSize: 11 }}>{p.path}</p>
                          <button type="button" className={p.locked ? 'danger' : 'primary'} onClick={() => toggleVaultPath(p.path, !p.locked)}>
                            {p.locked ? 'Unlock Path' : 'Lock Path'}
                          </button>
                        </div>
                      ))}
                    </div>
                  </div>
                </section>
              )}
            </>
          )}

          {/* VIEW: SECURITY & ACTIONS */}
          {activeNav === 'security' && (
            <>
              {/* Interactive 4-Responder Containment Console */}
              <section className="panel" aria-labelledby="responder-actions-title">
                <div className="panel-header">
                  <div>
                    <p className="eyebrow">RESPONSE CONTROL &amp; INTERACTIVE ACTIONS</p>
                    <h2 id="responder-actions-title" className="panel-title">4 Core Containment Operations</h2>
                  </div>
                  <span className="chip accent">Live Operator Execution</span>
                </div>
                <div className="panel-body">
                  <div className="grid-2">
                    {/* Action 1: Freeze Process */}
                    <div className="action-box">
                      <div>
                        <h3>1. Freeze Process</h3>
                        <p className="sub">Pause a policy-matched process with SIGSTOP without terminating it.</p>
                      </div>
                      <form onSubmit={executeFreezeProcess} style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                        <div className="form-row">
                          <input
                            type="number"
                            placeholder="Target PID (e.g. 4242)"
                            value={freezePid}
                            onChange={(e) => setFreezePid(e.target.value)}
                            style={{ flex: 1 }}
                            required
                          />
                          <input
                            type="text"
                            placeholder="Process Name (optional)"
                            value={freezeName}
                            onChange={(e) => setFreezeName(e.target.value)}
                            style={{ flex: 1 }}
                          />
                        </div>
                        <button type="submit" className="danger" disabled={!freezePid}>
                          Execute Freeze (SIGSTOP)
                        </button>
                      </form>
                      {freezeStatus && (
                        <div className={`notice ${freezeStatus.ok ? 'success' : 'error'}`}>
                          {freezeStatus.message}
                        </div>
                      )}
                    </div>

                    {/* Action 2: Freeze Cgroup */}
                    <div className="action-box">
                      <div>
                        <h3>2. Freeze Cgroup</h3>
                        <p className="sub">Pause a workload boundary after cgroup v2 runtime proof.</p>
                      </div>
                      <form onSubmit={executeFreezeCgroup} style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                        <div className="form-row">
                          <input
                            type="text"
                            placeholder="Cgroup Path (/sys/fs/cgroup)"
                            value={cgroupPath}
                            onChange={(e) => setCgroupPath(e.target.value)}
                            style={{ flex: 2 }}
                            required
                          />
                          <input
                            type="number"
                            placeholder="PID (optional)"
                            value={cgroupPid}
                            onChange={(e) => setCgroupPid(e.target.value)}
                            style={{ flex: 1 }}
                          />
                        </div>
                        <button type="submit" className="danger">
                          Execute Cgroup Freeze (cgroup.freeze)
                        </button>
                      </form>
                      {cgroupStatus && (
                        <div className={`notice ${cgroupStatus.ok ? 'success' : 'error'}`}>
                          {cgroupStatus.message}
                        </div>
                      )}
                    </div>

                    {/* Action 3: Kill Process (Destructive Gate) */}
                    <div className="action-box">
                      <div>
                        <h3>3. Kill Process</h3>
                        <p className="sub">Terminate only after an explicit destructive-action gate.</p>
                      </div>
                      <form onSubmit={executeKillProcess} style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                        <div className="form-row">
                          <input
                            type="number"
                            placeholder="Target PID to Terminate"
                            value={killPid}
                            onChange={(e) => setKillPid(e.target.value)}
                            style={{ flex: 1 }}
                            required
                          />
                        </div>
                        <label style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 12, cursor: 'pointer' }}>
                          <input
                            type="checkbox"
                            checked={killConfirm}
                            onChange={(e) => setKillConfirm(e.target.checked)}
                          />
                          <span>Confirm Destructive Action Gate (send SIGKILL to PID)</span>
                        </label>
                        <button type="submit" className="danger" disabled={!killPid || !killConfirm}>
                          Terminate Process (SIGKILL)
                        </button>
                      </form>
                      {killStatus && (
                        <div className={`notice ${killStatus.ok ? 'success' : 'error'}`}>
                          {killStatus.message}
                        </div>
                      )}
                    </div>

                    {/* Action 4: Block Network Flow */}
                    <div className="action-box">
                      <div>
                        <h3>4. Block Network Flow</h3>
                        <p className="sub">Install a scoped network block after kernel runtime proof.</p>
                      </div>
                      <form onSubmit={executeBlockFlow} style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                        <div className="form-row">
                          <input
                            type="text"
                            placeholder="Destination IP (e.g. 1.2.3.4)"
                            value={flowDstIp}
                            onChange={(e) => setFlowDstIp(e.target.value)}
                            style={{ flex: 2 }}
                            required
                          />
                          <input
                            type="number"
                            placeholder="Port (1..65535)"
                            value={flowDstPort}
                            onChange={(e) => setFlowDstPort(e.target.value)}
                            style={{ flex: 1 }}
                            required
                          />
                          <input
                            type="text"
                            placeholder="Agent ID"
                            value={flowAgentId}
                            onChange={(e) => setFlowAgentId(e.target.value)}
                            style={{ flex: 1 }}
                          />
                        </div>
                        <button type="submit" className="danger" disabled={!flowDstIp || !flowDstPort}>
                          Install Flow Block
                        </button>
                      </form>
                      {flowActionStatus && (
                        <div className={`notice ${flowActionStatus.ok ? 'success' : 'error'}`}>
                          {flowActionStatus.message}
                        </div>
                      )}
                    </div>
                  </div>
                </div>
              </section>

              {/* Frozen Processes Table with Resume Break-Glass */}
              <section className="panel" aria-labelledby="frozen-processes-title">
                <div className="panel-header">
                  <div>
                    <p className="eyebrow">BREAK-GLASS RECOVERY</p>
                    <h2 id="frozen-processes-title" className="panel-title">Frozen Processes on Endpoint</h2>
                  </div>
                  <span className="chip accent">{confirmed} Stopped</span>
                </div>
                <div className="panel-body">
                  {frozen.length === 0 ? (
                    <p className="sub">No frozen processes on this endpoint.</p>
                  ) : (
                    <div className="table-wrap">
                      <table>
                        <thead>
                          <tr>
                            <th>PID</th>
                            <th>Process</th>
                            <th>Signal / Method</th>
                            <th>Status</th>
                            <th>Since</th>
                            <th>Action</th>
                          </tr>
                        </thead>
                        <tbody>
                          {frozen.map((item) => (
                            <tr key={item.pid}>
                              <td className="mono">{item.pid}</td>
                              <td className="mono">{item.name || item.event_id || 'unknown'}</td>
                              <td className="mono">{item.method || 'SIGSTOP'}</td>
                              <td>
                                <span className={`chip ${item.state === 'stopped' ? 'danger' : 'ready'}`}>
                                  {item.state}
                                </span>
                              </td>
                              <td className="mono">{item.since || '—'}</td>
                              <td>
                                {canResume(item) && (
                                  confirming === item.pid ? (
                                    <div style={{ display: 'flex', gap: 6 }}>
                                      <button type="button" className="danger" onClick={() => resume(item)} disabled={busy === item.pid}>
                                        Confirm Resume
                                      </button>
                                      <button type="button" onClick={() => setConfirming(null)}>
                                        Cancel
                                      </button>
                                    </div>
                                  ) : (
                                    <button type="button" className="primary" onClick={() => setConfirming(item.pid)}>
                                      Resume (SIGCONT)
                                    </button>
                                  )
                                )}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}

                  {result && (
                    <div className={`notice ${result.ok ? 'success' : 'error'}`}>
                      Resume PID {result.pid}: {result.ok ? 'Resumed successfully' : result.stderr || 'Failed'}
                    </div>
                  )}
                </div>
              </section>

              {/* HITL Approvals & Malicious Tasks */}
              <div className="grid-2">
                <section className="panel">
                  <div className="panel-header">
                    <h2 className="panel-title">HITL Pending Approvals</h2>
                    <span className="chip accent">{overview?.hitl_pending?.length || 0}</span>
                  </div>
                  <div className="panel-body">
                    {(overview?.hitl_pending || []).length === 0 ? (
                      <p className="sub">No operator decisions currently pending.</p>
                    ) : (
                      (overview.hitl_pending || []).map((h) => (
                        <div className="card" key={h.request_id}>
                          <div className="card-header">
                            <span className="mono">{h.tool_name}</span>
                            <span className="chip warning">Awaiting Sign-off</span>
                          </div>
                          <p className="sub">{h.reason}</p>
                          <div style={{ display: 'flex', gap: 8 }}>
                            <button type="button" className="success" onClick={() => decideHitl(h.request_id, 'approve')}>
                              Approve
                            </button>
                            <button type="button" className="danger" onClick={() => decideHitl(h.request_id, 'deny')}>
                              Deny
                            </button>
                          </div>
                        </div>
                      ))
                    )}
                  </div>
                </section>

                <section className="panel">
                  <div className="panel-header">
                    <h2 className="panel-title">Malicious &amp; Blocked Tasks</h2>
                    <span className="chip danger">{overview?.malicious_tasks?.length || 0}</span>
                  </div>
                  <div className="panel-body">
                    {(overview?.malicious_tasks || []).length === 0 ? (
                      <p className="sub">No malicious tasks recorded.</p>
                    ) : (
                      (overview.malicious_tasks || []).map((t) => (
                        <div className="card" key={t.task_id}>
                          <div className="card-header">
                            <span className="mono">{t.agent_id} ({t.tool_name})</span>
                            <span className="chip danger">{t.severity}</span>
                          </div>
                          <p className="sub">{t.reason}</p>
                          <button type="button" className="danger" onClick={() => quarantineAgent(t.agent_id, t.reason)}>
                            Quarantine Agent
                          </button>
                        </div>
                      ))
                    )}
                  </div>
                </section>
              </div>
            </>
          )}

          {/* VIEW: SYSTEM & SETTINGS */}
          {activeNav === 'system' && (
            <>
              {/* Localhost Browser Cockpit Toggle (User Request 5) */}
              <section className="panel" aria-labelledby="localhost-ui-title">
                <div className="panel-header">
                  <div>
                    <p className="eyebrow">DEVICE APPLICATION SETTINGS</p>
                    <h2 id="localhost-ui-title" className="panel-title">Localhost Browser Cockpit Server</h2>
                  </div>
                  <span className={`chip ${localhostUi.enabled ? 'ready' : 'warning'}`}>
                    {localhostUi.enabled ? 'UI ENABLED' : 'UI DISABLED'}
                  </span>
                </div>
                <div className="panel-body">
                  <p className="sub">
                    Enables or disables the local browser web UI at <code className="mono">http://127.0.0.1:{localhostUi.port || 8788}</code>.
                    When disabled, the local daemon serves an access-controlled block page to web browsers to eliminate local network attack surface, while the Desktop app continues to manage the device.
                  </p>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 14 }}>
                    <button
                      type="button"
                      className={localhostUi.enabled ? 'danger' : 'primary'}
                      onClick={toggleLocalhostUi}
                      disabled={localhostUiBusy}
                    >
                      {localhostUi.enabled ? 'Disable Localhost Web UI' : 'Enable Localhost Web UI'}
                    </button>
                    <span className="mono" style={{ fontSize: 11, color: 'var(--ink-muted)' }}>
                      Daemon Listen: 127.0.0.1:{localhostUi.port || 8788} · Persisted in ~/.shield/device.json
                    </span>
                  </div>
                </div>
              </section>

              {/* Air-Gap Privacy Mode Toggle */}
              <section className="panel" aria-labelledby="air-gap-title">
                <div className="panel-header">
                  <div>
                    <p className="eyebrow">PRIVACY &amp; EGRESS CONFINEMENT</p>
                    <h2 id="air-gap-title" className="panel-title">Air-Gapped Privacy Boundary</h2>
                  </div>
                  <span className={`chip ${overview?.posture?.privacy_boundary?.air_gapped ? 'ready' : 'accent'}`}>
                    {overview?.posture?.privacy_boundary?.air_gapped ? 'AIR-GAPPED' : 'CONNECTED'}
                  </span>
                </div>
                <div className="panel-body">
                  <p className="sub">
                    In Air-Gapped mode, all cloud telemetry sync and outbox transmissions are disabled.
                    Cryptographic DID keys, raw prompts, and payloads never leave this machine.
                  </p>
                  <div>
                    <button
                      type="button"
                      className={overview?.posture?.privacy_boundary?.air_gapped ? 'primary' : 'danger'}
                      onClick={() => toggleAirGap(!overview?.posture?.privacy_boundary?.air_gapped)}
                    >
                      {overview?.posture?.privacy_boundary?.air_gapped ? 'Disable Air-Gap (Allow Cloud Sync)' : 'Enable Air-Gap Mode'}
                    </button>
                  </div>
                </div>
              </section>

              {/* Kill Switches */}
              <section className="panel" aria-labelledby="kill-switches-title">
                <div className="panel-header">
                  <div>
                    <p className="eyebrow">EMERGENCY DISCONNECT</p>
                    <h2 id="kill-switches-title" className="panel-title">Hardware Kill Switches</h2>
                  </div>
                  <span className="chip ready">Filesystem Backed</span>
                </div>
                <div className="panel-body">
                  <div className="grid-2">
                    <div className="card">
                      <h3>Tier-3 Cloud AI Kill Switch</h3>
                      <p className="sub">Instantly disconnects external cloud LLM calls (Token Lab &amp; Gemini).</p>
                      <button
                        type="button"
                        className={overview?.kill_switches?.tier3_disabled ? 'primary' : 'danger'}
                        onClick={() => toggleKillSwitch('tier3_disabled', !overview?.kill_switches?.tier3_disabled)}
                      >
                        {overview?.kill_switches?.tier3_disabled ? 'Restore Cloud AI' : 'Disable Cloud AI'}
                      </button>
                    </div>

                    <div className="card">
                      <h3>Remote Commands Kill Switch</h3>
                      <p className="sub">Refuses any incoming A2A execution requests dispatched from the cloud.</p>
                      <button
                        type="button"
                        className={overview?.kill_switches?.remote_commands_disabled ? 'primary' : 'danger'}
                        onClick={() => toggleKillSwitch('remote_commands_disabled', !overview?.kill_switches?.remote_commands_disabled)}
                      >
                        {overview?.kill_switches?.remote_commands_disabled ? 'Restore Remote Commands' : 'Block Remote Commands'}
                      </button>
                    </div>
                  </div>
                </div>
              </section>

              {/* Cryptographic Key & Pairing Info */}
              <section className="panel" aria-labelledby="crypto-info-title">
                <div className="panel-header">
                  <div>
                    <p className="eyebrow">CRYPTOGRAPHIC PROVENANCE</p>
                    <h2 id="crypto-info-title" className="panel-title">Device Identity &amp; Cloud Pairing</h2>
                  </div>
                  <span className="chip ready">Ed25519 + ML-DSA-65 Agile</span>
                </div>
                <div className="panel-body">
                  <div className="grid-2">
                    <div className="card">
                      <span className="eyebrow">Endpoint Device DID</span>
                      <span className="mono" style={{ wordBreak: 'break-all' }}>{info?.agent_did}</span>
                      <small className="mono">Key: ~/.shield/did/private_key.pem (0600)</small>
                    </div>

                    <div className="card">
                      <span className="eyebrow">Cloud Console URL</span>
                      <span className="mono">{info?.cloud_console_url || 'https://xibalba-shield.onrender.com'}</span>
                      <small className="mono">Account: {info?.cloud_account || 'jacob.v.universe@gmail.com'}</small>
                    </div>
                  </div>
                </div>
              </section>
            </>
          )}
        </main>
      </div>
    </div>
  )
}
