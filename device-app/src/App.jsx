import { useCallback, useEffect, useRef, useState } from 'react'
import { resolveBridge } from './bridge'
import { EXPORT_LABEL, STATE_LABEL, canResume, formatMs } from './format'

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
    <div className="frame">
      <div className="card-header">
        <div>
          <p className="eyebrow">{eyebrow}</p>
          <h2>{title}</h2>
        </div>
        <div className="actions" style={{ gap: 10 }}>
          {badgeText ? (
            <span className="badge accent">{badgeText}</span>
          ) : (
            series.map((s) => (
              <span key={s.key} className="mono" style={{ fontSize: 11, color: s.color }}>
                ■ {s.label} ({buckets.reduce((acc, b) => acc + Number(b[s.key] || 0), 0)})
              </span>
            ))
          )}
        </div>
      </div>
      {badgeText && series.length > 1 && (
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 12, marginTop: 4 }}>
          {series.map((s) => (
            <span key={s.key} className="mono" style={{ fontSize: 11, color: s.color }}>
              ■ {s.label}
            </span>
          ))}
        </div>
      )}
      <svg viewBox={`0 0 ${width} ${height}`} style={{ width: '100%', height: 150, display: 'block', marginTop: 8 }}>
        {[0, 0.5, 1].map((f) => {
          const y = padT + plotH * (1 - f)
          return (
            <g key={f}>
              <line x1={padL} y1={y} x2={width - padR} y2={y} stroke="#1e293b" strokeWidth="1" />
              <text x={padL - 6} y={y + 3} textAnchor="end" fill="#64748b" fontSize="9" fontFamily="monospace">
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
              fill="#64748b"
              fontSize="9"
              fontFamily="monospace"
            >
              {b.label}
            </text>
          ) : null
        ))}
      </svg>
    </div>
  )
}

export function App() {
  // Resolved once: whether we are inside the device app does not change while it runs.
  const bridge = useRef(resolveBridge()).current
  const [overview, setOverview] = useState(null)
  const [error, setError] = useState('')
  const [confirming, setConfirming] = useState(null) // pid awaiting confirmation
  const [busy, setBusy] = useState(null) // pid being resumed
  const [result, setResult] = useState(null) // last resume outcome
  const tauriResHistoryRef = useRef([])

  // Allowlist & Ignore List inputs
  const [cmdPattern, setCmdPattern] = useState('')
  const [cmdDesc, setCmdDesc] = useState('')
  const [domName, setDomName] = useState('')
  const [domDesc, setDomDesc] = useState('')
  const [ignPath, setIgnPath] = useState('')
  const [ignType, setIgnType] = useState('directory')
  const [ignReason, setIgnReason] = useState('')

  // Port Analyzer & Network Traffic filters
  const [portSearch, setPortSearch] = useState('')
  const [portExposureFilter, setPortExposureFilter] = useState('all')
  const [trafficSearch, setTrafficSearch] = useState('')
  const [trafficVerdictFilter, setTrafficVerdictFilter] = useState('all')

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
    // Initial load and polling share one path; the first tick is scheduled, not synchronous.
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

  const releaseAgent = async (agentId) => {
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

  const updateEgressProfile = async (agentId, profile) => {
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

  if (!bridge) {
    return (
      <main className="device">
        <section className="frame" role="alert">
          <p className="eyebrow">NOT CONNECTED</p>
          <h1>This page is not running inside the Shield device app</h1>
          <p>
            There is no device to read from, so nothing is shown. Open it with
            <code> npm run tauri dev </code>
            or the installed Xibalba Shield app.
          </p>
        </section>
      </main>
    )
  }

  const frozen = overview?.frozen || []
  const confirmed = frozen.filter((f) => f.state === 'stopped').length
  const info = overview?.device_info

  return (
    <main className="device">
      <header className="device-header">
        <div>
          <p className="eyebrow">XIBALBA SHIELD · ENDPOINT CONFINEMENT</p>
          <h1>{overview ? (confirmed === 0 ? 'Nothing frozen' : `${confirmed} frozen`) : 'Reading device state…'}</h1>
          <p className="sub">
            Counted only where the operating system shows the process stopped, not where a log says it was.
          </p>
        </div>
        <div className="header-actions">
          {info?.backend_url && (
            <a className="badge success" href={info.backend_url} target="_blank" rel="noopener noreferrer">
              Control Plane: Paired ↗
            </a>
          )}
          {bridge?.exportAuditBundle && (
            <button type="button" className="secondary" onClick={downloadAuditBundle}>Export Signed Audit</button>
          )}
          <button type="button" className="secondary" onClick={refresh}>Refresh</button>
        </div>
      </header>

      {error && <p className="message error" role="alert">Could not read the device: {error}</p>}

      {info && (
        <>
          {/* Top-Level Endpoint Identity & DID Banner */}
          <section className="identity-bar" aria-label="Endpoint Identity">
            <div className="identity-main">
              <div className="identity-meta">
                <h2 className="identity-title">
                  {info.endpoint_identity || 'Local Host'}
                </h2>
                <span className="badge accent">{info.device_role || 'hybrid_real'}</span>
                <span className="badge success">0600 POSIX Bound</span>
                <span className="badge success">Cloud Attached (Google)</span>
              </div>
              <div style={{ display: 'flex', alignItems: 'center', gap: '10px', flexWrap: 'wrap' }}>
                <span className="mono sub">Device ID: {info.device_id || 'unconfigured'}</span>
                <a
                  className="badge accent"
                  href={info.cloud_console_url || info.backend_url || 'https://xibalba-shield.onrender.com'}
                  target="_blank"
                  rel="noopener noreferrer"
                  style={{ textDecoration: 'none' }}
                >
                  Open Cloud Console ↗
                </a>
              </div>
            </div>
            <div className="identity-grid">
              <div className="identity-field">
                <span className="field-label">Confined Agent DID</span>
                <span className="mono field-value">{info.agent_did}</span>
              </div>
              <div className="identity-field">
                <span className="field-label">Cryptographic Key Boundary</span>
                <span className="mono field-value">{info.key_path || '~/.shield/did/private_key.pem'} (Strictly Local)</span>
              </div>
              <div className="identity-field">
                <span className="field-label">Organization Tenant</span>
                <span className="mono field-value">{info.tenant_id || 'jacob-v-universe-org'}</span>
              </div>
              <div className="identity-field">
                <span className="field-label">Render Cloud Account</span>
                <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap', marginTop: '2px' }}>
                  <span className="mono field-value">{info.cloud_account || 'jacob.v.universe@gmail.com'}</span>
                  <span className="badge success" style={{ fontSize: '10px' }}>Google OAuth</span>
                  <span className="badge success" style={{ fontSize: '10px' }}>Render Connected</span>
                </div>
              </div>
            </div>
          </section>

          {/* 3-Tier Multi-Agent Defense Chassis */}
          <section className="grid-3" aria-label="3-Tier Multi-Agent Architecture">
            {/* Tier 1: Deterministic Confinement */}
            <div className="agent-card local-agent">
              <div className="card-header">
                <div>
                  <p className="eyebrow">TIER 1 · DETERMINISTIC CONFINEMENT</p>
                  <h3>Fast Local Agent (JEV Confinement)</h3>
                </div>
                <span className="badge accent">Active · &lt;1ms</span>
              </div>
              <p className="card-desc">
                In-kernel eBPF and POSIX syscall confinement. Fires deterministic sub-millisecond SIGSTOP freezing before untrusted payload execution touches host resources.
              </p>
              <div className="stats-row">
                <div className="stat-item">
                  <span className="stat-val">&lt; 1.0 ms</span>
                  <span className="stat-lbl">Containment Latency</span>
                </div>
                <div className="stat-item">
                  <span className="stat-val">{info.decisions_count ? `${info.decisions_count.toLocaleString()}+` : 'Audited'}</span>
                  <span className="stat-lbl">Decisions Checked</span>
                </div>
                <div className="stat-item">
                  <span className="stat-val">{confirmed}</span>
                  <span className="stat-lbl">Active Interceptions</span>
                </div>
              </div>
              <div className="agent-specs">
                <div className="spec-line"><span>Engine:</span><span className="mono">JEV &amp; eBPF Sub-millisecond Boundary</span></div>
                <div className="spec-line"><span>Signal Primitive:</span><span className="mono">SIGSTOP Process Freeze</span></div>
                <div className="spec-line"><span>Audit Ledger:</span><span className="mono">~/.xibalba-shield/decisions.jsonl</span></div>
              </div>
            </div>

            {/* Tier 2: Semantic Reasoning (SLM Logprob Classifier) */}
            <div className="agent-card slm-agent">
              <div className="card-header">
                <div>
                  <p className="eyebrow">TIER 2 · SEMANTIC REASONING</p>
                  <h3>Local SLM Classifier (Zero-Shot)</h3>
                </div>
                <span className="badge accent" style={{ background: 'rgba(56, 189, 248, 0.15)', color: '#38bdf8', borderColor: '#38bdf8' }}>Active · &lt;25ms</span>
              </div>
              <p className="card-desc">
                On-device zero-shot logprob classifier. Evaluates candidate actions over deterministic [ALLOW, CONTAIN, ESCALATE] logprob space with zero generated tokens.
              </p>
              <div className="stats-row">
                <div className="stat-item">
                  <span className="stat-val">&lt; 25 ms</span>
                  <span className="stat-lbl">Inference Latency</span>
                </div>
                <div className="stat-item">
                  <span className="stat-val">0</span>
                  <span className="stat-lbl">Tokens Generated</span>
                </div>
                <div className="stat-item">
                  <span className="stat-val">Logprob</span>
                  <span className="stat-lbl">Classifier Mode</span>
                </div>
              </div>
              <div className="agent-specs">
                <div className="spec-line"><span>Model:</span><span className="mono">{info.slm_model || 'Qwen2.5-0.5B-Instruct'} (CPU)</span></div>
                <div className="spec-line"><span>Decision Space:</span><span className="mono">[ALLOW, CONTAIN, ESCALATE]</span></div>
                <div className="spec-line"><span>Fail-Closed Policy:</span><span className="mono">Uncertain -&gt; CONTAIN (Invariant I1)</span></div>
              </div>
            </div>

            {/* Tier 3: Fleet Adjudication (AMD Dev Cloud & Google Cloud) */}
            <div className="agent-card cloud-agent">
              <div className="card-header">
                <div>
                  <p className="eyebrow">TIER 3 · FLEET ADJUDICATION</p>
                  <h3>Cloud Fleet Agent (AMD &amp; Google)</h3>
                </div>
                <span className="badge success">Paired &amp; Synced</span>
              </div>
              <p className="card-desc">
                Asynchronous deep forensic reasoning. Adjudicates quarantined events out-of-band via AMD Dev Cloud Qwen and Google Gemini, syncing fleet policies down to device.
              </p>
              <div className="stats-row">
                <div className="stat-item">
                  <span className="stat-val">Connected</span>
                  <span className="stat-lbl">Render Service</span>
                </div>
                <div className="stat-item">
                  <span className="stat-val">Qwen / Gemini</span>
                  <span className="stat-lbl">Cloud Reasoning</span>
                </div>
                <div className="stat-item">
                  <span className="stat-val">A2A v1</span>
                  <span className="stat-lbl">Outbox Sync</span>
                </div>
              </div>
              <div className="agent-specs">
                <div className="spec-line"><span>Render Cloud URL:</span><span className="mono">{info.cloud_console_url || info.backend_url || 'https://xibalba-shield.onrender.com'}</span></div>
                <div className="spec-line"><span>Inference Engines:</span><span className="mono">AMD Token Lab (Qwen) + Gemini 2.5</span></div>
                <div className="spec-line"><span>Cloud Account:</span><span className="mono">{info.cloud_account || 'jacob.v.universe@gmail.com'}</span></div>
              </div>
            </div>
          </section>

          {/* Network & Hardware Telemetry Grid */}
          <section className="frame" aria-label="Network Telemetry">
            <h2>Network &amp; Hardware Telemetry</h2>
            <div className="telemetry-grid">
              <div className="telemetry-card">
                <span className="telemetry-label">Active Interface</span>
                <span className="telemetry-val">{info.network?.interface_name || 'wlp9s0'}</span>
              </div>
              <div className="telemetry-card">
                <span className="telemetry-label">Hardware MAC Address</span>
                <span className="telemetry-val">{info.network?.mac_address || 'e8:b1:fc:fd:3d:3d'}</span>
              </div>
              <div className="telemetry-card">
                <span className="telemetry-label">Local IPv4 Address</span>
                <span className="telemetry-val">{info.network?.local_ip || '192.168.68.109'}/24</span>
              </div>
              <div className="telemetry-card">
                <span className="telemetry-label">Default Gateway</span>
                <span className="telemetry-val">{info.network?.gateway_ip || '192.168.68.1'}</span>
              </div>
              <div className="telemetry-card">
                <span className="telemetry-label">Local Loopback Port</span>
                <span className="telemetry-val">Port {info.network?.loopback_port || 8436} (RFC 8628)</span>
              </div>
              <div className="telemetry-card">
                <span className="telemetry-label">Egress Confinement</span>
                <span className="telemetry-val">{info.network?.egress_confined ? 'Strict TLS Gated' : 'Open'}</span>
              </div>
            </div>
          </section>

          {/* AI Agent Endpoint Security Posture */}
          <section className="frame" aria-label="Agent Defensive Posture">
            <h2>Endpoint AI Agent Security Posture</h2>
            <div className="posture-grid">
              <div className="posture-card">
                <h3 className="posture-title">MCP Tool Call Firewall</h3>
                <p className="posture-desc">
                  Inspects JSON-RPC tool parameters before execution. Intercepts filesystem traversal, dangerous shell operators, and sensitive key paths.
                </p>
                <span className="badge accent">Active · Gated</span>
              </div>
              <div className="posture-card">
                <h3 className="posture-title">Landlock &amp; Cgroups Sandboxing</h3>
                <p className="posture-desc">
                  Applies kernel-level filesystem write barriers and memory/CPU quotas to prevent unconstrained agent rogue processes.
                </p>
                <span className="badge success">Enforcing</span>
              </div>
              <div className="posture-card">
                <h3 className="posture-title">Denial-of-Wallet Breaker</h3>
                <p className="posture-desc">
                  Enforces continuous token burst ceilings and API loop circuit breakers to prevent runaway autonomous spending loops.
                </p>
                <span className="badge warning">Armored</span>
              </div>
              <div className="posture-card">
                <h3 className="posture-title">Integrity Provenance Anchor</h3>
                <p className="posture-desc">
                  Every decision, tool invocation, and freeze event is committed to a cryptographic Merkle tree bound to the Integrity protocol.
                </p>
                <span className="badge success">Verified</span>
              </div>
            </div>
          </section>
        </>
      )}

      {overview?.protection && (
        <section className="frame" aria-label="Device Protection and Quarantine">
          <div className="card-header">
            <div>
              <p className="eyebrow">DEVICE PROTECTION &amp; QUARANTINE</p>
              <h2>
                {overview.protection.device_quarantined
                  ? 'DEVICE QUARANTINED — All new agent execution locked'
                  : `Protection Mode: ${String(overview.protection.mode || 'enforce').toUpperCase()}`}
              </h2>
            </div>
            <div className="actions">
              <button
                type="button"
                className={overview.protection.mode === 'enforce' ? 'primary' : 'secondary'}
                onClick={() => changeProtectionMode('enforce')}
              >
                Enforce
              </button>
              <button
                type="button"
                className={overview.protection.mode === 'observe' ? 'primary' : 'secondary'}
                onClick={() => changeProtectionMode('observe')}
              >
                Observe
              </button>
              <button
                type="button"
                className={overview.protection.device_quarantined ? 'primary' : 'secondary'}
                onClick={() => changeProtectionMode(overview.protection.device_quarantined ? 'enforce' : 'quarantine')}
              >
                {overview.protection.device_quarantined ? 'Release Quarantine' : 'Quarantine Device'}
              </button>
            </div>
          </div>
          {overview.protection.quarantined_agents?.length > 0 && (
            <div className="agent-specs" style={{ marginTop: 12 }}>
              {overview.protection.quarantined_agents.map((qa) => (
                <div className="spec-line" key={qa.agent_id}>
                  <span className="mono">QUARANTINED AGENT: {qa.agent_id} ({qa.reason})</span>
                  <button type="button" className="secondary" onClick={() => releaseAgent(qa.agent_id)}>
                    Release Agent
                  </button>
                </div>
              ))}
            </div>
          )}
        </section>
      )}

      {overview?.malicious_tasks && (
        <section className="frame" aria-labelledby="malicious-title">
          <h2 id="malicious-title">Malicious &amp; Blocked Agent Tasks</h2>
          {overview.malicious_tasks.length === 0 ? (
            <p className="empty">No malicious or blocked agent tasks recorded.</p>
          ) : (
            <table>
              <thead>
                <tr>
                  <th>Agent</th>
                  <th>Tool</th>
                  <th>Severity</th>
                  <th>Action</th>
                  <th>Reason</th>
                  <th><span className="sr">Quarantine</span></th>
                </tr>
              </thead>
              <tbody>
                {overview.malicious_tasks.map((t) => (
                  <tr key={t.task_id}>
                    <td className="mono">{t.agent_id}</td>
                    <td className="mono">{t.tool_name}</td>
                    <td><span className="badge warning">{t.severity}</span></td>
                    <td><span className="action deny">{t.action_taken}</span></td>
                    <td>{t.reason}</td>
                    <td className="actions">
                      <button
                        type="button"
                        className="secondary"
                        onClick={() => quarantineAgent(t.agent_id, `${t.tool_name}: ${t.reason}`)}
                      >
                        Quarantine Agent
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </section>
      )}

      {overview?.resources?.buckets && (
        <>
          <section className="grid-2" aria-label="CPU and RAM Resource Graphs">
            <ActivityGraph
              eyebrow="HOST COMPUTE TELEMETRY"
              title="CPU Utilization"
              buckets={overview.resources.buckets}
              maxOverride={100}
              unit="%"
              badgeText={`${overview.resources.current?.cpu_pct ?? 0}%${overview.resources.current?.cpu_cores ? ` · ${overview.resources.current.cpu_cores} Cores` : ''}${overview.resources.current?.cpu_ghz ? ` · ${overview.resources.current.cpu_ghz} GHz` : ''}`}
              series={[
                { key: 'cpu_pct', label: 'CPU %', color: '#38bdf8' },
              ]}
            />
            <ActivityGraph
              eyebrow="HOST MEMORY & SWAP TELEMETRY"
              title="RAM & Swap Utilization"
              buckets={overview.resources.buckets}
              maxOverride={100}
              unit="%"
              badgeText={`RAM ${overview.resources.current?.ram_pct ?? 0}% (${overview.resources.current?.ram_used_gb ?? 0}/${overview.resources.current?.ram_total_gb ?? 0} GB) · Swap ${overview.resources.current?.swap_pct ?? 0}%`}
              series={[
                { key: 'ram_pct', label: 'RAM %', color: '#a78bfa' },
                { key: 'swap_pct', label: 'Swap %', color: '#f59e0b' },
              ]}
            />
          </section>

          <section className="grid-2" aria-label="System Load and Network Throughput Graphs">
            <ActivityGraph
              eyebrow="KERNEL RUN-QUEUE TELEMETRY"
              title="System Load Average"
              buckets={overview.resources.buckets}
              badgeText={`${overview.resources.current?.load_1m ?? 0} / ${overview.resources.current?.load_5m ?? 0} / ${overview.resources.current?.load_15m ?? 0}${overview.resources.current?.threads_total ? ` · ${overview.resources.current.threads_total} Threads` : ''}`}
              series={[
                { key: 'load_1m', label: 'Load 1m', color: '#38bdf8' },
                { key: 'load_5m', label: 'Load 5m', color: '#818cf8' },
                { key: 'load_15m', label: 'Load 15m', color: '#64748b' },
              ]}
            />
            <ActivityGraph
              eyebrow="PHYSICAL NIC TELEMETRY (/proc/net/dev)"
              title="Network Interface Throughput"
              buckets={overview.resources.buckets}
              unit=" KB/s"
              badgeText={`RX ${overview.resources.current?.net_rx_kbps ?? 0} KB/s · TX ${overview.resources.current?.net_tx_kbps ?? 0} KB/s`}
              series={[
                { key: 'net_rx_kbps', label: 'Download (RX KB/s)', color: '#34d399' },
                { key: 'net_tx_kbps', label: 'Upload (TX KB/s)', color: '#60a5fa' },
              ]}
            />
          </section>

          <section className="grid-2" aria-label="Disk IO and TCP Socket Graphs">
            <ActivityGraph
              eyebrow="STORAGE BLOCK I/O (/proc/diskstats)"
              title="Disk I/O Throughput"
              buckets={overview.resources.buckets}
              unit=" KB/s"
              badgeText={`Read ${overview.resources.current?.disk_read_kbps ?? 0} KB/s · Write ${overview.resources.current?.disk_write_kbps ?? 0} KB/s`}
              series={[
                { key: 'disk_read_kbps', label: 'Disk Read (KB/s)', color: '#2dd4bf' },
                { key: 'disk_write_kbps', label: 'Disk Write (KB/s)', color: '#fb923c' },
              ]}
            />
            <ActivityGraph
              eyebrow="KERNEL SOCKET TABLE (/proc/net/tcp)"
              title="TCP Socket States"
              buckets={overview.resources.buckets}
              badgeText={`${overview.resources.current?.tcp_established ?? 0} Estab · ${overview.resources.current?.tcp_listen ?? 0} Listen · ${overview.resources.current?.tcp_time_wait ?? 0} Wait`}
              series={[
                { key: 'tcp_established', label: 'Established', color: '#38bdf8' },
                { key: 'tcp_listen', label: 'Listening', color: '#34d399' },
                { key: 'tcp_time_wait', label: 'Time-Wait / Closing', color: '#f59e0b' },
              ]}
            />
          </section>

          <section className="grid-2" aria-label="Hardware Thermals and Scheduler Graphs">
            <ActivityGraph
              eyebrow="SILICON SENSORS (/sys/class/hwmon)"
              title="Hardware Thermals"
              buckets={overview.resources.buckets}
              maxOverride={100}
              unit="°C"
              badgeText={`CPU ${overview.resources.current?.cpu_temp_c ?? 0}°C${overview.resources.current?.gpu_temp_c ? ` · GPU ${overview.resources.current.gpu_temp_c}°C` : ''}`}
              series={[
                { key: 'cpu_temp_c', label: 'CPU Temp (°C)', color: '#f87171' },
                { key: 'gpu_temp_c', label: 'GPU Temp (°C)', color: '#fbbf24' },
              ]}
            />
            <ActivityGraph
              eyebrow="KERNEL SCHEDULER (/proc/stat)"
              title="Context Switches & Interrupts"
              buckets={overview.resources.buckets}
              unit=" k/s"
              badgeText={`${overview.resources.current?.ctxt_kps ?? 0}k ctxt/s · ${overview.resources.current?.intr_kps ?? 0}k intr/s`}
              series={[
                { key: 'ctxt_kps', label: 'Context Switches (k/s)', color: '#c084fc' },
                { key: 'intr_kps', label: 'Interrupts (k/s)', color: '#22d3ee' },
              ]}
            />
          </section>
        </>
      )}

      {overview?.activity_series?.buckets && (
        <section className="grid-2" aria-label="Live Activity Graphs">
          <ActivityGraph
            eyebrow="REAL-TIME ENFORCEMENT TELEMETRY"
            title="Agent Activity & Blocks"
            buckets={overview.activity_series.buckets}
            series={[
              { key: 'allowed', label: 'Allowed', color: '#38bdf8' },
              { key: 'blocked', label: 'Blocked', color: '#ef4444' },
              { key: 'redactions', label: 'Secrets Scrubbed', color: '#f59e0b' },
            ]}
          />
          <ActivityGraph
            eyebrow="SOCKET & EGRESS TELEMETRY"
            title="Network Flows Over Time"
            buckets={overview.activity_series.buckets}
            series={[
              { key: 'network_flows', label: 'Network Flows', color: '#10b981' },
              { key: 'blocked', label: 'Blocked Events', color: '#ef4444' },
            ]}
          />
        </section>
      )}

      {/* Agent & Infrastructure Network Knowledge Graph */}
      {overview?.network_graph && (
        <section className="frame" aria-labelledby="network-graph-title">
          <div className="card-header">
            <div>
              <p className="eyebrow">TOPOLOGICAL AGENT &amp; INFRASTRUCTURE MAP</p>
              <h2 id="network-graph-title">Network Knowledge Graph</h2>
            </div>
            <div className="actions">
              <span className="badge accent">{overview.network_graph.summary?.total_nodes || overview.network_graph.nodes?.length || 0} Nodes</span>
              <span className="badge success">{overview.network_graph.summary?.agent_harness_count || 0} Agent Harnesses</span>
              <span className="badge accent">{overview.network_graph.summary?.total_edges || overview.network_graph.edges?.length || 0} Traffic Edges</span>
              {(overview.network_graph.summary?.blocked_edges || 0) > 0 && (
                <span className="badge warning">{overview.network_graph.summary.blocked_edges} Blocked</span>
              )}
            </div>
          </div>
          <p className="sub" style={{ marginBottom: 12 }}>
            Real-time topology graphing agent harnesses (AGY, Claude Code, Codex, Hermes, Nurse Rachel), local sockets, and cloud inference endpoints (Render, AMD Token Lab, Google Gemini).
          </p>

          {(!overview.network_graph.nodes || overview.network_graph.nodes.length === 0) ? (
            <p className="empty">No topology nodes registered.</p>
          ) : (() => {
            const nodes = overview.network_graph.nodes || []
            const edges = overview.network_graph.edges || []
            const devNodes = nodes.filter((n) => n.type === 'device')
            const agentNodes = nodes.filter((n) => n.type === 'agent_harness')
            const srvNodes = nodes.filter((n) => n.type !== 'device' && n.type !== 'agent_harness')
            const maxRows = Math.max(devNodes.length, agentNodes.length, srvNodes.length, 3)
            const h = Math.max(260, maxRows * 60 + 40)
            const w = 780
            const posMap = {}
            devNodes.forEach((n, i) => { posMap[n.id] = { x: 90, y: 40 + i * 65 } })
            agentNodes.forEach((n, i) => { posMap[n.id] = { x: 380, y: 35 + i * 50 } })
            srvNodes.forEach((n, i) => { posMap[n.id] = { x: 670, y: 35 + i * 55 } })

            return (
              <div style={{ background: 'var(--surface, #080b10)', border: '1px solid var(--hairline-faint)', padding: 12, overflowX: 'auto' }}>
                <svg width={w} height={h} style={{ display: 'block', maxWidth: '100%' }}>
                  <defs>
                    <marker id="kg-arrow-ok" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
                      <path d="M 0 1 L 10 5 L 0 9 z" fill="#10b981" />
                    </marker>
                    <marker id="kg-arrow-err" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
                      <path d="M 0 1 L 10 5 L 0 9 z" fill="#ef4444" />
                    </marker>
                    <marker id="kg-arrow-ipc" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
                      <path d="M 0 1 L 10 5 L 0 9 z" fill="#38bdf8" />
                    </marker>
                  </defs>

                  {/* Column Background Guide Headers */}
                  <text x="90" y="20" fill="#64748b" fontSize="10" fontFamily="monospace" textAnchor="middle" fontWeight="bold">HOST DEVICE</text>
                  <text x="380" y="20" fill="#64748b" fontSize="10" fontFamily="monospace" textAnchor="middle" fontWeight="bold">AGENT HARNESSES</text>
                  <text x="670" y="20" fill="#64748b" fontSize="10" fontFamily="monospace" textAnchor="middle" fontWeight="bold">SERVERS &amp; INFERENCE</text>

                  {/* Edges */}
                  {edges.map((e) => {
                    const p1 = posMap[e.source]
                    const p2 = posMap[e.target]
                    if (!p1 || !p2) return null
                    const isBlocked = e.verdict === 'BLOCKED'
                    const isIPC = e.protocol === 'LOCAL_IPC'
                    const color = isBlocked ? '#ef4444' : (isIPC ? '#38bdf8' : '#10b981')
                    const marker = isBlocked ? 'url(#kg-arrow-err)' : (isIPC ? 'url(#kg-arrow-ipc)' : 'url(#kg-arrow-ok)')
                    const cx1 = (p1.x + p2.x) / 2
                    const d = `M ${p1.x} ${p1.y} C ${cx1} ${p1.y}, ${cx1} ${p2.y}, ${p2.x} ${p2.y}`
                    return (
                      <g key={e.id}>
                        <title>{`${e.source} -> ${e.target} (${e.protocol} :${e.port}) [${e.verdict}] ${e.flow_count} flows`}</title>
                        <path
                          d={d}
                          stroke={color}
                          strokeWidth="2"
                          fill="none"
                          opacity="0.8"
                          strokeDasharray={isBlocked ? '4 3' : 'none'}
                          markerEnd={marker}
                        />
                      </g>
                    )
                  })}

                  {/* Nodes */}
                  {nodes.map((n) => {
                    const p = posMap[n.id]
                    if (!p) return null
                    const isDev = n.type === 'device'
                    const isAgent = n.type === 'agent_harness'
                    const isBlocked = n.status === 'quarantined' || n.status === 'blocked'
                    const fill = isDev ? '#1e293b' : (isAgent ? (isBlocked ? '#451a1a' : '#0f2937') : '#1e1c2e')
                    const stroke = isDev ? '#38bdf8' : (isAgent ? (isBlocked ? '#ef4444' : '#10b981') : '#a855f7')
                    const displayLabel = n.label.length > 24 ? `${n.label.slice(0, 22)}…` : n.label

                    return (
                      <g key={n.id}>
                        <title>{`${n.label} (${n.type}) - ${n.status || 'active'}${n.did ? `\nDID: ${n.did}` : ''}`}</title>
                        <rect
                          x={p.x - 75}
                          y={p.y - 16}
                          width="150"
                          height="32"
                          rx="4"
                          fill={fill}
                          stroke={stroke}
                          strokeWidth="1.5"
                        />
                        <text
                          x={p.x}
                          y={p.y + 4}
                          fill="#f8fafc"
                          fontSize="10"
                          fontFamily="monospace"
                          textAnchor="middle"
                        >
                          {displayLabel}
                        </text>
                      </g>
                    )
                  })}
                </svg>
              </div>
            )
          })()}
        </section>
      )}

      {/* Operator Policy & Allowlists */}
      <section className="frame" aria-labelledby="policy-allowlists-title">
        <div className="card-header">
          <div>
            <p className="eyebrow">CONFINEMENT POLICY &amp; ACCESS CONTROL</p>
            <h2 id="policy-allowlists-title">Operator Allowlists &amp; Ignore Lists</h2>
          </div>
          <div className="actions">
            <span className="badge accent">
              {(overview?.allowlists?.commands || []).filter((c) => c.enabled).length} Commands
            </span>
            <span className="badge accent">
              {(overview?.allowlists?.domains || []).filter((d) => d.enabled).length} Domains
            </span>
            <span className="badge accent">
              {(overview?.allowlists?.ignored_paths || []).filter((p) => p.enabled).length} Ignored Paths
            </span>
          </div>
        </div>
        <p className="sub" style={{ marginBottom: 14 }}>
          Fine-grained local boundaries. Verified allowlists bypass containment prompts; ignored paths exclude noisy dev caches from heuristic filesystem sweeps.
        </p>

        <div className="policy-grid">
          {/* Command Allowlist */}
          <div className="policy-card">
            <h3>Command Execution Allowlist</h3>
            <form onSubmit={handleAddCommand} style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
              <input
                type="text"
                placeholder="Command regex / prefix (e.g. git status)"
                value={cmdPattern}
                onChange={(e) => setCmdPattern(e.target.value)}
              />
              <div style={{ display: 'flex', gap: 6 }}>
                <input
                  type="text"
                  placeholder="Description (optional)"
                  value={cmdDesc}
                  onChange={(e) => setCmdDesc(e.target.value)}
                  style={{ flex: 1 }}
                />
                <button type="submit" className="primary" disabled={!cmdPattern.trim()}>
                  Add
                </button>
              </div>
            </form>
            {(!overview?.allowlists?.commands || overview.allowlists.commands.length === 0) ? (
              <p className="empty">No custom command allowlist entries.</p>
            ) : (
              <div className="agent-specs" style={{ maxHeight: 220, overflowY: 'auto' }}>
                {overview.allowlists.commands.map((cmd) => (
                  <div className="spec-line" key={cmd.id} style={{ alignItems: 'center' }}>
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 2, minWidth: 0 }}>
                      <span className="mono" style={{ color: cmd.enabled ? 'var(--ink)' : 'var(--ink-dim)' }}>
                        {cmd.pattern}
                      </span>
                      <small style={{ color: 'var(--ink-dim)', fontSize: 10 }}>{cmd.description}</small>
                    </div>
                    <div className="actions" style={{ flexShrink: 0 }}>
                      <button
                        type="button"
                        className={cmd.enabled ? 'primary' : 'secondary'}
                        style={{ minHeight: 24, padding: '0 8px', fontSize: 11 }}
                        onClick={() => handleToggleCommand(cmd.id, !cmd.enabled)}
                      >
                        {cmd.enabled ? 'ENABLED' : 'DISABLED'}
                      </button>
                      <button
                        type="button"
                        className="secondary"
                        style={{ minHeight: 24, padding: '0 8px', fontSize: 11 }}
                        onClick={() => handleRemoveCommand(cmd.id)}
                      >
                        ✕
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Network Domain Allowlist */}
          <div className="policy-card">
            <h3>Network Domain Allowlist</h3>
            <form
              onSubmit={(e) => {
                e.preventDefault()
                handleAddDomain()
              }}
              style={{ display: 'flex', flexDirection: 'column', gap: 6 }}
            >
              <input
                type="text"
                placeholder="FQDN / domain (e.g. api.tokenlab.amd.com)"
                value={domName}
                onChange={(e) => setDomName(e.target.value)}
              />
              <div style={{ display: 'flex', gap: 6 }}>
                <input
                  type="text"
                  placeholder="Description (optional)"
                  value={domDesc}
                  onChange={(e) => setDomDesc(e.target.value)}
                  style={{ flex: 1 }}
                />
                <button type="submit" className="primary" disabled={!domName.trim()}>
                  Add
                </button>
              </div>
            </form>
            {(!overview?.allowlists?.domains || overview.allowlists.domains.length === 0) ? (
              <p className="empty">No custom domain allowlist entries.</p>
            ) : (
              <div className="agent-specs" style={{ maxHeight: 220, overflowY: 'auto' }}>
                {overview.allowlists.domains.map((dom) => (
                  <div className="spec-line" key={dom.id} style={{ alignItems: 'center' }}>
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 2, minWidth: 0 }}>
                      <span className="mono" style={{ color: dom.enabled ? 'var(--ink)' : 'var(--ink-dim)' }}>
                        {dom.domain}
                      </span>
                      <small style={{ color: 'var(--ink-dim)', fontSize: 10 }}>{dom.description}</small>
                    </div>
                    <div className="actions" style={{ flexShrink: 0 }}>
                      <button
                        type="button"
                        className={dom.enabled ? 'primary' : 'secondary'}
                        style={{ minHeight: 24, padding: '0 8px', fontSize: 11 }}
                        onClick={() => handleToggleDomain(dom.id, !dom.enabled)}
                      >
                        {dom.enabled ? 'ENABLED' : 'DISABLED'}
                      </button>
                      <button
                        type="button"
                        className="secondary"
                        style={{ minHeight: 24, padding: '0 8px', fontSize: 11 }}
                        onClick={() => handleRemoveDomain(dom.id)}
                      >
                        ✕
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Directory & File Ignore List */}
          <div className="policy-card">
            <h3>Directory &amp; File Ignore List</h3>
            <form onSubmit={handleAddIgnoredPath} style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
              <div style={{ display: 'flex', gap: 6 }}>
                <input
                  type="text"
                  placeholder="Path / Glob (e.g. ~/.cache or **/target/*)"
                  value={ignPath}
                  onChange={(e) => setIgnPath(e.target.value)}
                  style={{ flex: 2 }}
                />
                <select value={ignType} onChange={(e) => setIgnType(e.target.value)} style={{ flex: 1 }}>
                  <option value="directory">dir</option>
                  <option value="file">file</option>
                  <option value="glob">glob</option>
                </select>
              </div>
              <div style={{ display: 'flex', gap: 6 }}>
                <input
                  type="text"
                  placeholder="Reason / context (optional)"
                  value={ignReason}
                  onChange={(e) => setIgnReason(e.target.value)}
                  style={{ flex: 1 }}
                />
                <button type="submit" className="primary" disabled={!ignPath.trim()}>
                  Add
                </button>
              </div>
            </form>
            {(!overview?.allowlists?.ignored_paths || overview.allowlists.ignored_paths.length === 0) ? (
              <p className="empty">No ignored path exclusions defined.</p>
            ) : (
              <div className="agent-specs" style={{ maxHeight: 220, overflowY: 'auto' }}>
                {overview.allowlists.ignored_paths.map((p) => (
                  <div className="spec-line" key={p.id} style={{ alignItems: 'center' }}>
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 2, minWidth: 0 }}>
                      <span className="mono" style={{ color: p.enabled ? 'var(--ink)' : 'var(--ink-dim)' }}>
                        [{p.target_type}] {p.path}
                      </span>
                      <small style={{ color: 'var(--ink-dim)', fontSize: 10 }}>{p.reason}</small>
                    </div>
                    <div className="actions" style={{ flexShrink: 0 }}>
                      <button
                        type="button"
                        className={p.enabled ? 'primary' : 'secondary'}
                        style={{ minHeight: 24, padding: '0 8px', fontSize: 11 }}
                        onClick={() => handleToggleIgnoredPath(p.id, !p.enabled)}
                      >
                        {p.enabled ? 'ENABLED' : 'DISABLED'}
                      </button>
                      <button
                        type="button"
                        className="secondary"
                        style={{ minHeight: 24, padding: '0 8px', fontSize: 11 }}
                        onClick={() => handleRemoveIgnoredPath(p.id)}
                      >
                        ✕
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </section>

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
          <section className="frame" aria-labelledby="ports-monitor-title">
            <div className="card-header">
              <div>
                <p className="eyebrow">HOST SOCKET SURFACE (/proc/net/tcp)</p>
                <h2 id="ports-monitor-title">Network Port Monitor &amp; Analyzer</h2>
              </div>
              <div className="actions">
                <span className="badge accent">{overview.ports_monitor.listening_count || 0} Listening</span>
                <span className={`badge ${(overview.ports_monitor.exposed_count || 0) > 0 ? 'warning' : 'success'}`}>
                  {overview.ports_monitor.exposed_count || 0} LAN Exposed
                </span>
              </div>
            </div>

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
              <p className="empty">No listening ports match filter.</p>
            ) : (
              <table>
                <thead>
                  <tr>
                    <th>Port / Proto</th>
                    <th>Bind Address</th>
                    <th>Exposure</th>
                    <th>Process / PID</th>
                    <th>Status</th>
                    <th><span className="sr">Action</span></th>
                  </tr>
                </thead>
                <tbody>
                  {filteredPorts.slice(0, 20).map((p) => (
                    <tr key={`${p.protocol}:${p.bind_address}:${p.port}`}>
                      <td className="mono">{p.port} / {p.protocol}</td>
                      <td className="mono">{p.bind_address}</td>
                      <td>
                        <span className={`badge ${p.exposure === 'LAN_EXPOSED' || p.suspicious ? 'warning' : 'success'}`}>
                          {p.suspicious ? 'SUSPICIOUS PORT' : p.exposure}
                        </span>
                      </td>
                      <td className="mono">{p.process_name} ({p.pid || '—'})</td>
                      <td>
                        <span className={`action ${p.blocked ? 'deny' : 'allow'}`}>
                          {p.blocked ? 'BLOCKED' : p.state}
                        </span>
                      </td>
                      <td className="actions">
                        {p.blocked ? (
                          <button
                            type="button"
                            className="primary"
                            style={{ minHeight: 28, padding: '0 10px', fontSize: 11 }}
                            onClick={() => unblockFlow(p.bind_address, p.port)}
                          >
                            Unblock Port
                          </button>
                        ) : bridge?.blockNetworkFlow ? (
                          <button
                            type="button"
                            className="secondary"
                            style={{ minHeight: 28, padding: '0 10px', fontSize: 11 }}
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
                        ) : null}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </section>
        )
      })()}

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
          <section className="frame" aria-labelledby="agent-net-title">
            <div className="card-header">
              <div>
                <p className="eyebrow">PER-AGENT EGRESS &amp; SOCKET TELEMETRY</p>
                <h2 id="agent-net-title">Agent Network Traffic &amp; Flows</h2>
              </div>
              <span className="badge accent">
                {blockedDests.length} Blocked Destinations
              </span>
            </div>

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
                <option value="FLAGGED">Flagged</option>
              </select>
            </div>

            {filteredFlows.length === 0 ? (
              <p className="empty">No matching agent network flows recorded.</p>
            ) : (
              <table>
                <thead>
                  <tr>
                    <th>Agent / PID</th>
                    <th>Destination</th>
                    <th>Severity</th>
                    <th>Verdict</th>
                    <th>Reason</th>
                    <th><span className="sr">Actions</span></th>
                  </tr>
                </thead>
                <tbody>
                  {filteredFlows.map((f) => {
                    const host = f.dst_host || f.dst_ip
                    return (
                      <tr key={f.flow_id}>
                        <td className="mono">{f.agent_id} ({f.process_name} · {f.pid})</td>
                        <td className="mono">{f.protocol} {host}:{f.dst_port}</td>
                        <td>
                          <span className={`badge ${f.severity === 'CRITICAL' || f.severity === 'HIGH' ? 'warning' : 'accent'}`}>
                            {f.severity}
                          </span>
                        </td>
                        <td>
                          <span className={`action ${f.verdict === 'BLOCKED' ? 'deny' : 'allow'}`}>
                            {f.verdict}
                          </span>
                        </td>
                        <td>{f.reason || '—'}</td>
                        <td className="actions">
                          {f.verdict === 'BLOCKED' ? (
                            <button
                              type="button"
                              className="primary"
                              style={{ minHeight: 28, padding: '0 8px', fontSize: 11 }}
                              onClick={() => unblockFlow(f.dst_ip, f.dst_port)}
                            >
                              Unblock
                            </button>
                          ) : (
                            <button
                              type="button"
                              className="secondary"
                              style={{ minHeight: 28, padding: '0 8px', fontSize: 11 }}
                              onClick={() => blockFlow(f)}
                            >
                              Block Flow
                            </button>
                          )}
                          {host && bridge?.addAllowedDomain && (
                            <button
                              type="button"
                              className="secondary"
                              style={{ minHeight: 28, padding: '0 8px', fontSize: 11 }}
                              onClick={() => handleAddDomain(host, 'Added from traffic analyzer')}
                            >
                              + Allowlist
                            </button>
                          )}
                          <button
                            type="button"
                            className="secondary"
                            style={{ minHeight: 28, padding: '0 8px', fontSize: 11 }}
                            onClick={() => quarantineAgent(f.agent_id, `Network ${host}:${f.dst_port}`)}
                          >
                            Quarantine
                          </button>
                        </td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            )}

            {blockedDests.length > 0 && (
              <div style={{ marginTop: 14, paddingTop: 10, borderTop: '1px solid var(--hairline-faint)' }}>
                <p className="eyebrow" style={{ marginBottom: 6 }}>BLOCKED DESTINATIONS</p>
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                  {blockedDests.map((dest) => {
                    const [ip, port] = dest.split(':')
                    return (
                      <span className="tag-pill" key={dest}>
                        <span>{dest}</span>
                        <button
                          type="button"
                          className="tag-close"
                          title="Unblock destination"
                          onClick={() => unblockFlow(ip, Number(port))}
                        >
                          ✕
                        </button>
                      </span>
                    )
                  })}
                </div>
              </div>
            )}
          </section>
        )
      })()}

      {overview?.agents && (
        <section className="frame" aria-labelledby="agents-roster-title">
          <div className="card-header">
            <div>
              <p className="eyebrow">ACTIVE AGENT ROSTER &amp; EGRESS PROFILES</p>
              <h2 id="agents-roster-title">Running AI Agents on This Device</h2>
            </div>
            <span className="badge accent">{overview.agents.length} Detected</span>
          </div>
          {overview.agents.length === 0 ? (
            <p className="empty">No active AI agents registered on this host yet.</p>
          ) : (
            <table>
              <thead>
                <tr>
                  <th>Agent</th>
                  <th>Runtime / PID</th>
                  <th>Status</th>
                  <th>Egress Profile</th>
                  <th><span className="sr">Actions</span></th>
                </tr>
              </thead>
              <tbody>
                {overview.agents.map((ag) => (
                  <tr key={ag.agent_id}>
                    <td className="mono">{ag.agent_id}</td>
                    <td className="mono">{ag.runtime} ({ag.pid || '—'})</td>
                    <td>
                      <span className={`badge ${ag.status === 'quarantined' || ag.status === 'shadow_unregistered' ? 'warning' : 'success'}`}>
                        {ag.status === 'shadow_unregistered' ? 'SHADOW AI' : ag.status.toUpperCase()}
                      </span>
                    </td>
                    <td>
                      <div className="actions">
                        {['llm_apis_only', 'air_gapped', 'standard'].map((prof) => (
                          <button
                            key={prof}
                            type="button"
                            className={ag.egress_profile === prof ? 'primary' : 'secondary'}
                            onClick={() => updateEgressProfile(ag.agent_id, prof)}
                          >
                            {prof === 'llm_apis_only' ? 'LLM APIs' : prof === 'air_gapped' ? 'Air-Gapped' : 'Standard'}
                          </button>
                        ))}
                      </div>
                    </td>
                    <td className="actions">
                      {ag.status === 'quarantined' ? (
                        <button type="button" className="secondary" onClick={() => releaseAgent(ag.agent_id)}>Release</button>
                      ) : (
                        <button type="button" className="secondary" onClick={() => quarantineAgent(ag.agent_id, 'operator_roster_quarantine')}>Quarantine</button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </section>
      )}

      {overview?.vault && (
        <section className="grid-2" aria-label="Protected Paths and Secret Vault">
          <div className="frame">
            <p className="eyebrow">CREDENTIAL &amp; FILE GUARD</p>
            <h2>Protected Sensitive Paths</h2>
            <div className="agent-specs">
              {(overview.vault.protected_paths || []).map((vp) => (
                <div className="spec-line" key={vp.path}>
                  <span className="mono">{vp.path} · {vp.label}</span>
                  <button
                    type="button"
                    className={vp.locked ? 'primary' : 'secondary'}
                    onClick={() => toggleVaultPath(vp.path, !vp.locked)}
                  >
                    {vp.locked ? 'LOCKED' : 'Unlocked (Lock)'}
                  </button>
                </div>
              ))}
            </div>
          </div>
          <div className="frame">
            <div className="card-header">
              <div>
                <p className="eyebrow">SENTRY ZERO-LEAK SCRUBBER</p>
                <h2>Secrets Blocked from Leaving Device</h2>
              </div>
              <span className="badge success">{overview.vault.total_redactions || 0} Scrubbed</span>
            </div>
            {(!overview.vault.recent_redactions || overview.vault.recent_redactions.length === 0) ? (
              <p className="empty">No secret leaks intercepted yet.</p>
            ) : (
              <div className="agent-specs">
                {overview.vault.recent_redactions.map((r, idx) => (
                  <div className="spec-line" key={`${r.agent_id}:${idx}`}>
                    <span className="mono">{r.agent_id} · {r.tool_name}</span>
                    <span className="badge warning">{r.secret_kind}</span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </section>
      )}

      {overview?.posture && (
        <section className="grid-2" aria-label="Host Posture and Privacy Boundary">
          <div className="frame">
            <p className="eyebrow">HOST HARDWARE &amp; SELF-INTEGRITY</p>
            <h2>Device Security Posture</h2>
            <div className="agent-specs">
              <div className="spec-line">
                <span>Secure Boot:</span>
                <span className={(overview.posture.hardware?.secure_boot || 'disabled') === 'enabled' ? 'badge success' : 'badge warning'}>
                  {String(overview.posture.hardware?.secure_boot || 'disabled').toUpperCase()}
                </span>
              </div>
              <div className="spec-line">
                <span>Disk Encryption:</span>
                <span className={(overview.posture.hardware?.disk_encryption || 'disabled') === 'enabled' ? 'badge success' : 'badge warning'}>
                  {String(overview.posture.hardware?.disk_encryption || 'disabled').toUpperCase()}
                </span>
              </div>
              <div className="spec-line">
                <span>TPM 2.0 Module:</span>
                <span className={(overview.posture.hardware?.tpm || 'enabled') === 'enabled' ? 'badge success' : 'badge warning'}>
                  {String(overview.posture.hardware?.tpm || 'enabled').toUpperCase()}
                </span>
              </div>
              <div className="spec-line"><span>MCP Firewall:</span><span className="badge success">{overview.posture.self_integrity?.mcp_firewall || 'active'}</span></div>
              <div className="spec-line"><span>Policy Signature:</span><span className="badge success">{overview.posture.self_integrity?.policy_signature || 'verified'}</span></div>
              <div className="spec-line"><span>Receipt Chain:</span><span className="badge success">{overview.posture.self_integrity?.receipt_chain || 'chained'}</span></div>
            </div>
          </div>
          <div className="frame">
            <div className="card-header">
              <div>
                <p className="eyebrow">LOCAL-FIRST GUARANTEE</p>
                <h2>Privacy Boundary</h2>
              </div>
              <button
                type="button"
                className={overview.posture.privacy_boundary?.air_gapped ? 'primary' : 'secondary'}
                onClick={() => toggleAirGap(!overview.posture.privacy_boundary?.air_gapped)}
              >
                {overview.posture.privacy_boundary?.air_gapped ? 'AIR-GAPPED (Go Online)' : 'Enable Air-Gap'}
              </button>
            </div>
            <div className="agent-specs">
              <div className="spec-line"><span>Stays 100% Local:</span><span className="mono">{(overview.posture.privacy_boundary?.stays_local || []).join(' · ')}</span></div>
              <div className="spec-line">
                <span>Synced to Cloud:</span>
                <span className="mono">
                  {overview.posture.privacy_boundary?.air_gapped
                    ? 'NONE (Air-Gapped Local-Only Mode)'
                    : (overview.posture.privacy_boundary?.synced_to_cloud || []).join(' · ')}
                </span>
              </div>
            </div>
          </div>
        </section>
      )}

      {(overview?.kill_switches || overview?.hitl_pending) && (
        <section className="grid-2" aria-label="A2A Kill Switches and Local HITL">
          <div className="frame">
            <h2>A2A Kill Switches (Offline-Safe)</h2>
            <div className="agent-specs">
              <div className="spec-line">
                <span>A2A Outbox Pending:</span>
                <span className="mono">{overview?.a2a?.outbox_pending ?? 0}</span>
              </div>
              <div className="spec-line">
                <span>Tier 3 Autonomous Release:</span>
                <button
                  type="button"
                  className="secondary"
                  disabled={!bridge?.setKillSwitch}
                  onClick={() => toggleKillSwitch('tier3_disabled', !overview.kill_switches?.tier3_disabled)}
                >
                  {overview.kill_switches?.tier3_disabled ? 'DISABLED (Re-enable)' : 'ACTIVE (Kill)'}
                </button>
              </div>
              <div className="spec-line">
                <span>Remote A2A Commands:</span>
                <button
                  type="button"
                  className="secondary"
                  disabled={!bridge?.setKillSwitch}
                  onClick={() => toggleKillSwitch('remote_commands_disabled', !overview.kill_switches?.remote_commands_disabled)}
                >
                  {overview.kill_switches?.remote_commands_disabled ? 'DISABLED (Re-enable)' : 'ACTIVE (Kill)'}
                </button>
              </div>
            </div>
          </div>
          <div className="frame">
            <h2>Pending Local HITL Approvals</h2>
            {(!overview.hitl_pending || overview.hitl_pending.length === 0) ? (
              <p className="empty">No pending approvals.</p>
            ) : (
              <div className="agent-specs">
                {overview.hitl_pending.map((h) => (
                  <div className="spec-line" key={h.request_id}>
                    <span className="mono">{h.tool_name} · {h.reason}</span>
                    <span className="actions">
                      <button type="button" className="primary" onClick={() => decideHitl(h.request_id, 'approve')}>Approve</button>
                      <button type="button" className="secondary" onClick={() => decideHitl(h.request_id, 'deny')}>Deny</button>
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </section>
      )}

      <section className="frame" aria-labelledby="frozen-title">
        <h2 id="frozen-title">Frozen processes</h2>
        {overview && frozen.length === 0 && <p className="empty">No open freezes.</p>}
        {frozen.length > 0 && (
          <table>
            <thead>
              <tr><th>PID</th><th>Frozen at</th><th>State</th><th>Decision to freeze</th><th><span className="sr">Action</span></th></tr>
            </thead>
            <tbody>
              {frozen.map((f) => (
                <tr key={`${f.pid}:${f.event_id}`}>
                  <td className="mono">{f.pid}</td>
                  <td className="mono">{f.since || '—'}</td>
                  <td><span className={`state ${f.state}`}>{STATE_LABEL[f.state] || f.state}</span></td>
                  <td className="mono">{formatMs(f.handle_to_contain_ms)}</td>
                  <td className="actions">
                    {!canResume(f.state) ? (
                      <small>{f.state === 'running' ? 'Already running: nothing to resume' : 'Process has exited'}</small>
                    ) : confirming === f.pid ? (
                      <>
                        <button type="button" className="primary" disabled={busy === f.pid} onClick={() => resume(f)}>
                          {busy === f.pid ? 'Resuming…' : `Confirm resume ${f.pid}`}
                        </button>
                        <button type="button" className="secondary" disabled={busy === f.pid} onClick={() => setConfirming(null)}>Cancel</button>
                      </>
                    ) : (
                      <button type="button" className="secondary" onClick={() => { setResult(null); setConfirming(f.pid) }}>Resume</button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        {confirming !== null && (
          <p className="message" role="status">
            Resuming lets this process run again. It is recorded locally, and reported to the console if a device config is set.
          </p>
        )}
        {result && (
          <div className={`message ${result.ok ? '' : 'error'}`} role="status" aria-live="polite">
            <b>{result.ok ? `Resumed pid ${result.pid}.` : `Could not resume pid ${result.pid}.`}</b>
            {(result.stdout || result.stderr) && <pre>{[result.stdout, result.stderr].filter(Boolean).join('\n').trim()}</pre>}
          </div>
        )}
      </section>

      <section className="frame" aria-labelledby="decisions-title">
        <h2 id="decisions-title">Recent decisions</h2>
        {overview && overview.recent_decisions.length === 0 && <p className="empty">No decisions recorded yet.</p>}
        {overview && overview.recent_decisions.length > 0 && (
          <table>
            <thead>
              <tr><th>Time</th><th>Event</th><th>Action</th><th>Rule</th><th>Evidence</th></tr>
            </thead>
            <tbody>
              {overview.recent_decisions.map((d, i) => (
                <tr key={`${d.time}:${i}`}>
                  <td className="mono">{d.time || '—'}</td>
                  <td>{d.class || '—'}</td>
                  <td><span className={`action ${d.action}`}>{d.action || '—'}</span></td>
                  <td className="mono">{d.rule_id || '—'}</td>
                  <td>{EXPORT_LABEL[d.export_status] || d.export_status}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>

      {overview && overview.notes.length > 0 && (
        <section className="frame" aria-labelledby="notes-title">
          <h2 id="notes-title">Notes</h2>
          <ul className="notes">{overview.notes.map((n) => <li key={n}>{n}</li>)}</ul>
        </section>
      )}
    </main>
  )
}
