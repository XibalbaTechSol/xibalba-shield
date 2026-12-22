import { useCallback, useEffect, useRef, useState } from 'react'
import {
  LayoutDashboard,
  Activity,
  Bot,
  Wifi,
  Lock,
  Cpu,
  FileText,
  Shield,
  RefreshCw,
  Download,
  Radio,
  Share2,
  Settings,
} from 'lucide-react'
import { KnowledgeGraph } from './KnowledgeGraph'
import { CloudUplinkPill } from './CloudUplinkPill'
import { CloudEnrollModal } from './CloudEnrollModal'
import { SettingsModal } from './SettingsModal'
import shieldLogo from './shield-logo.png'
import { resolveBridge } from './bridge'
import { EXPORT_LABEL, STATE_LABEL, canResume, formatMs } from './format'

const POLL_MS = 5000

// Catmull-Rom or Monotone cubic spline path generator for smooth aerospace SVG curves
function createSmoothPath(points) {
  if (points.length === 0) return ''
  if (points.length === 1) return `M ${points[0][0]},${points[0][1]}`
  if (points.length === 2) return `M ${points[0][0]},${points[0][1]} L ${points[1][0]},${points[1][1]}`

  let d = `M ${points[0][0]},${points[0][1]}`
  for (let i = 0; i < points.length - 1; i++) {
    const p0 = i > 0 ? points[i - 1] : points[i]
    const p1 = points[i]
    const p2 = points[i + 1]
    const p3 = i < points.length - 2 ? points[i + 2] : p2

    const cp1x = p1[0] + (p2[0] - p0[0]) / 6
    const cp1y = p1[1] + (p2[1] - p0[1]) / 6
    const cp2x = p2[0] - (p3[0] - p1[0]) / 6
    const cp2y = p2[1] - (p3[1] - p1[1]) / 6

    d += ` C ${cp1x.toFixed(1)},${cp1y.toFixed(1)} ${cp2x.toFixed(1)},${cp2y.toFixed(1)} ${p2[0].toFixed(1)},${p2[1].toFixed(1)}`
  }
  return d
}

function ActivityGraph({ title, eyebrow, buckets, series, maxOverride = null, unit = '', badgeText = '', id = 'graph' }) {
  const width = 520
  const height = 150
  const padL = 46
  const padR = 14
  const padT = 16
  const padB = 28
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
    <div className="frame telemetry-frame">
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
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 12, marginTop: -4, marginBottom: 8 }}>
          {series.map((s) => (
            <span key={s.key} className="mono" style={{ fontSize: 11, color: s.color }}>
              ■ {s.label}
            </span>
          ))}
        </div>
      )}
      <svg viewBox={`0 0 ${width} ${height}`} style={{ width: '100%', height: 160, display: 'block', overflow: 'visible' }}>
        <defs>
          {series.map((s) => (
            <linearGradient key={s.key} id={`grad-${id}-${s.key}`} x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor={s.color} stopOpacity="0.22" />
              <stop offset="100%" stopColor={s.color} stopOpacity="0.01" />
            </linearGradient>
          ))}
        </defs>
        {[0, 0.5, 1].map((f) => {
          const y = padT + plotH * (1 - f)
          return (
            <g key={f}>
              <line x1={padL} y1={y} x2={width - padR} y2={y} stroke="#262b30" strokeWidth="1" strokeDasharray={f === 0.5 ? '3,3' : 'none'} />
              <text x={padL - 8} y={y + 3.5} textAnchor="end" fill="#9aa1a8" fontSize="10" fontFamily="monospace">
                {formatTick(maxVal * f)}
              </text>
            </g>
          )
        })}
        {series.map((s) => {
          const rawPts = buckets.map((b, i) => {
            const x = padL + i * stepX
            const ratio = Math.min(1, Math.max(0, Number(b[s.key] || 0) / maxVal))
            const y = padT + plotH * (1 - ratio)
            return [x, y]
          })
          const smoothPath = createSmoothPath(rawPts)
          const lastX = padL + (buckets.length - 1) * stepX
          const baseY = padT + plotH
          const areaD = `${smoothPath} L ${lastX.toFixed(1)},${baseY.toFixed(1)} L ${padL},${baseY.toFixed(1)} Z`

          return (
            <g key={s.key}>
              <path d={areaD} fill={`url(#grad-${id}-${s.key})`} />
              <path d={smoothPath} fill="none" stroke={s.color} strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
              {rawPts.map(([x, y], i) => (
                <rect key={i} x={x - 2} y={y - 2} width="4" height="4" fill={s.color} />
              ))}
            </g>
          )
        })}
        {buckets.map((b, i) => (
          (i % 2 === 0 || i === buckets.length - 1) ? (
            <text
              key={b.label + i}
              x={padL + i * stepX}
              y={height - 8}
              textAnchor="middle"
              fill="#9aa1a8"
              fontSize="10"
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

const NAV_ITEMS = [
  { id: 'dashboard', label: 'Command Center', icon: LayoutDashboard },
  { id: 'graph', label: 'Topology Graph', icon: Share2 },
  { id: 'telemetry', label: 'Live Telemetry', icon: Activity },
  { id: 'agents', label: 'Agent Fleet & Tasks', icon: Bot },
  { id: 'network', label: 'Network Sentinel', icon: Wifi },
  { id: 'vault', label: 'Sentry Vault', icon: Lock },
  { id: 'posture', label: 'Hardware Posture', icon: Cpu },
  { id: 'audit', label: 'Audit SIEM', icon: FileText },
]

export function App() {
  const bridge = useRef(resolveBridge()).current
  const [overview, setOverview] = useState(null)
  const [error, setError] = useState('')
  const [confirming, setConfirming] = useState(null) // pid awaiting confirmation
  const [busy, setBusy] = useState(null) // pid being resumed
  const [result, setResult] = useState(null) // last resume outcome
  const [enrollModalOpen, setEnrollModalOpen] = useState(false)
  const [settingsOpen, setSettingsOpen] = useState(false)
  const tauriResHistoryRef = useRef([])

  const [activeTab, setActiveTab] = useState(() => {
    try {
      const h = (window.location.hash || '').replace(/^#/, '')
      if (NAV_ITEMS.some((item) => item.id === h)) {
        return h
      }
    } catch {}
    return 'dashboard'
  })

  // Keep the view in sync with the URL so browser back/forward and deep links work.
  useEffect(() => {
    const onHashChange = () => {
      const h = (window.location.hash || '').replace(/^#/, '')
      if (NAV_ITEMS.some((item) => item.id === h)) setActiveTab(h)
    }
    window.addEventListener('hashchange', onHashChange)
    return () => window.removeEventListener('hashchange', onHashChange)
  }, [])

  const handleTabChange = (tabId) => {
    setActiveTab(tabId)
    try {
      window.location.hash = `#${tabId}`
    } catch {}
  }

  const refresh = useCallback(async () => {
    if (!bridge) return
    try {
      const next = await bridge.overview()
      if (next?.resources?.current && !next.resources.buckets) {
        const cur = next.resources.current
        const prev = tauriResHistoryRef.current
        // Append only observed samples; never replicate one sample into a
        // fabricated 12-bucket history.
        const appended = [...prev.slice(-11), { ...cur, label: 'now' }]
        const updated = appended.map((b, idx, arr) => ({
          ...b,
          label: idx === arr.length - 1 ? 'now' : `-${(arr.length - 1 - idx) * 5}s`,
        }))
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
  const maliciousCount = overview?.malicious_tasks?.length || 0
  const listeningCount = overview?.ports_monitor?.listening_count || 0
  const scrubbedCount = overview?.vault?.total_redactions || 0
  const isQuarantined = overview?.protection?.device_quarantined || false

  return (
    <div className="app-shell">
      {/* Industry Blue Steel Navigation Sidebar */}
      <aside className="device-sidebar" aria-label="Shield Navigation">
        <div className="sidebar-header">
          <div className="brand-row">
            <div className="brand-icon">
              <img src={shieldLogo} alt="Xibalba Shield" className="brand-logo-img" />
            </div>
            <div className="brand-text">
              <span className="brand-title">Xibalba Shield</span>
              <span className="brand-sub">{bridge?.transport === 'tauri' ? 'Desktop Cockpit' : 'Localhost Cockpit'}</span>
            </div>
          </div>
          <div className="sidebar-status-row">
            <div className="plane-pill edge" title="Edge Sentinel Plane: Real-time Host EDR & Kernel Enforcement">
              <span className="pulse-dot" style={{ background: '#94bce3' }} />
              <span>Edge Sentinel</span>
            </div>
            <div className={`host-status-pill ${isQuarantined ? 'quarantined' : ''}`}>
              <span className="pulse-dot" />
              <span>{isQuarantined ? 'Quarantined' : 'Enforcing'}</span>
            </div>
          </div>
        </div>

        <nav className="sidebar-nav">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon
            let badge = null
            if (item.id === 'agents' && (maliciousCount > 0 || confirmed > 0)) {
              badge = <span className="nav-badge alert">{maliciousCount + confirmed}</span>
            } else if (item.id === 'network' && listeningCount > 0) {
              badge = <span className="nav-badge active-count">{listeningCount}</span>
            } else if (item.id === 'vault' && scrubbedCount > 0) {
              badge = <span className="nav-badge">{scrubbedCount}</span>
            }

            return (
              <button
                key={item.id}
                type="button"
                className={`nav-item ${activeTab === item.id ? 'active' : ''}`}
                aria-current={activeTab === item.id ? 'page' : undefined}
                onClick={() => handleTabChange(item.id)}
              >
                <div className="nav-item-content">
                  <Icon size={16} className="nav-icon" />
                  <span>{item.label}</span>
                </div>
                {badge}
              </button>
            )
          })}
        </nav>

        <div className="sidebar-footer">
          <CloudUplinkPill
            deviceInfo={info}
            bridge={bridge}
            onSync={refresh}
            onOpenEnroll={() => setEnrollModalOpen(true)}
          />
          <div className="footer-meta">
            <span className="footer-meta-label">Endpoint DID</span>
            <button
              type="button"
              className="mono footer-did-button"
              title={info?.agent_did || 'local-host'}
              onClick={() => {
                if (info?.agent_did) {
                  navigator.clipboard?.writeText(info.agent_did)
                }
              }}
            >
              <span>{info?.agent_did ? `${info.agent_did.slice(0, 22)}…` : 'did:integrity:local'}</span>
              <span className="did-copy-hint">COPY</span>
            </button>
          </div>
          <div className="footer-meta">
            <span className="footer-meta-label">Protection Mode</span>
            <div className="protection-toggle" role="group" aria-label="Protection mode">
              <button
                type="button"
                aria-pressed={overview?.protection?.mode === 'enforce'}
                className={overview?.protection?.mode === 'enforce' ? 'primary' : 'secondary'}
                onClick={() => changeProtectionMode('enforce')}
              >
                Enforce
              </button>
              <button
                type="button"
                aria-pressed={overview?.protection?.mode === 'observe'}
                className={overview?.protection?.mode === 'observe' ? 'primary' : 'secondary'}
                onClick={() => changeProtectionMode('observe')}
              >
                Observe
              </button>
            </div>
          </div>
          <div className="sidebar-actions">
            {bridge?.exportAuditBundle && (
              <button type="button" className="secondary" onClick={downloadAuditBundle} title="Export Signed Audit Bundle">
                <Download size={12} /> Audit
              </button>
            )}
            <button type="button" className="secondary" onClick={refresh} title="Refresh Live State">
              <RefreshCw size={12} /> Sync
            </button>
          </div>
        </div>
      </aside>

      {/* Main App Content Viewport */}
      <div className="device-main">
        <header className="device-topbar">
          <div className="topbar-left">
            <p className="topbar-eyebrow">
              <Radio size={12} />
              XIBALBA SHIELD · ENDPOINT CONFINEMENT
            </p>
            <h1 className="topbar-title">
              {overview ? (confirmed === 0 ? 'Nothing frozen' : `${confirmed} frozen`) : 'Reading device state…'}
            </h1>
          </div>
          <div className="topbar-right">
            <a
              className="badge success"
              href="https://xibalba-shield.onrender.com"
              target="_blank"
              rel="noopener noreferrer"
              title="Open Shield on Render"
            >
              Shield on Render ↗
            </a>
            {bridge?.exportAuditBundle && (
              <button type="button" className="secondary" onClick={downloadAuditBundle}>
                <Download size={14} /> Export Signed Audit
              </button>
            )}
            <button type="button" className="secondary" onClick={refresh}>
              <RefreshCw size={14} /> Refresh
            </button>
            <button
              type="button"
              className="secondary"
              onClick={() => setSettingsOpen(true)}
              title="Configure local Shield"
            >
              <Settings size={14} /> Settings
            </button>
          </div>
        </header>

        <main className="device-container">
          {error && <p className="message error" role="alert">Could not read the device: {error}</p>}

          {/* VIEW: DASHBOARD (Command Center) */}
          {activeTab === 'dashboard' && (
            <>
              {info && (
                <section className="identity-bar" aria-label="Endpoint Identity">
                  <div className="identity-main">
                    <div className="identity-meta">
                      <h2 className="identity-title">
                        {info.endpoint_identity || 'Local Host'}
                      </h2>
                      <span className="badge accent">{info.device_role || 'role unknown'}</span>
                      <span className="badge success">{info.security?.key_boundary_status && info.security.key_boundary_status !== 'unknown' ? info.security.key_boundary_status : 'Key boundary unknown'}</span>
                    </div>
                    <div className="identity-extra-meta">
                      <span className="badge subtle">
                        TENANT: {info.tenant_id || 'not enrolled'}
                      </span>
                    </div>
                  </div>
                  <div className="identity-grid">
                    <div className="identity-field">
                      <span className="field-label">Confined Agent DID</span>
                      <span className="mono field-value">{info.agent_did}</span>
                    </div>
                    <div className="identity-field">
                      <span className="field-label">Cryptographic Key Boundary</span>
                      <span className="mono field-value">{info.key_path || 'key path not reported'}</span>
                    </div>
                    <div className="identity-field">
                      <span className="field-label">Device Identifier</span>
                      <span className="mono field-value">{info.device_id || 'unconfigured'}</span>
                    </div>
                  </div>
                </section>
              )}

              {/* KPI Telemetry Ribbon */}
              <section className="kpi-ribbon" aria-label="System KPI Telemetry">
                <div className="kpi-card success">
                  <span className="kpi-label">Security Posture</span>
                  <span className="kpi-val" style={{ color: '#b5d9fd', fontSize: 18 }}>{overview?.posture?.self_integrity?.did_key_permissions && overview.posture.self_integrity.did_key_permissions !== 'unknown' ? overview.posture.self_integrity.did_key_permissions : 'Unknown'}</span>
                  <span className="kpi-sub">Key boundary (reported only)</span>
                </div>
                <div className="kpi-card">
                  <span className="kpi-label">CPU Compute</span>
                  <span className="kpi-val">{overview?.resources?.current?.cpu_pct ?? '—'}{overview?.resources?.current?.cpu_pct != null ? '%' : ''}</span>
                  <span className="kpi-sub">{overview?.resources?.current?.cpu_cores ? `${overview.resources.current.cpu_cores} Cores` : 'CPU unavailable'}</span>
                </div>
                <div className="kpi-card">
                  <span className="kpi-label">Host Memory</span>
                  <span className="kpi-val">{overview?.resources?.current?.ram_pct ?? '—'}{overview?.resources?.current?.ram_pct != null ? '%' : ''}</span>
                  <span className="kpi-sub">{overview?.resources?.current?.ram_used_gb ? `${overview.resources.current.ram_used_gb} / ${overview.resources.current.ram_total_gb} GB` : 'RAM unavailable'}</span>
                </div>
                <div className="kpi-card">
                  <span className="kpi-label">Confinement Latency</span>
                  <span className="kpi-val" style={{ color: '#94bce3' }}>—</span>
                  <span className="kpi-sub">Confinement latency not measured here</span>
                </div>
                <div className="kpi-card warning">
                  <span className="kpi-label">Protection Mode</span>
                  <span className="kpi-val" style={{ fontSize: 16 }}>
                    {String(overview?.protection?.mode || 'unknown').toUpperCase()}
                  </span>
                  <span className="kpi-sub">{overview?.protection?.device_quarantined ? 'Quarantined' : overview?.protection?.mode ? 'Mode reported by device' : 'Mode unknown'}</span>
                </div>
              </section>

              {/* Dual-Agent Closed-Loop Control Chassis */}
              {info && (
                <section className="grid-2" aria-label="Dual-Agent Architecture">
                  <div className="agent-card local-agent">
                    <div className="card-header">
                      <div>
                        <p className="eyebrow">TIER 1 · DETERMINISTIC ENFORCEMENT</p>
                        <h3>Fast Local Agent (JEV Confinement)</h3>
                      </div>
                      <span className="badge accent">{info.local_agent_status || 'unknown'}</span>
                    </div>
                    <p className="card-desc">
                      Continuous in-kernel and eBPF syscall interception. Executes deterministic SIGSTOP process confinement before malicious payload execution can compromise host state.
                    </p>
                    <div className="stats-row">
                      <div className="stat-item">
                        <span className="stat-val">—</span>
                        <span className="stat-lbl">Containment Latency</span>
                      </div>
                      <div className="stat-item">
                        <span className="stat-val">{info.decisions_count != null ? info.decisions_count.toLocaleString() : '—'}</span>
                        <span className="stat-lbl">Local Decisions Checked</span>
                      </div>
                      <div className="stat-item">
                        <span className="stat-val">{confirmed}</span>
                        <span className="stat-lbl">Active Interceptions</span>
                      </div>
                    </div>
                    <div className="agent-specs">
                      <div className="spec-line"><span>Engine:</span><span className="mono">JEV Sub-millisecond Boundary</span></div>
                      <div className="spec-line"><span>Signal Primitive:</span><span className="mono">SIGSTOP Process Freeze</span></div>
                      <div className="spec-line"><span>Audit Ledger:</span><span className="mono">~/.xibalba-shield/decisions.jsonl</span></div>
                    </div>
                  </div>

                  <div className="agent-card cloud-agent">
                    <div className="card-header">
                      <div>
                        <p className="eyebrow">TIER 2 · ASYNCHRONOUS REASONING</p>
                        <h3>Cloud Inference Agent (Fleet Loop)</h3>
                      </div>
                      <span className="badge success">{info.cloud_agent_status || 'unknown'}</span>
                    </div>
                    <p className="card-desc">
                      Deep contextual AI reasoning on local detection events. Correlates multi-turn prompts, identifies agent jailbreaks, detects prompt injection, and pushes dynamic policy updates.
                    </p>
                    <div className="stats-row">
                      <div className="stat-item">
                        <span className="stat-val">{info.backend_url ? 'Configured' : 'Not configured'}</span>
                        <span className="stat-lbl">Control Plane</span>
                      </div>
                      <div className="stat-item">
                        <span className="stat-val">—</span>
                        <span className="stat-lbl">Pairing Protocol (unreported)</span>
                      </div>
                      <div className="stat-item">
                        <span className="stat-val">—</span>
                        <span className="stat-lbl">Fleet Policy Sync</span>
                      </div>
                    </div>
                    <div className="agent-specs">
                      <div className="spec-line"><span>Control Plane:</span><span className="mono">{info.backend_url || 'not configured'}</span></div>
                      <div className="spec-line"><span>Tenant Organization:</span><span className="mono">{info.tenant_id || 'not enrolled'}</span></div>
                      <div className="spec-line"><span>Telemetry Egress:</span><span className="mono">{info.network?.cloud_egress_url || 'not configured'}</span></div>
                    </div>
                  </div>
                </section>
              )}

              {/* Time Series Telemetry Charts */}
              {overview?.resources?.buckets && (
                <section className="grid-2" aria-label="CPU and RAM Resource Graphs">
                  <ActivityGraph
                    id="dash-cpu"
                    eyebrow="HOST COMPUTE TELEMETRY"
                    title="CPU Utilization"
                    buckets={overview.resources.buckets}
                    maxOverride={100}
                    unit="%"
                    badgeText={`${overview.resources.current?.cpu_pct ?? 0}%${overview.resources.current?.cpu_cores ? ` · ${overview.resources.current.cpu_cores} Cores` : ''}${overview.resources.current?.cpu_ghz ? ` · ${overview.resources.current.cpu_ghz} GHz` : ''}`}
                    series={[
                      { key: 'cpu_pct', label: 'CPU %', color: '#94bce3' },
                    ]}
                  />
                  <ActivityGraph
                    id="dash-ram"
                    eyebrow="HOST MEMORY & SWAP TELEMETRY"
                    title="RAM & Swap Utilization"
                    buckets={overview.resources.buckets}
                    maxOverride={100}
                    unit="%"
                    badgeText={`RAM ${overview.resources.current?.ram_pct ?? 0}% (${overview.resources.current?.ram_used_gb ?? 0}/${overview.resources.current?.ram_total_gb ?? 0} GB) · Swap ${overview.resources.current?.swap_pct ?? 0}%`}
                    series={[
                      { key: 'ram_pct', label: 'RAM %', color: '#749dc4' },
                      { key: 'swap_pct', label: 'Swap %', color: '#d7aa6c' },
                    ]}
                  />
                </section>
              )}

              {/* Hardware Telemetry & Defensive Posture */}
              {info && (
                <>
                  <section className="frame" aria-label="Network Telemetry">
                    <h2>Network &amp; Hardware Telemetry</h2>
                    <div className="telemetry-grid">
                      <div className="telemetry-card">
                        <span className="telemetry-label">Active Interface</span>
                        <span className="telemetry-val">{info.network?.interface_name || 'unknown'}</span>
                      </div>
                      <div className="telemetry-card">
                        <span className="telemetry-label">Hardware MAC Address</span>
                        <span className="telemetry-val">{info.network?.mac_address || 'unknown'}</span>
                      </div>
                      <div className="telemetry-card">
                        <span className="telemetry-label">Local IPv4 Address</span>
                        <span className="telemetry-val">{info.network?.local_ip || 'unknown'}</span>
                      </div>
                      <div className="telemetry-card">
                        <span className="telemetry-label">Default Gateway</span>
                        <span className="telemetry-val">{info.network?.gateway_ip || 'unknown'}</span>
                      </div>
                      <div className="telemetry-card">
                        <span className="telemetry-label">Local Loopback Port</span>
                        <span className="telemetry-val">{info.network?.loopback_port ? `Port ${info.network.loopback_port}` : 'unknown'}</span>
                      </div>
                      <div className="telemetry-card">
                        <span className="telemetry-label">Egress Confinement</span>
                        <span className="telemetry-val">{info.network?.egress_confined == null ? 'Unknown' : info.network.egress_confined ? 'Confined (reported)' : 'Not confined (reported)'}</span>
                      </div>
                    </div>
                  </section>

                  <section className="frame" aria-label="Agent Defensive Posture">
                    <h2>Endpoint AI Agent Security Posture</h2>
                    <div className="posture-grid">
                      <div className="posture-card">
                        <h3 className="posture-title">MCP Tool Call Firewall</h3>
                        <p className="posture-desc">
                          Inspects JSON-RPC tool parameters before execution. Intercepts filesystem traversal, dangerous shell operators, and sensitive key paths.
                        </p>
                        <span className="badge accent">{info.security?.mcp_firewall_status || 'unknown'}</span>
                      </div>
                      <div className="posture-card">
                        <h3 className="posture-title">Landlock &amp; Cgroups Sandboxing</h3>
                        <p className="posture-desc">
                          Applies kernel-level filesystem write barriers and memory/CPU quotas to prevent unconstrained agent rogue processes.
                        </p>
                        <span className="badge success">{info.security?.process_isolation_mode || 'unknown'}</span>
                      </div>
                      <div className="posture-card">
                        <h3 className="posture-title">Denial-of-Wallet Breaker</h3>
                        <p className="posture-desc">
                          Enforces continuous token burst ceilings and API loop circuit breakers to prevent runaway autonomous spending loops.
                        </p>
                        <span className="badge warning">{info.security?.circuit_breaker_status || 'unknown'}</span>
                      </div>
                      <div className="posture-card">
                        <h3 className="posture-title">Integrity Provenance Anchor</h3>
                        <p className="posture-desc">
                          Every decision, tool invocation, and freeze event is committed to a cryptographic Merkle tree bound to the Integrity protocol.
                        </p>
                        <span className="badge success">{overview?.posture?.self_integrity?.receipt_chain || 'unknown'}</span>
                      </div>
                    </div>
                  </section>
                </>
              )}

              {/* Frozen Processes Triage */}
              <section className="frame" aria-labelledby="frozen-title">
                <div className="card-header">
                  <div>
                    <p className="eyebrow">PROCESS CONFINEMENT (SIGSTOP)</p>
                    <h2 id="frozen-title">Frozen Processes</h2>
                  </div>
                  <span className={`badge ${frozen.length > 0 ? 'warning' : 'success'}`}>
                    {frozen.length === 0 ? 'Clean State' : `${frozen.length} Intercepted`}
                  </span>
                </div>
                {overview && frozen.length === 0 && (
                  <div className="empty-state-box">
                    <Shield size={22} className="empty-icon-shield" />
                    <div className="empty-state-text">
                      <span className="empty-title">All Host Processes Unconstrained</span>
                      <p className="empty">No open freezes.</p>
                      <span className="empty-sub">JEV eBPF kernel monitors are active. Zero anomalous syscalls or freezes detected.</span>
                    </div>
                  </div>
                )}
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

              {/* Recent Decisions */}
              <section className="frame" aria-labelledby="decisions-title">
                <div className="card-header">
                  <div>
                    <p className="eyebrow">CRYPTOGRAPHIC PROVENANCE LEDGER</p>
                    <h2 id="decisions-title">Recent Decisions</h2>
                  </div>
                  <span className="badge accent">
                    {overview?.recent_decisions?.length || 0} Recorded
                  </span>
                </div>
                {overview && overview.recent_decisions.length === 0 && (
                  <div className="empty-state-box">
                    <FileText size={22} className="empty-icon-shield" />
                    <div className="empty-state-text">
                      <span className="empty-title">Audit Ledger Clean</span>
                      <p className="empty">No decisions recorded yet.</p>
                      <span className="empty-sub">No recent enforcement verdicts or violations recorded in local telemetry ring buffer.</span>
                    </div>
                  </div>
                )}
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
            </>
          )}

          {/* VIEW: TOPOLOGY KNOWLEDGE GRAPH */}
          {activeTab === 'graph' && (
            <KnowledgeGraph cloudConsoleUrl={info?.backend_url || 'https://xibalba-shield.onrender.com'} />
          )}

          {/* VIEW: TELEMETRY (Silicon & Deep Resource Graphs) */}
          {activeTab === 'telemetry' && (
            <>
              {overview?.resources?.buckets ? (
                <>
                  <section className="grid-2" aria-label="CPU and RAM Resource Graphs">
                    <ActivityGraph
                      id="tel-cpu"
                      eyebrow="HOST COMPUTE TELEMETRY"
                      title="CPU Utilization"
                      buckets={overview.resources.buckets}
                      maxOverride={100}
                      unit="%"
                      badgeText={`${overview.resources.current?.cpu_pct ?? 0}%${overview.resources.current?.cpu_cores ? ` · ${overview.resources.current.cpu_cores} Cores` : ''}${overview.resources.current?.cpu_ghz ? ` · ${overview.resources.current.cpu_ghz} GHz` : ''}`}
                      series={[
                        { key: 'cpu_pct', label: 'CPU %', color: '#94bce3' },
                      ]}
                    />
                    <ActivityGraph
                      id="tel-ram"
                      eyebrow="HOST MEMORY & SWAP TELEMETRY"
                      title="RAM & Swap Utilization"
                      buckets={overview.resources.buckets}
                      maxOverride={100}
                      unit="%"
                      badgeText={`RAM ${overview.resources.current?.ram_pct ?? 0}% (${overview.resources.current?.ram_used_gb ?? 0}/${overview.resources.current?.ram_total_gb ?? 0} GB) · Swap ${overview.resources.current?.swap_pct ?? 0}%`}
                      series={[
                        { key: 'ram_pct', label: 'RAM %', color: '#749dc4' },
                        { key: 'swap_pct', label: 'Swap %', color: '#d7aa6c' },
                      ]}
                    />
                  </section>

                  <section className="grid-2" aria-label="System Load and Network Throughput Graphs">
                    <ActivityGraph
                      id="tel-load"
                      eyebrow="KERNEL RUN-QUEUE TELEMETRY"
                      title="System Load Average"
                      buckets={overview.resources.buckets}
                      badgeText={`${overview.resources.current?.load_1m ?? 0} / ${overview.resources.current?.load_5m ?? 0} / ${overview.resources.current?.load_15m ?? 0}${overview.resources.current?.threads_total ? ` · ${overview.resources.current.threads_total} Threads` : ''}`}
                      series={[
                        { key: 'load_1m', label: 'Load 1m', color: '#94bce3' },
                        { key: 'load_5m', label: 'Load 5m', color: '#597ea3' },
                        { key: 'load_15m', label: 'Load 15m', color: '#9aa1a8' },
                      ]}
                    />
                    <ActivityGraph
                      id="tel-net"
                      eyebrow="PHYSICAL NIC TELEMETRY (/proc/net/dev)"
                      title="Network Interface Throughput"
                      buckets={overview.resources.buckets}
                      unit=" KB/s"
                      badgeText={`RX ${overview.resources.current?.net_rx_kbps ?? 0} KB/s · TX ${overview.resources.current?.net_tx_kbps ?? 0} KB/s`}
                      series={[
                        { key: 'net_rx_kbps', label: 'Download (RX KB/s)', color: '#b5d9fd' },
                        { key: 'net_tx_kbps', label: 'Upload (TX KB/s)', color: '#749dc4' },
                      ]}
                    />
                  </section>

                  <section className="grid-2" aria-label="Disk IO and TCP Socket Graphs">
                    <ActivityGraph
                      id="tel-disk"
                      eyebrow="STORAGE BLOCK I/O (/proc/diskstats)"
                      title="Disk I/O Throughput"
                      buckets={overview.resources.buckets}
                      unit=" KB/s"
                      badgeText={`Read ${overview.resources.current?.disk_read_kbps ?? 0} KB/s · Write ${overview.resources.current?.disk_write_kbps ?? 0} KB/s`}
                      series={[
                        { key: 'disk_read_kbps', label: 'Disk Read (KB/s)', color: '#94bce3' },
                        { key: 'disk_write_kbps', label: 'Disk Write (KB/s)', color: '#fb923c' },
                      ]}
                    />
                    <ActivityGraph
                      id="tel-tcp"
                      eyebrow="KERNEL SOCKET TABLE (/proc/net/tcp)"
                      title="TCP Socket States"
                      buckets={overview.resources.buckets}
                      badgeText={`${overview.resources.current?.tcp_established ?? 0} Estab · ${overview.resources.current?.tcp_listen ?? 0} Listen · ${overview.resources.current?.tcp_time_wait ?? 0} Wait`}
                      series={[
                        { key: 'tcp_established', label: 'Established', color: '#94bce3' },
                        { key: 'tcp_listen', label: 'Listening', color: '#b5d9fd' },
                        { key: 'tcp_time_wait', label: 'Time-Wait / Closing', color: '#d7aa6c' },
                      ]}
                    />
                  </section>

                  <section className="grid-2" aria-label="Hardware Thermals and Scheduler Graphs">
                    <ActivityGraph
                      id="tel-thermal"
                      eyebrow="SILICON SENSORS (/sys/class/hwmon)"
                      title="Hardware Thermals"
                      buckets={overview.resources.buckets}
                      maxOverride={100}
                      unit="°C"
                      badgeText={`CPU ${overview.resources.current?.cpu_temp_c ?? 0}°C${overview.resources.current?.gpu_temp_c ? ` · GPU ${overview.resources.current.gpu_temp_c}°C` : ''}`}
                      series={[
                        { key: 'cpu_temp_c', label: 'CPU Temp (°C)', color: '#f87171' },
                        { key: 'gpu_temp_c', label: 'GPU Temp (°C)', color: '#d7aa6c' },
                      ]}
                    />
                    <ActivityGraph
                      id="tel-sched"
                      eyebrow="KERNEL SCHEDULER (/proc/stat)"
                      title="Context Switches & Interrupts"
                      buckets={overview.resources.buckets}
                      unit=" k/s"
                      badgeText={`${overview.resources.current?.ctxt_kps ?? 0}k ctxt/s · ${overview.resources.current?.intr_kps ?? 0}k intr/s`}
                      series={[
                        { key: 'ctxt_kps', label: 'Context Switches (k/s)', color: '#416180' },
                        { key: 'intr_kps', label: 'Interrupts (k/s)', color: '#94bce3' },
                      ]}
                    />
                  </section>
                </>
              ) : (
                <div className="frame">
                  <p className="empty">Gathering silicon and resource telemetry from host /proc…</p>
                </div>
              )}

              {overview?.activity_series?.buckets && (
                <section className="grid-2" aria-label="Live Activity Graphs">
                  <ActivityGraph
                    id="tel-act"
                    eyebrow="REAL-TIME ENFORCEMENT TELEMETRY"
                    title="Agent Activity & Blocks"
                    buckets={overview.activity_series.buckets}
                    series={[
                      { key: 'allowed', label: 'Allowed', color: '#94bce3' },
                      { key: 'blocked', label: 'Blocked', color: '#d88383' },
                      { key: 'redactions', label: 'Secrets Scrubbed', color: '#d7aa6c' },
                    ]}
                  />
                  <ActivityGraph
                    id="tel-netflows"
                    eyebrow="SOCKET & EGRESS TELEMETRY"
                    title="Network Flows Over Time"
                    buckets={overview.activity_series.buckets}
                    series={[
                      { key: 'network_flows', label: 'Network Flows', color: '#b5d9fd' },
                      { key: 'blocked', label: 'Blocked Events', color: '#d88383' },
                    ]}
                  />
                </section>
              )}
            </>
          )}

          {/* VIEW: AGENTS (Roster, Shadow AI, Malicious Tasks, Freeze Triage) */}
          {activeTab === 'agents' && (
            <>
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
                            <td className="mono">
                              <div>{ag.agent_id}</div>
                              {ag.did_class && (
                                <span className="badge" style={{ marginRight: 4 }}>{ag.did_class}</span>
                              )}
                              {ag.erc8004?.token_id && (
                                <span className="badge accent">
                                  ERC-8004 #{ag.erc8004.token_id} · c{ag.erc8004.chain_id} ({String(ag.erc8004.binding_state || '').replace('Binding', '')})
                                </span>
                              )}
                            </td>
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

              {overview?.malicious_tasks && (
                <section className="frame" aria-labelledby="malicious-title">
                  <div className="card-header">
                    <div>
                      <p className="eyebrow">SECURITY INCIDENTS &amp; INTERCEPTIONS</p>
                      <h2 id="malicious-title">Malicious &amp; Blocked Agent Tasks</h2>
                    </div>
                    <span className="badge danger">{overview.malicious_tasks.length} Incidents</span>
                  </div>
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

              {/* Frozen Processes Triage in Agents View */}
              <section className="frame">
                <div className="card-header">
                  <div>
                    <p className="eyebrow">PROCESS LIFECYCLE TRIAGE</p>
                    <h2>Frozen Agent Processes</h2>
                  </div>
                  <span className="badge accent">{confirmed} Stopped</span>
                </div>
                {frozen.length === 0 ? (
                  <p className="empty">No open freezes.</p>
                ) : (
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
              </section>
            </>
          )}

          {/* VIEW: NETWORK (Port Monitor & Flows) */}
          {activeTab === 'network' && (
            <>
              {overview?.ports_monitor && (
                <section className="frame" aria-labelledby="ports-monitor-title">
                  <div className="card-header">
                    <div>
                      <p className="eyebrow">HOST SOCKET SURFACE (/proc/net/tcp)</p>
                      <h2 id="ports-monitor-title">Network Port Monitor</h2>
                    </div>
                    <div className="actions">
                      <span className="badge accent">{overview.ports_monitor.listening_count || 0} Listening</span>
                      <span className={`badge ${(overview.ports_monitor.exposed_count || 0) > 0 ? 'warning' : 'success'}`}>
                        {overview.ports_monitor.exposed_count || 0} LAN Exposed
                      </span>
                    </div>
                  </div>
                  {(!overview.ports_monitor.ports || overview.ports_monitor.ports.length === 0) ? (
                    <p className="empty">No listening ports detected.</p>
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
                        {overview.ports_monitor.ports.map((p) => (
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
                              {!p.blocked && bridge?.blockNetworkFlow && (
                                <button
                                  type="button"
                                  className="secondary"
                                  onClick={() => blockFlow({
                                    dst_ip: p.bind_address,
                                    dst_port: p.port,
                                    dst_host: p.bind_address,
                                    agent_id: p.process_name,
                                  })}
                                >
                                  Block Port
                                </button>
                              )}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  )}
                </section>
              )}

              {overview?.agent_network && (
                <section className="frame" aria-labelledby="agent-net-title">
                  <div className="card-header">
                    <div>
                      <p className="eyebrow">PER-AGENT EGRESS &amp; SOCKET TELEMETRY</p>
                      <h2 id="agent-net-title">Agent Network Traffic &amp; Flows</h2>
                    </div>
                    <span className="badge accent">
                      {overview.agent_network.blocked_destinations?.length || 0} Blocked Destinations
                    </span>
                  </div>
                  {overview.agent_network.flows.length === 0 ? (
                    <p className="empty">No active or flagged agent network flows recorded.</p>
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
                        {overview.agent_network.flows.map((f) => (
                          <tr key={f.flow_id}>
                            <td className="mono">{f.agent_id} ({f.process_name} · {f.pid})</td>
                            <td className="mono">{f.protocol} {f.dst_host}:{f.dst_port}</td>
                            <td><span className={`badge ${f.severity === 'CRITICAL' || f.severity === 'HIGH' ? 'warning' : 'accent'}`}>{f.severity}</span></td>
                            <td><span className={`action ${f.verdict === 'BLOCKED' ? 'deny' : 'allow'}`}>{f.verdict}</span></td>
                            <td>{f.reason || '—'}</td>
                            <td className="actions">
                              {f.verdict !== 'BLOCKED' && (
                                <button type="button" className="secondary" onClick={() => blockFlow(f)}>
                                  Block Flow
                                </button>
                              )}
                              <button
                                type="button"
                                className="secondary"
                                onClick={() => quarantineAgent(f.agent_id, `Network ${f.dst_host}:${f.dst_port}`)}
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
            </>
          )}

          {/* VIEW: VAULT (Protected Paths & Sentry Zero-Leak Secrets) */}
          {activeTab === 'vault' && (
            <>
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
            </>
          )}

          {/* VIEW: POSTURE (Hardware, Air-Gap, Kill Switches, HITL) */}
          {activeTab === 'posture' && (
            <>
              {overview?.posture && (
                <section className="grid-2" aria-label="Host Posture and Privacy Boundary">
                  <div className="frame">
                    <p className="eyebrow">HOST HARDWARE &amp; SELF-INTEGRITY</p>
                    <h2>Device Security Posture</h2>
                    <div className="agent-specs">
                      <div className="spec-line"><span>Secure Boot:</span><span className="mono">{String(overview.posture.hardware?.secure_boot || 'unknown').toUpperCase()}</span></div>
                      <div className="spec-line"><span>Disk Encryption:</span><span className="mono">{String(overview.posture.hardware?.disk_encryption || 'unknown').toUpperCase()}</span></div>
                      <div className="spec-line"><span>TPM 2.0 Module:</span><span className="mono">{String(overview.posture.hardware?.tpm || 'unknown').toUpperCase()}</span></div>
                      <div className="spec-line"><span>MCP Firewall:</span><span className="badge success">{overview.posture.self_integrity?.mcp_firewall || 'unknown'}</span></div>
                      <div className="spec-line"><span>Policy Signature:</span><span className="badge success">{overview.posture.self_integrity?.policy_signature || 'unknown'}</span></div>
                      <div className="spec-line"><span>Receipt Chain:</span><span className="badge success">{overview.posture.self_integrity?.receipt_chain || 'unknown'}</span></div>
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
            </>
          )}

          {/* VIEW: AUDIT (Decisions Log, Export Signed Audit, Notes) */}
          {activeTab === 'audit' && (
            <>
              <section className="frame">
                <div className="card-header">
                  <div>
                    <p className="eyebrow">CRYPTOGRAPHIC MERKLE AUDIT TRAIL</p>
                    <h2>Recent Local Decisions</h2>
                  </div>
                  {bridge?.exportAuditBundle && (
                    <button type="button" className="primary" onClick={downloadAuditBundle}>
                      <Download size={14} /> Download Signed Audit Bundle (.json)
                    </button>
                  )}
                </div>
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
            </>
          )}
        </main>
      </div>

      <CloudEnrollModal
        isOpen={enrollModalOpen}
        onClose={() => setEnrollModalOpen(false)}
        bridge={bridge}
        onEnrolled={refresh}
      />

      <SettingsModal
        isOpen={settingsOpen}
        onClose={() => setSettingsOpen(false)}
        bridge={bridge}
        overview={overview}
        onRefresh={refresh}
        onOpenEnroll={() => setEnrollModalOpen(true)}
        onExportAudit={downloadAuditBundle}
      />
    </div>
  )
}
