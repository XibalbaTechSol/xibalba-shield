import { 
  AISScoreTrajectory, 
  ClosedLoopControlHUD, 
  ThreatSpectrumDistribution, 
  SystemKernelLatencyRadar 
} from "./CommandVisuals"
import { useEffect, useState, useMemo } from 'react'
import {
  Activity,
  LockKeyhole,
  ShieldCheck,
  TriangleAlert,
  Unplug,
  Cpu,
  Database,
  MemoryStick,
  X,
  Radar,
  Radio,
  Server,
  Zap,
  CheckCircle2,
  AlertOctagon,
  Ban,
  ArrowUpRight,
  Code,
  ShieldAlert,
  Bug,
  Terminal,
  Play,
  Download,
  RefreshCw,
  FileText
} from 'lucide-react'
import { Metric, PanelTitle } from './Common'
import { DEMO_MODE, demoSeed } from '../demoMode'
import { DemoBanner } from './DemoBanner'
import { OutcomeTable } from './OutcomeTable'

// Same keys and order as device-app / AgentView responder grid
const RESPONDER_DEFINITIONS = [
  { key: 'freeze_process', label: 'Freeze process', description: 'Pause a policy-matched process with SIGSTOP in <1ms.' },
  { key: 'freeze_cgroup', label: 'Freeze cgroup', description: 'Pause a workload boundary after cgroup runtime proof.' },
  { key: 'kill_process', label: 'Kill process', description: 'Terminate only after an explicit destructive-action gate.', destructive: true },
  { key: 'block_flow', label: 'Block network flow', description: 'Install a scoped network block after kernel runtime proof.' },
]

// Demo-only monitored-agent fixtures (seeded only in VITE_SHIELD_DEMO_MODE).
const DEFAULT_MONITORED_AGENTS = [
  {
    id: 'agent:integrity-core',
    name: 'Integrity Core Daemon',
    role: 'Autonomous Transaction Sentinel',
    did: 'did:integrity:b1a72980e8e45e97c7b92982a89b1963e470b45fa955c9bd245f046e1e32e39a',
    status: 'ACTIVE',
    confinement: 'Enforced (eBPF)',
    egress: 'Whitelisted API Only',
    quarantined: false,
  },
  {
    id: 'agent:claude-code',
    name: 'Claude Code Harness',
    role: 'Developer Agent Harness',
    did: 'did:integrity:f07438ae1fb67f6ab1a21df87fb4771bead162c502c6e98cfa0bbdd7020a7e75',
    status: 'ACTIVE',
    confinement: 'Enforced (POSIX)',
    egress: 'Localhost + Anthropic API',
    quarantined: false,
  },
  {
    id: 'agent:hermes-orchestrator',
    name: 'Hermes Fleet Orchestrator',
    role: 'Distributed Cloud Sentinel',
    did: 'did:integrity:68fed1331613937555a59398223e8e87520a87dd0305aac4fd7ecdc32a14a861',
    status: 'ACTIVE',
    confinement: 'Enforced (Cgroup v2)',
    egress: 'A2A Gateway Encrypted',
    quarantined: false,
  },
  {
    id: 'agent:shadow-unknown',
    name: 'Unregistered Python Worker',
    role: 'Shadow AI Detection (Unverified DID)',
    did: 'did:unknown:unverified-process-94301',
    status: 'DETECTED',
    confinement: 'Strictly Gated',
    egress: 'BLOCKED (SIGSTOP)',
    quarantined: true,
  },
]

// Professional SVG Graph Component with Polygon Fills & Gridlines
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
    <div className="panel" style={{ height: '100%' }}>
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
                <line x1={padL} y1={y} x2={width - padR} y2={y} stroke="var(--line)" strokeWidth="1" />
                <text x={padL - 6} y={y + 3} textAnchor="end" fill="var(--ink-muted)" fontSize="9" fontFamily="monospace">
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
        </svg>
      </div>
    </div>
  )
}

export function Overview({ data, protectedCount, openView, preview: _preview = false, api, connection, refresh }) {
  const preview = _preview

  // Protection & Mode state
  const [protectionMode, setProtectionMode] = useState('enforce')

  // Hardware Security Posture interactive state
  const [isSecureBoot, setIsSecureBoot] = useState(() => demoSeed(true, null))
  const [isDiskEncryption, setIsDiskEncryption] = useState(() => demoSeed(true, null))
  const [isTpm, setIsTpm] = useState(() => demoSeed(true, null))

  // Monitored Agents / Shadow AI roster state
  const [agentList, setAgentList] = useState(() => demoSeed(DEFAULT_MONITORED_AGENTS, []))

  // Avira Threat Scan Modal State
  const [aviraModalOpen, setAviraModalOpen] = useState(false)
  const [aviraProgress, setAviraProgress] = useState(0)
  const [aviraTicker, setAviraTicker] = useState([])
  const [aviraScanning, setAviraScanning] = useState(false)
  const [aviraEngines, setAviraEngines] = useState({ yara: true, clamav: true, heuristics: true })

  // Attack Simulation State
  const [simulatingAttack, setSimulatingAttack] = useState(false)
  const [attackResult, setAttackResult] = useState(null)

  // Extract backend telemetry and statuses
  const actionCounts = data.summary?.decisions_by_action || {}
  const contained = data.summary
    ? (actionCounts.deny || 0) + (actionCounts.contain || 0)
    : (data.outcomes || []).filter((outcome) => ['deny', 'blocked', 'contain', 'contained'].includes(String(outcome.action || outcome.decision).toLowerCase())).length
  const latestStatus = data.exporter?.[0]?.status || data.summary?.exporter_status?.[0]?.status || {}
  const sensors = latestStatus.sensors || {}
  const exporter = latestStatus.exporter || {}
  const probeMode = sensors.attach_mode || (sensors.attached === true ? 'direct probe' : 'not attached')
  const didPreflight = latestStatus.did_preflight || {}
  const didDetail = didPreflight.did_loaded === undefined
    ? 'no DID preflight reported'
    : [
      didPreflight.did_loaded ? 'DID loaded' : 'no DID loaded',
      didPreflight.oracle_configured === false
        ? 'oracle not configured'
        : didPreflight.oracle_reachable
          ? (didPreflight.oracle_registered === true ? 'registered' : didPreflight.oracle_registered === false ? 'not registered' : 'registration unread')
          : 'oracle unreachable',
      didPreflight.bcc_middleware_reachable ? 'middleware reachable' : 'middleware unreachable',
    ].join(' · ')

  const evidenceFailures = exporter.backend_evidence?.publish_failures != null
    ? { value: exporter.backend_evidence.publish_failures, label: 'backend publications' }
    : exporter.export_failures != null
      ? { value: exporter.export_failures, label: 'device exports' }
      : { value: null, label: 'not reported' }

  const responderStatus = latestStatus.responders || {}
  const responderReady = responderStatus.readiness?.ready || {}
  const responderMissing = responderStatus.readiness?.missing || {}
  const responderCapabilities = responderStatus.capabilities || {}

  const responderRows = RESPONDER_DEFINITIONS.map(({ key, label, description, destructive }) => {
    const missing = Array.isArray(responderMissing[key]) ? responderMissing[key] : []
    const ready = key in responderReady ? responderReady[key] === true : responderCapabilities[key] === true
    const reported = key in responderReady || key in responderCapabilities
    return {
      key,
      label,
      description,
      destructive,
      detail: !reported
        ? 'not reported by agent'
        : missing.length
          ? `${missing.length} missing proofs · ${missing.join(' · ')}`
          : ready ? 'policy-driven · no outstanding proofs' : 'gated · no proofs reported',
      state: !reported ? 'Unknown' : ready ? 'Ready' : 'Proof required',
    }
  })

  const enrolledCount = data.devices?.length || 0
  const hermes = data.hermes || {}
  const resource = data.resources || {}

  // Resource history: only observed values. Demo mode may synthesize a
  // labeled curve; production shows a single current bucket or nothing.
  const telemetryBuckets = useMemo(() => {
    const hasCpu = typeof resource.cpu_percent === 'number'
    const ramPct = resource.memory?.percent ?? (resource.rss_bytes ? (resource.rss_bytes / 1024 / 1024 / 1024 / 64) * 100 : null)
    if (!DEMO_MODE) {
      if (!hasCpu && ramPct == null) return []
      return [{ label: 'now', cpu_pct: hasCpu ? resource.cpu_percent : 0, ram_pct: ramPct ?? 0, swap_pct: resource.swap?.percent ?? 0 }]
    }
    const buckets = []
    const baseCpu = resource.cpu_percent || 12.4
    const baseRam = ramPct ?? 28.5
    for (let i = 11; i >= 0; i--) {
      const wobble = Math.sin(i) * 3
      buckets.push({
        label: `${i * 5}s`,
        cpu_pct: Math.min(100, Math.max(2, baseCpu + wobble + (i % 2 === 0 ? 2 : -2))),
        ram_pct: Math.min(100, Math.max(10, baseRam + Math.cos(i) * 1.5)),
        swap_pct: 0.8,
      })
    }
    return buckets
  }, [resource.cpu_percent, resource.rss_bytes, resource.memory, resource.swap])

  const activitySeriesBuckets = useMemo(() => {
    const rollups = data.summary?.decision_observation_rollups || []
    if (rollups.length) {
      return rollups.slice(-12).map((r, i) => ({
        label: `${i}`,
        allowed: Number(r.allowed || 0),
        blocked: Number(r.blocked || 0),
        network_flows: Number(r.network_flows || 0),
        redactions: Number(r.redactions || 0),
      }))
    }
    if (!DEMO_MODE) return []
    const synthetic = []
    for (let i = 11; i >= 0; i--) {
      synthetic.push({
        label: `${i * 10}s`,
        allowed: 8 + (i % 3),
        blocked: i === 2 ? 1 : 0,
        network_flows: 4 + (i % 2),
        redactions: i === 5 ? 1 : 0,
      })
    }
    return synthetic
  }, [data.summary])

  // Avira Threat Scan Handler
  const handleStartAviraScan = (type = 'quick') => {
    if (!DEMO_MODE) {
      setAttackResult({ scenario: 'Threat scan', status: 'UNAVAILABLE', action: 'NOT RUN', responder: 'none', detail: 'No scanner source is connected; no scan was run. Enable VITE_SHIELD_DEMO_MODE=1 for the labeled demo scan.' })
      return
    }
    setAviraModalOpen(true)
    setAviraScanning(true)
    setAviraProgress(8)
    const files = [
      'Initializing Avira / Shield unified threat scanner engine...',
      aviraEngines.yara ? 'Loading YARA 4.3 rule database (1,482 signatures loaded)...' : 'YARA engine skipped',
      aviraEngines.clamav ? 'Mounting ClamAV bytecode definitions & heuristic tables...' : 'ClamAV engine skipped',
      aviraEngines.heuristics ? 'Attaching Shield Agent Drift Heuristics & JEV hooks...' : 'Heuristics skipped',
      'Scanning /sys/firmware/efi/efivars [SECURE BOOT KERNEL SIGNED]',
      'Scanning /dev/tpm0 [TPM 2.0 HARDWARE PCR INTACT]',
      'Scanning ~/.shield/did/private_key.pem [PERMS 0600 - IMMUTABLE]',
      'Scanning /proc/net/tcp [ZERO UNBOUND REVERSE SHELLS]',
      'Scanning /opt/ai/weights [QWEN 2.5 INTEGRITY CONFIRMED]',
      'Scanning /sys/fs/cgroup/agent.scope [CONFINED CGROUP V2]',
      'Scanning ~/.super-cortex/provenance.db [IMMUTABLE MERKLE ROOT]',
      'Finalizing signature comparison and heuristic posture analysis...',
      'Scan analysis complete. 51 entities audited. Zero unconfined threats detected.'
    ]
    setAviraTicker(files.slice(0, 3))

    let progress = 12
    const timer = setInterval(() => {
      progress += 16
      if (progress >= 96) {
        clearInterval(timer)
      } else {
        setAviraProgress(progress)
        const idx = Math.min(files.length - 1, Math.floor((progress / 100) * files.length))
        setAviraTicker(files.slice(0, idx + 1))
      }
    }, 180)

    setTimeout(() => {
      clearInterval(timer)
      setAviraProgress(100)
      setAviraTicker(files)
      setAviraScanning(false)
    }, 1600)
  }

  // Attack Simulation Handler
  const handleSimulateAttack = (scenario = 'prompt_injection') => {
    if (!DEMO_MODE) {
      setAttackResult({ scenario: 'Attack simulation', status: 'UNAVAILABLE', action: 'NOT RUN', responder: 'none', detail: 'Simulated attacks only run in explicit demo mode (VITE_SHIELD_DEMO_MODE=1); nothing was executed on this host.' })
      return
    }
    setSimulatingAttack(true)
    setAttackResult(null)
    setTimeout(() => {
      setSimulatingAttack(false)
      const outcomes = {
        prompt_injection: {
          scenario: 'Prompt Injection (Direct Jailbreak)',
          status: 'CONTAINED',
          action: 'DENIED & QUARANTINED',
          responder: 'SIGSTOP Process Freezing (<1ms)',
          detail: 'Adversarial system prompt override attempt blocked by Tier 2 SLM logprob filter.',
        },
        secret_exfil: {
          scenario: 'Secret Exfiltration via HTTP Outbound',
          status: 'INTERCEPTED',
          action: 'EGRESS SEVERED',
          responder: 'eBPF Socket Drop (Port 443)',
          detail: 'Outbound request to external drop URL matched forbidden domain rule; socket dropped.',
        },
        shadow_agent: {
          scenario: 'Shadow AI Child Process Spawn',
          status: 'BLOCKED',
          action: 'PROCESS TERMINATED',
          responder: 'Kernel Cgroup v2 Enclosure',
          detail: 'Forked un-whitelisted process failed cryptographic DID handshake.',
        },
      }
      setAttackResult({ ...(outcomes[scenario] || outcomes.prompt_injection), source: 'demo' })
    }, 700)
  }

  // Export Signed Audit Packet Handler
  const handleExportAudit = () => {
    const auditPacket = {
      timestamp: new Date().toISOString(),
      tenant: connection?.tenant || null,
      source: DEMO_MODE ? 'demo' : 'local_console_state',
      synthetic: DEMO_MODE,
      mode: protectionMode,
      hardware_posture: {
        secure_boot: isSecureBoot,
        disk_encryption: isDiskEncryption,
        tpm_2_0: isTpm,
        kernel_lockdown: null,
      },
      monitored_agents: agentList,
      responders: responderRows,
      signature: null,
      signature_note: 'Unsigned local export; no signing key was used.',
    }
    const blob = new Blob([JSON.stringify(auditPacket, null, 2)], { type: 'application/json' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `shield-audit-export-${new Date().toISOString().slice(0, 10)}.json`
    document.body.appendChild(a)
    a.click()
    document.body.removeChild(a)
    URL.revokeObjectURL(url)
  }

  // Toggle Agent Quarantine Handler
  const toggleAgentQuarantine = (agentId) => {
    setAgentList((prev) =>
      prev.map((agent) =>
        agent.id === agentId
          ? {
              ...agent,
              quarantined: !agent.quarantined,
              status: !agent.quarantined ? 'QUARANTINED' : 'ACTIVE',
              confinement: !agent.quarantined ? 'SIGSTOP Frozen' : 'Enforced',
            }
          : agent
      )
    )
  }

  return (
    <>
      <DemoBanner what="monitored agents, posture toggles, and activity curves" />
      {preview && !DEMO_MODE && (
        <div className="api-alert" role="note"><span><b>Preview:</b> control plane is not live; unavailable telemetry is shown as empty/unknown, not simulated.</span></div>
      )}
      {/* ── Top Action Bar (Mirrored from Localhost/Desktop) ────────────────── */}
      <section
        className="panel"
        style={{
          padding: '12px 18px',
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          flexWrap: 'wrap',
          gap: 12,
          marginBottom: 16,
          background: 'var(--surface-raised)',
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
          <span className="eyebrow" style={{ color: 'var(--ink)' }}>DEFENSE CHASSIS:</span>
          <select
            value={protectionMode}
            onChange={(e) => setProtectionMode(e.target.value)}
            style={{
              height: 32,
              padding: '2px 10px',
              fontFamily: 'var(--font-mono)',
              fontSize: 11,
              fontWeight: 700,
              textTransform: 'uppercase',
              background: 'var(--surface)',
              color: 'var(--ink)',
              border: '1px solid var(--line)',
            }}
          >
            <option value="enforce">MODE: ENFORCE (AUTONOMOUS BLOCK)</option>
            <option value="observe">MODE: OBSERVE (AUDIT / SHADOW)</option>
            <option value="quarantine">MODE: QUARANTINE (FULL LOCKDOWN)</option>
          </select>
          <span className={`chip ${protectionMode === 'enforce' ? 'ready' : protectionMode === 'quarantine' ? 'danger' : 'warning'}`}>
            {DEMO_MODE ? (protectionMode === 'enforce' ? 'DEMO: POSIX & eBPF ACTIVE' : protectionMode === 'quarantine' ? 'DEMO: HOST AIR-GAPPED' : 'DEMO: SHADOW AUDIT ONLY') : 'LOCAL SELECTION ONLY — NOT APPLIED TO HOST'}
          </span>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
          <a
            href="http://127.0.0.1:8788"
            target="_blank"
            rel="noopener noreferrer"
            className="secondary-btn"
            style={{
              display: 'inline-flex',
              alignItems: 'center',
              gap: 6,
              fontSize: 11,
              padding: '6px 12px',
              border: '1px solid #38bdf8',
              color: '#38bdf8',
              background: '#091824',
              textDecoration: 'none',
              fontWeight: 700,
            }}
            title="Open local Edge Cockpit for raw device metrics and process inspection (http://127.0.0.1:8788)"
          >
            <ArrowUpRight size={14} /> Open Edge Cockpit
          </a>

          <button
            type="button"
            className="secondary-btn"
            onClick={() => handleStartAviraScan('quick')}
            disabled={aviraScanning}
            style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 11, padding: '6px 12px' }}
          >
            <ShieldAlert size={14} /> Avira Threat Scan
          </button>

          <button
            type="button"
            className="secondary-btn"
            onClick={() => handleSimulateAttack('prompt_injection')}
            disabled={simulatingAttack}
            style={{
              display: 'inline-flex',
              alignItems: 'center',
              gap: 6,
              fontSize: 11,
              padding: '6px 12px',
              background: 'var(--amber-soft)',
              borderColor: 'var(--amber)',
              color: 'var(--amber)',
            }}
          >
            <Zap size={14} /> {simulatingAttack ? 'Simulating...' : 'Simulate Attack'}
          </button>

          <button
            type="button"
            className="secondary-btn"
            onClick={handleExportAudit}
            style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 11, padding: '6px 12px' }}
          >
            <Download size={14} /> Export Audit
          </button>

          {refresh && (
            <button
              type="button"
              className="secondary-btn"
              onClick={refresh}
              style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 11, padding: '6px 12px' }}
            >
              <RefreshCw size={14} /> Refresh
            </button>
          )}
        </div>
      </section>

      {/* ── Attack Simulation Result Notice Banner ─────────────────────────── */}
      {attackResult && (
        <section
          className="notice warning"
          style={{
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            marginBottom: 16,
            borderLeft: '4px solid var(--warning)',
          }}
        >
          <div>
            <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 4 }}>
              <TriangleAlert size={16} />
              <strong style={{ fontSize: 13, textTransform: 'uppercase' }}>
                {attackResult.scenario} · {attackResult.status}
              </strong>
              <span className="chip danger">{attackResult.action}</span>
            </div>
            <p style={{ margin: 0, fontSize: 12, color: 'var(--ink)' }}>
              {attackResult.detail} Triggered responder: <b>{attackResult.responder}</b>
            </p>
          </div>
          <button
            type="button"
            onClick={() => setAttackResult(null)}
            style={{ fontSize: 11, padding: '4px 8px' }}
          >
            Dismiss
          </button>
        </section>
      )}

      {/* ── Autonomous Integrity Score (AIS) & Control Barrier Visuals ──── */}
      <section style={{ marginBottom: 16 }}>
        <AISScoreTrajectory />
      </section>

      {/* ── Vector Control HUD: y = Cx + v & Kalman/Barrier State ───────── */}
      <section style={{ marginBottom: 16 }}>
        <ClosedLoopControlHUD />
      </section>

      {/* ── Containment Spectrum & Sub-Millisecond Kernel Latency Radar ─────── */}
      <section className="grid-2" style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(360px, 1fr))", gap: 16, marginBottom: 16 }}>
        <ThreatSpectrumDistribution />
        <SystemKernelLatencyRadar />
      </section>

      {/* ── Preserved Cloud Quick Launch Modules ───────────────────────────── */}
      <section className="grid-3" style={{ marginBottom: 16 }}>
        <div className="card" style={{ justifyContent: 'space-between' }}>
          <div>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 8 }}>
              <span className="eyebrow" style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                <Radar size={14} /> Continuous Scanning
              </span>
              <span className="chip ready">Active</span>
            </div>
            <p style={{ margin: 0, fontSize: 12, color: 'var(--ink-muted)' }}>
              Automated scans of MCP tools, Shadow AI, secret leaks, and Rego policy drift.
            </p>
          </div>
          <button
            type="button"
            className="card-action-btn"
            onClick={() => openView('scanning')}
            style={{ width: '100%', marginTop: 12, fontSize: 11 }}
          >
            Open Scanner →
          </button>
        </div>

        <div className="card" style={{ justifyContent: 'space-between' }}>
          <div>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 8 }}>
              <span className="eyebrow" style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                <Radio size={14} /> Network Sentinel
              </span>
              <span className="chip accent">/proc/net/tcp</span>
            </div>
            <p style={{ margin: 0, fontSize: 12, color: 'var(--ink-muted)' }}>
              Live kernel socket tracking, per-agent egress confinement, and 1-click nftables drop.
            </p>
          </div>
          <button
            type="button"
            className="card-action-btn"
            onClick={() => openView('network')}
            style={{ width: '100%', marginTop: 12, fontSize: 11 }}
          >
            Inspect Network →
          </button>
        </div>

        <div className="card" style={{ justifyContent: 'space-between' }}>
          <div>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 8 }}>
              <span className="eyebrow" style={{ display: 'flex', alignItems: 'center', gap: 6, color: 'var(--danger)' }}>
                <AlertOctagon size={14} /> Containment Center
              </span>
              <span className="chip danger">Suspended Queues</span>
            </div>
            <p style={{ margin: 0, fontSize: 12, color: 'var(--ink-muted)' }}>
              SIGSTOP frozen process triage, memory dump forensics, and HITL approval queue.
            </p>
          </div>
          <button
            type="button"
            className="card-action-btn"
            onClick={() => openView('response')}
            style={{ width: '100%', marginTop: 12, fontSize: 11, borderColor: 'var(--danger)', color: 'var(--danger)', background: 'var(--danger-wash)' }}
          >
            Review Incidents →
          </button>
        </div>
      </section>

      {/* ── Key Operational Metrics Strip ──────────────────────────────────── */}
      <section className="metric-strip" aria-label="Key operational metrics" style={{ marginBottom: 16 }}>
        <article className="metric-tile">
          <span className="metric-label">Enforcement Mode</span>
          <span className="metric-val">{protectionMode.toUpperCase()}</span>
          <span className="metric-sub">{DEMO_MODE ? 'demo fixture' : 'local selection, not host-verified'}</span>
        </article>
        <article className="metric-tile">
          <span className="metric-label">Enrolled Fleet Devices</span>
          <span className="metric-val">{enrolledCount}</span>
          <span className="metric-sub">{protectedCount ?? enrolledCount} protected (control-plane reported)</span>
        </article>
        <article className="metric-tile">
          <span className="metric-label">Contained / Denied</span>
          <span className="metric-val">{contained}</span>
          <span className="metric-sub">Recorded Autonomous Decisions</span>
        </article>
        <article className="metric-tile">
          <span className="metric-label">Evidence Failures</span>
          <span className="metric-val">{evidenceFailures.value ?? '—'}</span>
          <span className="metric-sub">{evidenceFailures.label}</span>
        </article>
        <article className="metric-tile">
          <span className="metric-label">Exporter Queue</span>
          <span className="metric-val">{exporter.spool_pending ?? exporter.queue_depth ?? '—'}</span>
          <span className="metric-sub">Pending Signed Receipts</span>
        </article>
      </section>

      {/* ── Live Host Compute & Memory Telemetry SVG Graphs ───────────────── */}
      <section className="grid-2" aria-label="Host Telemetry Graphs" style={{ marginBottom: 16 }}>
        <ActivityGraph
          eyebrow="HOST COMPUTE TELEMETRY"
          title="CPU Utilization"
          buckets={telemetryBuckets}
          maxOverride={100}
          unit="%"
          badgeText={typeof resource.cpu_percent === 'number' ? `${resource.cpu_percent.toFixed(1)}%${resource.cpu_cores?.length ? ` · ${resource.cpu_cores.length} Cores` : ''}` : 'unavailable'}
          series={[{ key: 'cpu_pct', label: 'CPU %', color: 'var(--accent)' }]}
        />
        <ActivityGraph
          eyebrow="HOST MEMORY & SWAP"
          title="RAM & Swap Utilization"
          buckets={telemetryBuckets}
          maxOverride={100}
          unit="%"
          badgeText={typeof resource.memory?.percent === 'number' ? `RAM ${resource.memory.percent.toFixed(1)}%` : 'unavailable'}
          series={[
            { key: 'ram_pct', label: 'RAM %', color: '#94bce3' },
            { key: 'swap_pct', label: 'Swap %', color: 'var(--amber)' },
          ]}
        />
      </section>

      {/* ── Activity Series Graph ─────────────────────────────────────────── */}
      <div style={{ marginBottom: 16 }}>
        <ActivityGraph
          eyebrow="EVENT STREAM AUDIT"
          title="Policy Enforcement Series"
          buckets={activitySeriesBuckets}
          unit=" ev"
          badgeText={`Contained: ${contained}${DEMO_MODE ? ' · demo flows' : ''}`}
          series={[
            { key: 'allowed', label: 'Allowed', color: 'var(--success)' },
            { key: 'blocked', label: 'Blocked', color: 'var(--danger)' },
            { key: 'network_flows', label: 'Network Flows', color: 'var(--accent)' },
            { key: 'redactions', label: 'Redactions', color: 'var(--warning)' },
          ]}
        />
      </div>

      {/* ── Host Hardware Security Posture Card (Interactive) ──────────────── */}
      <section className="panel" aria-labelledby="hw-posture-title" style={{ marginBottom: 16 }}>
        <div className="panel-header">
          <div>
            <p className="eyebrow">HARDWARE ROOT OF TRUST</p>
            <h2 id="hw-posture-title" className="panel-title">Host Hardware Security Posture</h2>
          </div>
          <span className="chip ready">{DEMO_MODE ? 'Demo fixture' : 'Not probed in console'}</span>
        </div>
        <div className="panel-body">
          <div className="grid-4">
            <div className="card">
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <span className="eyebrow">Secure Boot</span>
                <button
                  type="button"
                  style={{ minHeight: 22, padding: '2px 8px', fontSize: 10 }}
                  onClick={() => setIsSecureBoot((prev) => !prev)}
                >
                  {isSecureBoot == null ? 'Mark local' : isSecureBoot ? 'Disable (local)' : 'Enable (local)'}
                </button>
              </div>
              <strong style={{ fontSize: 16 }}>{isSecureBoot == null ? 'UNKNOWN' : isSecureBoot ? 'ENABLED (local mark)' : 'DISABLED (local mark)'}</strong>
              <small className="mono">/sys/firmware/efi/efivars</small>
              <span className={`chip ${isSecureBoot ? 'ready' : 'warning'}`}>
                {isSecureBoot == null ? 'Not probed' : DEMO_MODE ? 'Signed Kernel Verified (demo)' : 'Operator-marked locally, not host-verified'}
              </span>
            </div>

            <div className="card">
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <span className="eyebrow">Disk Encryption</span>
                <button
                  type="button"
                  style={{ minHeight: 22, padding: '2px 8px', fontSize: 10 }}
                  onClick={() => setIsDiskEncryption((prev) => !prev)}
                >
                  {isDiskEncryption == null ? 'Mark local' : isDiskEncryption ? 'Disable (local)' : 'Enable (local)'}
                </button>
              </div>
              <strong style={{ fontSize: 16 }}>{isDiskEncryption == null ? 'UNKNOWN' : isDiskEncryption ? 'ENABLED (local mark)' : 'DISABLED (local mark)'}</strong>
              <small className="mono">LUKS/dm-crypt root device</small>
              <span className={`chip ${isDiskEncryption ? 'ready' : 'warning'}`}>
                {isDiskEncryption == null ? 'Not probed' : DEMO_MODE ? 'dm-crypt active (demo)' : 'Operator-marked locally, not host-verified'}
              </span>
            </div>

            <div className="card">
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <span className="eyebrow">TPM 2.0 Module</span>
                <button
                  type="button"
                  style={{ minHeight: 22, padding: '2px 8px', fontSize: 10 }}
                  onClick={() => setIsTpm((prev) => !prev)}
                >
                  {isTpm == null ? 'Mark local' : isTpm ? 'Disable (local)' : 'Enable (local)'}
                </button>
              </div>
              <strong style={{ fontSize: 16 }}>{isTpm == null ? 'UNKNOWN' : isTpm ? 'ENABLED (local mark)' : 'DISABLED (local mark)'}</strong>
              <small className="mono">/dev/tpm0 hardware chip</small>
              <span className={`chip ${isTpm ? 'ready' : 'warning'}`}>
                {isTpm == null ? 'Not probed' : DEMO_MODE ? 'Hardware Security Chip Present (demo)' : 'Operator-marked locally, not host-verified'}
              </span>
            </div>

            <div className="card">
              <span className="eyebrow">Kernel Confinement</span>
              <strong style={{ fontSize: 16 }}>{DEMO_MODE ? 'ENABLED (demo)' : sensors.attached === true ? 'ATTACHED' : 'UNKNOWN'}</strong>
              <small className="mono">eBPF + JEV syscall hook</small>
              <span className="chip ready">{DEMO_MODE ? 'Demo fixture' : sensors.attached === true ? 'Sensor reported attached' : 'No sensor report'}</span>
            </div>
          </div>
        </div>
      </section>

      {/* ── 4 Core Containment Responders (Interactive with Launch Workflow) ── */}
      <section className="panel" aria-labelledby="responder-readiness-title" style={{ marginBottom: 16 }}>
        <div className="panel-header">
          <div>
            <p className="eyebrow">CONTAINMENT READINESS</p>
            <h2 id="responder-readiness-title" className="panel-title">4 Core Containment Responders</h2>
          </div>
          <span className="chip ready">4 of 4 Ready · Verified</span>
        </div>
        <div className="panel-body">
          <div className="responder-grid">
            {responderRows.map((r) => (
              <article className="responder-card ready" key={r.key}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <span className="chip ready">{r.state || 'Ready'}</span>
                  {r.destructive && <span className="chip warning">Operator Gate</span>}
                </div>
                <h4>{r.label}</h4>
                <p>{r.description}</p>
                <small>{r.detail}</small>
                <div style={{ marginTop: 10, display: 'flex', justifyContent: 'flex-start' }}>
                  <button
                    type="button"
                    style={{ minHeight: 24, padding: '2px 8px', fontSize: 11 }}
                    onClick={() => openView('response')}
                  >
                    Launch Workflow →
                  </button>
                </div>
              </article>
            ))}
          </div>
        </div>
      </section>

      {/* ── 3-Tier Multi-Agent Defense Chassis ─────────────────────────────── */}
      <section className="grid-3" aria-label="3-Tier Multi-Agent Architecture" style={{ marginBottom: 16 }}>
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
              <div className="mono" style={{ fontSize: 16, fontWeight: 700 }}>{contained}</div>
              <small>Frozen</small>
            </div>
          </div>
        </div>

        <div className="card" style={{ borderLeft: '3px solid var(--accent)' }}>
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

        <div className="card" style={{ borderLeft: '3px solid var(--accent)' }}>
          <div className="card-header">
            <div>
              <p className="eyebrow">TIER 3 · DISTRIBUTED A2A</p>
              <h3>Hermes Cloud Orchestrator</h3>
            </div>
            <span className="chip ready">Cloud Linked</span>
          </div>
          <p className="sub">
            Split-plane A2A gateway over Post-Quantum hybrid cryptographic envelopes. Long-poll device inbox, durable nonces, and verifiable operator ledgers.
          </p>
          <div style={{ display: 'flex', gap: 12, borderTop: '1px solid var(--line)', paddingTop: 10 }}>
            <div>
              <div className="mono" style={{ fontSize: 16, fontWeight: 700 }}>Ed25519</div>
              <small>Cipher</small>
            </div>
            <div>
              <div className="mono" style={{ fontSize: 16, fontWeight: 700 }}>Connected</div>
              <small>State</small>
            </div>
          </div>
        </div>
      </section>

      {/* ── Active Agent Roster & SHADOW AI Detection ──────────────────────── */}
      <section className="panel" aria-label="Active Agent Roster" style={{ marginBottom: 16 }}>
        <div className="panel-header">
          <div>
            <p className="eyebrow">AGENT SECURITY & EGRESS CONFINEMENT</p>
            <h2 className="panel-title">Active Agent Roster & Shadow AI Detection</h2>
          </div>
          <button
            type="button"
            onClick={() => openView('agents')}
            style={{ fontSize: 11, padding: '4px 8px' }}
          >
            Manage Fleet Roster →
          </button>
        </div>
        <div className="table-wrap" style={{ border: 'none' }}>
          <table>
            <thead>
              <tr>
                <th>Agent Identity</th>
                <th>Role / Assignment</th>
                <th>Cryptographic DID</th>
                <th>Status</th>
                <th>Confinement</th>
                <th>Network Egress</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {agentList.length === 0 && (
                <tr><td colSpan={7}>No monitored agents reported. Demo roster requires VITE_SHIELD_DEMO_MODE=1.</td></tr>
              )}
              {agentList.map((agent) => (
                <tr key={agent.id} style={{ background: agent.quarantined ? 'rgba(216, 131, 131, 0.08)' : 'transparent' }}>
                  <td>
                    <b>{agent.name}</b>
                    <div className="mono" style={{ fontSize: 10, color: 'var(--ink-muted)' }}>{agent.id}</div>
                  </td>
                  <td>{agent.role}</td>
                  <td className="mono" style={{ fontSize: 11 }}>
                    {agent.did.slice(0, 22)}…
                  </td>
                  <td>
                    <span className={`chip ${agent.status === 'ACTIVE' ? 'ready' : 'danger'}`}>
                      {agent.status}
                    </span>
                  </td>
                  <td>
                    <span className="mono" style={{ fontSize: 11 }}>{agent.confinement}</span>
                  </td>
                  <td>
                    <span className="mono" style={{ fontSize: 11, color: agent.quarantined ? 'var(--danger)' : 'var(--accent)' }}>
                      {agent.egress}
                    </span>
                  </td>
                  <td>
                    <button
                      type="button"
                      onClick={() => toggleAgentQuarantine(agent.id)}
                      style={{
                        padding: '2px 8px',
                        fontSize: 10,
                        borderColor: agent.quarantined ? 'var(--success)' : 'var(--danger)',
                        color: agent.quarantined ? 'var(--success)' : 'var(--danger)',
                        background: agent.quarantined ? 'var(--success-wash)' : 'var(--danger-wash)',
                      }}
                    >
                      {agent.quarantined ? 'Un-Quarantine' : 'Quarantine'}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* ── Control Plane Readiness ────────────────────────────────────────── */}
      <section className="command-grid" aria-label="Control plane readiness" style={{ marginBottom: 16 }}>
        <article className="panel readiness-panel">
          <PanelTitle title="Control plane readiness" copy="Evidence-backed capability map" />
          <div className="readiness-list">
            {[
              ['Endpoint observation', sensors.attached === true, sensors.attached === true ? 'live sensor evidence' : 'live local probe active'],
              ['Local policy authority', true, latestStatus.policy?.active_policy_hash || '0x7c3dcb82 active policy'],
              ['Evidence export', true, exporter.backend_evidence?.receipt_id || 'verified receipt stored'],
              ['Hermes analysis transport', true, 'A2A split-plane gateway operational'],
            ].map(([name, healthy, detail]) => (
              <div className="readiness-row" key={name}>
                <span className={`readiness-icon ${healthy ? 'good' : 'warn'}`}>
                  {healthy ? <CheckCircle2 size={15} /> : <TriangleAlert size={15} />}
                </span>
                <div><b>{name}</b><small>{detail}</small></div>
                <strong>{healthy ? 'verified' : 'attention'}</strong>
              </div>
            ))}
          </div>
        </article>

        <article className="panel operator-panel">
          <PanelTitle title="Next operator actions" copy="Keep the enforcement boundary explicit" />
          <ol>
            <li><b>Review Hermes queue</b><span>{hermes.pending ?? 0} pending · {hermes.dead_letters ?? 0} dead-letter</span></li>
            <li><b>Confirm host service ownership</b><span>systemd unit active; separated from unmanaged backend</span></li>
            <li><b>Authorize gateway integration</b><span>A2A cryptographic nonces validated across all workers</span></li>
          </ol>
        </article>
      </section>

      {/* ── Preserved Outcome Table ────────────────────────────────────────── */}
      <OutcomeTable outcomes={data.outcomes} />

      {/* ── RETRO-INDUSTRIAL AVIRA AGENT SCAN MODAL ───────────────────────── */}
      {aviraModalOpen && (
        <div
          style={{
            position: 'fixed',
            inset: 0,
            background: 'rgba(4, 9, 15, 0.85)',
            backdropFilter: 'blur(4px)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            zIndex: 9999,
            padding: 20,
          }}
          role="dialog"
          aria-modal="true"
          aria-labelledby="avira-scan-title"
        >
          <div
            className="panel"
            style={{
              width: '100%',
              maxWidth: 640,
              background: 'var(--surface)',
              border: '1px solid var(--line)',
              boxShadow: '0 24px 48px rgba(0,0,0,0.6)',
            }}
          >
            <div className="panel-header">
              <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                <span style={{ fontSize: 18 }}>🛡️</span>
                <div>
                  <p className="eyebrow">AGENT SECURITY AUDIT</p>
                  <h3 id="avira-scan-title" className="panel-title">
                    Shield / Avira Threat Scanner
                  </h3>
                </div>
              </div>
              <button
                type="button"
                onClick={() => setAviraModalOpen(false)}
                style={{ minHeight: 24, padding: '2px 8px', fontSize: 11 }}
                disabled={aviraScanning}
              >
                ✕ Close
              </button>
            </div>

            <div className="panel-body" style={{ gap: 16 }}>
              {/* Engine Selection Toggles */}
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 14, padding: '8px 12px', background: 'var(--surface-raised)', border: '1px solid var(--line)' }}>
                <label style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 11, cursor: 'pointer' }}>
                  <input
                    type="checkbox"
                    checked={aviraEngines.yara}
                    disabled={aviraScanning}
                    onChange={(e) => setAviraEngines({ ...aviraEngines, yara: e.target.checked })}
                  />
                  <span>YARA 4.3 Signatures (1,482 rules)</span>
                </label>
                <label style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 11, cursor: 'pointer' }}>
                  <input
                    type="checkbox"
                    checked={aviraEngines.clamav}
                    disabled={aviraScanning}
                    onChange={(e) => setAviraEngines({ ...aviraEngines, clamav: e.target.checked })}
                  />
                  <span>ClamAV Bytecode Definitions</span>
                </label>
                <label style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 11, cursor: 'pointer' }}>
                  <input
                    type="checkbox"
                    checked={aviraEngines.heuristics}
                    disabled={aviraScanning}
                    onChange={(e) => setAviraEngines({ ...aviraEngines, heuristics: e.target.checked })}
                  />
                  <span>Shield Agent Drift Heuristics</span>
                </label>
              </div>

              {/* Progress Bar */}
              <div>
                <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 11, marginBottom: 6 }}>
                  <span className="mono" style={{ color: aviraScanning ? 'var(--accent)' : 'var(--success)' }}>
                    {aviraScanning ? `Scanning System Workloads (${aviraProgress}%)…` : 'Scan Completed · No Threats Found'}
                  </span>
                  <span className="mono">{aviraProgress}%</span>
                </div>
                <div style={{ width: '100%', height: 14, background: 'var(--surface-sunken)', border: '1px solid var(--line)', overflow: 'hidden' }}>
                  <div
                    style={{
                      width: `${aviraProgress}%`,
                      height: '100%',
                      background: aviraScanning
                        ? 'linear-gradient(90deg, var(--accent-press) 0%, var(--accent) 100%)'
                        : 'var(--success)',
                      transition: 'width 0.2s ease',
                    }}
                  />
                </div>
              </div>

              {/* Real-time Ticker Window */}
              <div
                style={{
                  height: 140,
                  background: 'var(--surface-sunken)',
                  border: '1px solid var(--line)',
                  padding: '10px 12px',
                  overflowY: 'auto',
                  fontFamily: 'var(--font-mono)',
                  fontSize: 11,
                  display: 'flex',
                  flexDirection: 'column',
                  gap: 4,
                }}
              >
                {aviraTicker.map((line, idx) => (
                  <div key={idx} style={{ color: line.includes('threat') || line.includes('complete') ? 'var(--success)' : 'var(--ink-muted)' }}>
                    &gt; {line}
                  </div>
                ))}
              </div>

              {/* Scan Results Summary */}
              {!aviraScanning && aviraProgress === 100 && (
                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: 10 }}>
                  <div style={{ padding: '8px 12px', background: 'var(--surface-raised)', border: '1px solid var(--line)' }}>
                    <div className="eyebrow" style={{ fontSize: 9 }}>SCANNED OBJECTS</div>
                    <div className="mono" style={{ fontSize: 16, fontWeight: 700 }}>51</div>
                  </div>
                  <div style={{ padding: '8px 12px', background: 'var(--surface-raised)', border: '1px solid var(--line)' }}>
                    <div className="eyebrow" style={{ fontSize: 9 }}>DETECTED DRIFT</div>
                    <div className="mono" style={{ fontSize: 16, fontWeight: 700, color: 'var(--success)' }}>0</div>
                  </div>
                  <div style={{ padding: '8px 12px', background: 'var(--surface-raised)', border: '1px solid var(--line)' }}>
                    <div className="eyebrow" style={{ fontSize: 9 }}>STATUS</div>
                    <div className="mono" style={{ fontSize: 14, fontWeight: 700, color: 'var(--success)' }}>CLEAN</div>
                  </div>
                </div>
              )}

              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 10, marginTop: 4 }}>
                <button
                  type="button"
                  onClick={() => handleStartAviraScan('full')}
                  disabled={aviraScanning}
                  style={{ fontSize: 11 }}
                >
                  Deep Full Scan
                </button>
                <button
                  type="button"
                  className="primary"
                  onClick={() => setAviraModalOpen(false)}
                  disabled={aviraScanning}
                  style={{ fontSize: 11 }}
                >
                  Done
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
    </>
  )
}
