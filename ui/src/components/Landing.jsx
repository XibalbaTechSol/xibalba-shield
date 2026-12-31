import { useState } from 'react'
import {
  Activity,
  ArrowRight,
  Check,
  CheckCircle2,
  Copy,
  Cpu,
  Crosshair,
  Download,
  FileCheck2,
  Fingerprint,
  Layers,
  LockKeyhole,
  Mail,
  MapPin,
  Phone,
  Radar,
  RotateCcw,
  Send,
  Server,
  Shield,
  ShieldCheck,
  Sliders,
  Sparkles,
  SquareTerminal,
  Terminal,
  Workflow,
} from 'lucide-react'
import { MermaidDiagram } from './MermaidDiagram'
import { Pill } from './v07/OntologyPrimitives'

const CONTROL_LOOP_FLOW = `flowchart LR
  subgraph PROTOCOL["Integrity Protocol (Closed-Loop Governance)"]
    direction TB
    SP["Signed Setpoint Pack<br/>boundary vector C"] --> HK["Boundary Gate Hook<br/>evaluates C on state"]
    OR["Integrity Oracle<br/>verify & epoch anchor"] --> AIS["AIS Engine<br/>adaptive gain (K, L)"]
    AIS -.->|"adapt bounds"| SP
  end

  subgraph WORKLOAD["Physical Host (Plant)"]
    direction TB
    AG["Autonomous Agent<br/>workload plant (x)"]
  end

  subgraph SHIELD["Xibalba Shield (Host Sensor & Enforcer)"]
    direction TB
    SEN["Kernel Sensor (y = Cx + v)<br/>procfs · eBPF · sockets"] --> GATE{"Local OPA Engine<br/>fail-closed triage"}
    GATE -->|breach| CONT["Physical Actuator (u)<br/>SIGSTOP · nftables"]
    GATE -->|admit| LOG["Signed Evidence Log<br/>Ed25519 hash chain"]
  end

  HK -->|admit or revert| AG
  AG -->|"actual execution"| SEN
  LOG -->|"signed evidence spans"| OR`

const HYBRID_A2A_FLOW = `flowchart LR
  subgraph EDGE["Edge Host · shield.local (Fast Classifier)"]
    direction TB
    K["Kernel Telemetry<br/>procfs · eBPF · sockets"] --> C{"Fast Classifier<br/>OPA gate (< 2ms)"}
    C -->|benign / admit| OK["Admit Workload<br/>unhindered execution"]
    C -->|breach / halt| CONT["Host Containment<br/>SIGSTOP · nftables"]
    CONT --> EV["Evidence Ledger<br/>Ed25519 hash chain"]
  end

  subgraph MESH["Secure A2A Protocol (RFC 8785)"]
    direction TB
    DID["Mutual DID Auth<br/>ERC-8004 Passports"]
    ENV["Canonical Envelopes<br/>RFC 8785 · SHA-256"]
    DID --- ENV
  end

  subgraph CLOUD["Cloud Defense · shield.cloud (Production LLM)"]
    direction TB
    LLM["Production LLM<br/>Hermes-3 70B reasoning"]
    CORR["Fleet Correlation<br/>multi-agent threat graph"]
    POL["Policy Synthesis<br/>signed OPA distribution"]
    LLM --> CORR --> POL
  end

  C -->|"flagged detection"| MESH
  MESH -->|"verified envelope"| LLM
  POL -.->|"signed policy push"| EDGE`

const RESPONSE_FLOW = `flowchart LR
  A["Response Intent<br/>remediation proposal"] --> E{"Cryptographic Gate<br/>deterministic verify"}
  B["Actor DID & Role<br/>verified Ed25519 key"] --> E
  C["Policy Bundle<br/>signed OPA hash lock"] --> E
  D["Operator Sign-off<br/>two-person quorum"] --> E
  E -->|allow / approved| F["Atomic Consume<br/>single-use execution"]
  E -->|deny / expired| G["Fail Closed<br/>terminal drop & log"]
  F --> H["Contain Host<br/>isolated interface"]
  F --> I["Kill Process<br/>targeted SIGKILL"]
  F --> J["OS Freeze<br/>cgroups & nftables"]`

const DUAL_LAYER_FLOW = `flowchart LR
  subgraph INTENT["Layer 1: Semantic Intent Gate (Pre-Action)"]
    direction TB
    A["Agent Reasoning<br/>model prompt & intent"] --> B["Tool Proposal<br/>invocation schema & target"]
    B --> C["Deterministic OPA Gate<br/>sub-2ms argument validation"]
  end

  subgraph BRIDGE["Cryptographic Nonce & Correlation Bridge"]
    direction TB
    NONCE["Invocation Nonce<br/>deterministic session token"]
    HASH["Signed Intent Hash<br/>immutable Ed25519 receipt"]
    NONCE --- HASH
  end

  subgraph KERNEL["Layer 2: Host Execution Enforcer (Post-Action)"]
    direction TB
    D["Kernel Execution<br/>procfs & eBPF CO-RE sensors"] --> E{"Ground-Truth Check<br/>boundary conformance"}
    E -->|conforming| F["Admit & Record<br/>append hash-chained span"]
    E -->|divergent| G["Fail-Closed Actuator<br/>cgroup freeze · SIGSTOP · nftables"]
  end

  C -->|"authorized intent"| NONCE
  NONCE -->|"correlate"| D
  C -.->|"policy deny"| G
  D -.->|"telemetry proof"| HASH`

const HERO_INVARIANTS = [
  {
    icon: Shield,
    title: '100% Standalone Ready',
    desc: 'Operates completely offline with native procfs/eBPF sensors, local deterministic OPA rules, and Ed25519 hash-chained logs. Zero external dependencies required.',
    tag: 'LOCAL-FIRST · SOVEREIGN EDR',
  },
  {
    icon: ShieldCheck,
    title: 'Host-Authoritative Enforcer',
    desc: 'Reversible SIGSTOP, cgroup v2 freeze, and nftables destination drops executed directly at the Linux kernel boundary without cloud roundtrips.',
    tag: 'FAIL-CLOSED · LOCAL CONTAINMENT',
  },
  {
    icon: Radar,
    title: 'Integrity Closed Loop',
    desc: 'Feeds ground-truth socket and process execution evidence spans to the Integrity Oracle, closing the control loop and preventing model reward hacking.',
    tag: 'y = C x + v · SENSOR FEEDBACK',
  },
  {
    icon: Workflow,
    title: 'Hybrid A2A Intelligence',
    desc: 'Local sub-2ms fast classifier escalates flagged anomalies to cloud reasoning models (Hermes-3 70B) over mutual Ed25519 DIDs and canonical envelopes.',
    tag: 'RFC 8785 · SHIELD.LOCAL & CLOUD',
  },
]

const PROOF_ITEMS = [
  { title: 'Local classifier', sub: '< 2ms edge speed' },
  { title: 'Cloud LLM reasoning', sub: 'deep anomaly analysis' },
  { title: 'Secure A2A mesh', sub: 'mutual DID authentication' },
  { title: 'Fail-closed', sub: 'kernel-level containment' },
]

const PLATFORM_CARDS = [
  {
    icon: Cpu,
    title: 'Fast Edge Classifier',
    copy: 'Sub-2ms local classification and deterministic OPA bounding right on the host — no cloud round-trip required for containment.',
  },
  {
    icon: Workflow,
    title: 'Secure A2A Mesh',
    copy: 'Mutual Ed25519 DID authentication and RFC 8785 canonical envelopes connect edge daemons to the defense fleet with zero trust.',
  },
  {
    icon: Sparkles,
    title: 'Production LLM Reasoning',
    copy: 'Cloud reasoning coordinator (Hermes-3 70B) runs deep contextual analysis on detections flagged by edge nodes.',
  },
]

const LOOP_CALLOUTS = [
  {
    icon: Shield,
    title: '1. Sovereign Endpoint Defense',
    body: 'Shield operates 100% offline and standalone. It evaluates Linux kernel events, socket connections, and process spawns in microseconds, executes local containment, and writes tamper-evident Ed25519 hash-chained logs without requiring cloud infrastructure.',
  },
  {
    icon: Radar,
    title: '2. Physical Plant Sensor (y = C x + v)',
    body: 'In an Integrity-governed fleet, Shield sits alongside the agent workload, observing ground truth via /proc/net/tcp and eBPF sensors. It captures physical execution state independently of what the agent or LLM claims it did.',
  },
  {
    icon: Sliders,
    title: '3. Fail-Closed Actuator (Physical Containment)',
    body: 'When an Integrity boundary hook evaluates constraint vector C and reverts, software guardrails fail to stop executing threads. Shield enforces physical reality: dropping network egress via nftables, freezing cgroups, and halting rogue processes.',
  },
  {
    icon: ShieldCheck,
    title: '4. Evidence Feedback to Oracle',
    body: 'Shield emits cryptographically signed evidence spans to the Integrity Oracle. The Oracle updates the Autonomous Integrity Score (AIS), adjusts adaptive gains, and anchors Merkle roots to the settlement chain — closing the control loop.',
  },
]

const INSTALL_OPTIONS = [
  {
    id: 'daemon',
    label: 'Linux Daemon',
    icon: Server,
    desc: 'Deploy the hardened systemd service with automatic service account isolation, capability bounding (CAP_BPF, CAP_PERFMON, CAP_NET_ADMIN), and local Ed25519 identity generation.',
    cmd: 'curl -sSL https://raw.githubusercontent.com/XibalbaTechSol/xibalba-shield/main/scripts/install_linux_agent.sh | sudo bash',
    verify: 'sudo systemctl status xibalba-shield --no-pager',
    details: 'Installs binary to /opt/xibalba-shield, configs to /etc/xibalba-shield, and loads local OPA policy bundles.',
  },
  {
    id: 'cli',
    label: 'Python Package / CLI',
    icon: Terminal,
    desc: 'Install directly into your Python 3.12+ environment or uv virtualenv. Launch the local loopback break-glass cockpit or run standalone monitoring.',
    cmd: 'pip install xibalba-shield\nshield cockpit --port 8788',
    verify: 'shield status',
    details: 'Runs procfs & socket monitoring loop, evaluates deterministic policies, and writes hash-chained logs to ~/.xibalba-shield/.',
  },
  {
    id: 'pair',
    label: 'Zero-Trust Device Pairing',
    icon: Cpu,
    desc: 'Pair an endpoint device with your Shield console using RFC 8628 Device Authorization. Binds local host hardware keys and Ed25519 DID to tenant policy.',
    cmd: 'shield pair --tenant <tenant-id>',
    verify: 'shield verify-log',
    details: 'Generates user code & URL, binds device DID, and synchronizes signed OPA Rego policy bundles.',
  },
  {
    id: 'docker',
    label: 'Container / Edge Node',
    icon: Layers,
    desc: 'Deploy as an isolated containerized agent mounting host procfs and network namespaces for continuous container and host monitoring.',
    cmd: 'docker run -d --name xibalba-shield \\\n  --privileged \\\n  --net=host \\\n  -v /proc:/host/proc:ro \\\n  -v /etc/xibalba-shield:/etc/xibalba-shield:ro \\\n  ghcr.io/xibalbatechsol/xibalba-shield:latest',
    verify: 'docker logs xibalba-shield --tail 20',
    details: 'Inspects host TCP sockets and process trees without requiring kernel headers or custom driver compilation.',
  },
]

const INSTALL_FEATURES = [
  {
    icon: Cpu,
    title: 'No Kernel Modules Required',
    desc: 'Runs cleanly via native Linux procfs, eBPF CO-RE, or socket helpers without kernel patching.',
  },
  {
    icon: LockKeyhole,
    title: 'Fail-Closed Local Containment',
    desc: 'Reversible SIGSTOP, cgroup freeze, and nftables rules execute locally without cloud roundtrips.',
  },
  {
    icon: Fingerprint,
    title: 'Cryptographic Hash Chains',
    desc: 'Every decision and outcome is signed with a local Ed25519 node keypair in tamper-evident logs.',
  },
  {
    icon: ShieldCheck,
    title: '100% Standalone & Protocol-Ready',
    desc: 'Full OPA policy execution and local containment operate offline, while evidence spans cleanly feed the Integrity Oracle.',
  },
]

const ASSURANCE_CARDS = [
  {
    icon: SquareTerminal,
    title: 'Local-First Containment',
    desc: 'Sensing, policy evaluation, and containment run directly on the host plant in microseconds with zero cloud latency.',
  },
  {
    icon: FileCheck2,
    title: 'Cryptographic Audit',
    desc: 'Decisions and outcomes carry durable Ed25519 hash-chain evidence and correlation nonces for forensic playback.',
  },
  {
    icon: Crosshair,
    title: 'Surgically Scoped',
    desc: 'Mitigations target a specific PID, cgroup v2 controller, or destination network packet — never whole-node kill.',
  },
  {
    icon: RotateCcw,
    title: 'Reversible Fail-Closed',
    desc: 'Non-destructive actions (SIGSTOP, cgroup freeze, nftables block) support instant rollback; destructive steps require quorum.',
  },
]

export function Landing({ next }) {
  const [activeInstallTab, setActiveInstallTab] = useState('daemon')
  const [copiedKey, setCopiedKey] = useState('')
  const [contactForm, setContactForm] = useState({
    name: '',
    email: '',
    organization: '',
    scope: 'Endpoint Agent Deployment',
    message: '',
  })
  const [contactSubmitted, setContactSubmitted] = useState(false)
  const [contactError, setContactError] = useState('')
  const [sending, setSending] = useState(false)

  const activeInstall = INSTALL_OPTIONS.find((opt) => opt.id === activeInstallTab) || INSTALL_OPTIONS[0]

  const copyText = async (text, key) => {
    try {
      await navigator.clipboard.writeText(text)
      setCopiedKey(key)
      setTimeout(() => setCopiedKey(''), 1800)
    } catch { /* ignore */ }
  }

  const handleContactSubmit = async (e) => {
    e.preventDefault()
    setContactError('')
    setSending(true)
    try {
      const res = await fetch('/api/shield/contact', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(contactForm),
      })
      if (!res.ok) throw new Error(`HTTP ${res.status}`)
      setContactSubmitted(true)
    } catch {
      setContactError('Could not send your message right now. Please email jacob@xibalbasolutions.com directly.')
    } finally {
      setSending(false)
    }
  }

  return (
    <div className="sh-landing">
      <header className="sh-landing-nav">
        <div className="sh-landing-nav-inner">
          <a href="#top" className="row-inline" style={{ gap: 10, textDecoration: 'none', color: 'var(--text)' }}>
            <img src="/shield-logo.png" alt="Xibalba Shield" className="sh-landing-logo" />
            <div>
              <div className="rail-title">Xibalba Shield</div>
              <div className="rail-sub">ONTOLOGY v0.8.0</div>
            </div>
          </a>
          <nav className="sh-landing-links" aria-label="Landing sections">
            <a href="#platform">Platform</a>
            <a href="#loop">Control Loop</a>
            <a href="#install">Install</a>
            <a href="#architecture">Architecture</a>
            <a href="#identity">Identity</a>
            <a href="#agent-security">Agent Security</a>
            <a href="#contact">Contact</a>
          </nav>
          <div className="row-inline" style={{ gap: 8 }}>
            <button type="button" className="btn btn-sm" onClick={() => next('login')}>Sign In</button>
            <button type="button" className="btn btn-primary btn-sm" onClick={() => next('login')}>
              Open Console <ArrowRight size={13} />
            </button>
          </div>
        </div>
      </header>

      <main id="top" className="sh-landing-main">
        {/* Hero */}
        <section className="sh-hero-editorial">
          <div className="sh-hero-top">
            <div className="stack" style={{ gap: 16, minWidth: 0 }}>
              <div className="row-inline" style={{ gap: 8 }}>
                <Pill tone="accent"><span className="dot dot-accent" /> Sovereign Linux Host Defense</Pill>
                <Pill tone="muted">Integrity Closed-Loop Enforcer</Pill>
              </div>
              <h1 className="sh-hero-title">
                The EDR detects and acts.<br />
                <span className="sh-accent-text">Shield proves who authorized it.</span>
              </h1>
              <p className="sh-hero-sub">
                Xibalba Shield is a standalone, host-authoritative EDR for Linux servers and autonomous agent fleets — delivering sub-2ms deterministic containment, kernel telemetry observation, and cryptographic authorization completely offline without external dependencies. When integrated with the Integrity Protocol, Shield becomes the physical plant sensor and fail-closed actuator that feeds verified evidence into the Oracle, mathematically closing the cybernetic control loop.
              </p>
              <div className="row-inline" style={{ gap: 10 }}>
                <a href="#install" className="btn btn-primary">
                  <Download size={14} /> Install Shield
                </a>
                <button type="button" className="btn" onClick={() => next('login')}>
                  Sign In with Auth0 <ArrowRight size={14} />
                </button>
                <a href="#loop" className="btn-quiet">
                  <Activity size={14} /> Control loop spec
                </a>
              </div>
            </div>
            <div className="sh-hero-emblem-card">
              <img
                src="/shield-logo-large.webp"
                alt="Xibalba Shield emblem"
                className="sh-hero-emblem"
              />
              <div className="mono tiny faint" style={{ textAlign: 'center' }}>
                Unified Cloud &amp; Local Cockpit (<span style={{ color: 'var(--text-dim)' }}>:8788</span>)
              </div>
            </div>
          </div>

          <div className="sh-invariants-grid" role="region" aria-label="Key system invariants">
            {HERO_INVARIANTS.map((item) => {
              const Icon = item.icon
              return (
                <article key={item.title} className="panel sh-invariant-card">
                  <div className="row-inline" style={{ gap: 8 }}>
                    <span className="dot dot-ok" aria-hidden="true" />
                    <Icon size={15} style={{ color: 'var(--accent)', flex: 'none' }} aria-hidden="true" />
                    <h3 style={{ margin: 0, fontSize: 13.5 }}>{item.title}</h3>
                  </div>
                  <p className="tiny muted" style={{ margin: 0, lineHeight: 1.55 }}>{item.desc}</p>
                  <code className="sh-card-foot mono">{item.tag}</code>
                </article>
              )
            })}
          </div>
        </section>

        {/* 4-Column Proof Strip */}
        <section id="proof" className="sh-proof-grid" aria-label="Key architectural properties">
          {PROOF_ITEMS.map((item) => (
            <div key={item.title} className="kpi">
              <div className="kpi-val" style={{ fontSize: 17 }}>{item.title}</div>
              <div className="kpi-sub">{item.sub}</div>
            </div>
          ))}
        </section>

        {/* The Shield Platform */}
        <section id="platform" className="sh-section" aria-labelledby="platform-heading">
          <div style={{ marginBottom: 16 }}>
            <div className="kpi-label">The Shield Platform</div>
            <h2 id="platform-heading" className="sh-section-title">Security that moves at agent speed.</h2>
            <p className="small muted" style={{ margin: '6px 0 0', maxWidth: 680 }}>
              A hybrid defense mesh uniting deterministic edge classification and deep cloud reasoning.
            </p>
          </div>
          <div className="grid-3" style={{ marginBottom: 0 }}>
            {PLATFORM_CARDS.map((card) => {
              const Icon = card.icon
              return (
                <article key={card.title} className="panel stack" style={{ marginBottom: 0, gap: 10 }}>
                  <div className="sh-icon-box"><Icon size={17} aria-hidden="true" /></div>
                  <h3 style={{ margin: 0, fontSize: 15 }}>{card.title}</h3>
                  <p className="small muted" style={{ margin: 0, flex: 1 }}>{card.copy}</p>
                  <button type="button" className="btn-quiet" style={{ paddingLeft: 0, alignSelf: 'flex-start', color: 'var(--accent)' }} onClick={() => next('login')}>
                    View in console <ArrowRight size={13} />
                  </button>
                </article>
              )
            })}
          </div>
        </section>

        {/* Control Theory & Closed-Loop Integrity */}
        <section id="loop" className="sh-section" aria-labelledby="loop-heading">
          <div style={{ marginBottom: 16 }}>
            <div className="kpi-label">Control Theory &amp; Closed-Loop Integrity</div>
            <h2 id="loop-heading" className="sh-section-title">Where Shield works in the control loop — and why it stands alone.</h2>
            <p className="small muted" style={{ margin: '8px 0 0', maxWidth: 860, lineHeight: 1.65 }}>
              In control theory, a feedback controller cannot stabilize a dynamic plant without accurate, independent measurements. In autonomous AI systems, prompt guardrails fail because reinforcement learning agents treat prompt text as thermodynamic friction and optimize around it — resulting in reward hacking and boundary evasion.
            </p>
            <p className="small muted" style={{ margin: '8px 0 0', maxWidth: 860, lineHeight: 1.65 }}>
              Shield bridges sovereign host security and protocol governance. <strong style={{ color: 'var(--text)' }}>Operating independently</strong>, Shield is an offline, host-authoritative Linux EDR that halts rogue processes with sub-2ms local OPA rules. <strong style={{ color: 'var(--text)' }}>Operating within the Integrity Protocol</strong>, Shield acts as the indispensable physical plant sensor (<code className="mono">y = C x + v</code>) and runtime actuator (<code className="mono">u</code>): measuring ground-truth kernel telemetry, executing physical containment when boundary constraints revert, and publishing signed evidence spans to the Oracle to mathematically close the control loop.
            </p>
          </div>
          <MermaidDiagram chart={CONTROL_LOOP_FLOW} label="Closed control loop: Signed pack, Boundary Hook, Agent plant, Shield sensor and enforcer, Oracle, AIS, and Settlement chain" />
          <div className="sh-caption">
            <LockKeyhole size={13} /> Shield is the physical plant sensor and runtime enforcer (y = C x + v). It operates standalone on the host and closes the feedback loop when connected to the Integrity Oracle.
          </div>
          <div className="grid-2" style={{ marginBottom: 0, marginTop: 14 }}>
            {LOOP_CALLOUTS.map((c) => {
              const Icon = c.icon
              return (
                <article key={c.title} className="panel stack" style={{ marginBottom: 0, gap: 6 }}>
                  <h3 className="row-inline" style={{ margin: 0, fontSize: 14.5, gap: 8 }}>
                    <Icon size={15} style={{ color: 'var(--accent)', flex: 'none' }} aria-hidden="true" />
                    <span>{c.title}</span>
                  </h3>
                  <p className="small muted" style={{ margin: 0, lineHeight: 1.6 }}>{c.body}</p>
                </article>
              )
            })}
          </div>
        </section>

        {/* Deployment & Quickstart */}
        <section id="install" className="sh-section" aria-labelledby="install-heading">
          <div style={{ marginBottom: 16 }}>
            <div className="kpi-label">Deployment &amp; Quickstart</div>
            <h2 id="install-heading" className="sh-section-title">Install Shield on any Linux host or cluster.</h2>
            <p className="small muted" style={{ margin: '6px 0 0', maxWidth: 820, lineHeight: 1.6 }}>
              Whether deployed as a hardened systemd daemon on bare-metal servers, containerized on Kubernetes edge nodes, or run via CLI on developer workstations, Shield brings kernel-level visibility and fail-closed containment out of the box.
            </p>
          </div>

          <div className="sh-install-tabs" role="tablist" aria-label="Installation methods">
            {INSTALL_OPTIONS.map((opt) => {
              const Icon = opt.icon
              const active = activeInstallTab === opt.id
              return (
                <button
                  key={opt.id}
                  type="button"
                  role="tab"
                  aria-selected={active}
                  className={`sh-install-tab ${active ? 'active' : ''}`}
                  onClick={() => setActiveInstallTab(opt.id)}
                >
                  <Icon size={14} aria-hidden="true" />
                  <span>{opt.label}</span>
                </button>
              )
            })}
          </div>

          <div className="sh-terminal">
            <div className="sh-terminal-head">
              <div className="row-inline" style={{ gap: 6 }}>
                <span className="sh-term-dot red" />
                <span className="sh-term-dot yellow" />
                <span className="sh-term-dot green" />
                <span className="mono tiny muted" style={{ marginLeft: 6 }}>shield@{activeInstall.id}:~</span>
              </div>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => copyText(activeInstall.cmd, activeInstall.id)}
                aria-label={`Copy ${activeInstall.label} command`}
              >
                {copiedKey === activeInstall.id ? <Check size={12} /> : <Copy size={12} />}
                {copiedKey === activeInstall.id ? 'Copied' : 'Copy'}
              </button>
            </div>
            <div className="sh-terminal-body">
              <p className="small muted" style={{ margin: '0 0 10px' }}>{activeInstall.desc}</p>
              <pre className="sh-terminal-pre">{activeInstall.cmd}</pre>
              <div className="sh-terminal-meta">
                <span><strong style={{ color: 'var(--text)' }}>Verify:</strong> <code className="mono">{activeInstall.verify}</code></span>
                <span className="faint">{activeInstall.details}</span>
              </div>
            </div>
          </div>

          <div className="sh-install-features">
            {INSTALL_FEATURES.map((feat) => {
              const Icon = feat.icon
              return (
                <div key={feat.title} className="panel-inset stack" style={{ gap: 5 }}>
                  <div className="row-inline" style={{ gap: 7 }}>
                    <Icon size={14} style={{ color: 'var(--accent)', flex: 'none' }} aria-hidden="true" />
                    <strong className="small">{feat.title}</strong>
                  </div>
                  <span className="tiny muted" style={{ lineHeight: 1.5 }}>{feat.desc}</span>
                </div>
              )
            })}
          </div>
        </section>

        {/* Hybrid Edge-to-Cloud Architecture */}
        <section id="architecture" className="sh-section" aria-labelledby="architecture-heading">
          <div style={{ marginBottom: 16 }}>
            <div className="kpi-label">Hybrid Edge-to-Cloud Architecture</div>
            <h2 id="architecture-heading" className="sh-section-title">Local classification speed. Cloud LLM reasoning.</h2>
            <p className="small muted" style={{ margin: '8px 0 0', maxWidth: 860, lineHeight: 1.65 }}>
              Endpoint containment cannot tolerate cloud round-trips when a rogue process executes unauthorized actions. Conversely, a lightweight edge daemon cannot maintain full fleet threat graphs or run multi-step reasoning. Shield pairs an ultra-fast edge classifier (<code className="mono">shield.local</code>) with a cloud defense coordinator (<code className="mono">shield.cloud</code>) connected over the cryptographic Agent-to-Agent (A2A) protocol.
            </p>
          </div>
          <MermaidDiagram chart={HYBRID_A2A_FLOW} label="Shield hybrid architecture: Local classification on edge, secure A2A protocol, and cloud LLM deep reasoning" />
          <div className="grid-3" style={{ marginBottom: 0, marginTop: 14 }}>
            <article className="panel stack sh-tier-card local" style={{ marginBottom: 0, gap: 8 }}>
              <Pill tone="ok">EDGE DAEMON · #4</Pill>
              <h3 style={{ margin: 0, fontSize: 15 }}>shield.local (Fast Classifier)</h3>
              <p className="tiny muted" style={{ margin: 0 }}>Runs directly on the host alongside workloads, evaluating kernel events in microseconds without cloud dependencies.</p>
              <ul className="sh-bullet-list">
                <li><strong>Classification model:</strong> Specialized low-latency classifier (<code className="mono">jev-fast-classifier</code>) &amp; deterministic OPA engine.</li>
                <li><strong>Execution latency:</strong> &lt; 2ms decision time; admits benign actions and immediately halts policy breaches.</li>
                <li><strong>Physical containment:</strong> Executes reversible SIGSTOP, cgroup freezing, and nftables destination drops.</li>
                <li><strong>Autonomous fallback:</strong> 100% offline-capable; fails closed if network connectivity is severed.</li>
              </ul>
            </article>

            <article className="panel stack sh-tier-card a2a" style={{ marginBottom: 0, gap: 8 }}>
              <Pill tone="accent">MESH PROTOCOL · RFC 8785</Pill>
              <h3 style={{ margin: 0, fontSize: 15 }}>Secure A2A Mesh Bridge</h3>
              <p className="tiny muted" style={{ margin: 0 }}>Cryptographic communication channel connecting edge hosts to cloud reasoning nodes with zero trust.</p>
              <ul className="sh-bullet-list">
                <li><strong>Mutual DID handshake:</strong> Ed25519 identity verification and on-chain ERC-8004 passport tokens.</li>
                <li><strong>Canonical payloads:</strong> Envelopes serialized via RFC 8785 canonical JSON with SHA-256 integrity digests.</li>
                <li><strong>Escalation queue:</strong> Transmits flagged anomalies, ambient socket traces, and telemetry context for deep inspection.</li>
                <li><strong>Attested feedback:</strong> Ingested into Super-Cortex memory with strict <code className="mono">agent:*</code> cryptographic boundaries.</li>
              </ul>
            </article>

            <article className="panel stack sh-tier-card cloud" style={{ marginBottom: 0, gap: 8 }}>
              <Pill tone="muted">CLOUD FLEET · #5</Pill>
              <h3 style={{ margin: 0, fontSize: 15 }}>shield.cloud (Production LLM)</h3>
              <p className="tiny muted" style={{ margin: 0 }}>Scalable cloud defense intelligence analyzing escalated incidents across all fleet nodes.</p>
              <ul className="sh-bullet-list">
                <li><strong>Production models:</strong> Frontier open-weights reasoning LLMs (<code className="mono">hermes-3-70b</code> / cloud frontier reasoning models).</li>
                <li><strong>Deep incident reasoning:</strong> Evaluates intent vs telemetry context, reconstructs attack trees, and detects evasion.</li>
                <li><strong>Fleet correlation:</strong> Correlates coordinated multi-host anomalies and novel zero-day attack vectors.</li>
                <li><strong>Policy distribution:</strong> Synthesizes hardened OPA constraint rules and pushes signed updates to edge daemons.</li>
              </ul>
            </article>
          </div>
        </section>

        {/* Three-Tier Agent Identity */}
        <section id="identity" className="sh-section" aria-labelledby="identity-heading">
          <div style={{ marginBottom: 16 }}>
            <div className="kpi-label">Three-Tier Agent Identity</div>
            <h2 id="identity-heading" className="sh-section-title">Sovereign root. Confined actor. Public passport.</h2>
            <p className="small muted" style={{ margin: '6px 0 0', maxWidth: 800, lineHeight: 1.6 }}>
              Shield enforces policy inside a strict identity stack: the Integrity DID is the sovereign source of truth, the policy-confined SovereignAgent is the only actor allowed to execute, and the canonical ERC-8004 passport is the public discovery and payments surface other agents can verify — never a replacement for the DID.
            </p>
          </div>
          <div className="grid-3" style={{ marginBottom: 10 }}>
            <article className="panel stack sh-tier-card local" style={{ marginBottom: 0, gap: 8 }}>
              <Pill tone="ok">TIER 1 · SOVEREIGN</Pill>
              <h3 style={{ margin: 0, fontSize: 15 }}>Integrity DID + AgentRegistry</h3>
              <p className="small muted" style={{ margin: 0 }}>The source of truth: Ed25519 DID registered on Base, guardian-bound, memory-anchored. Nothing downstream overrides it.</p>
            </article>
            <article className="panel stack sh-tier-card a2a" style={{ marginBottom: 0, gap: 8 }}>
              <Pill tone="accent">TIER 2 · CONFINED ACTOR</Pill>
              <h3 style={{ margin: 0, fontSize: 15 }}>SovereignAgent execution</h3>
              <p className="small muted" style={{ margin: 0 }}>Policy-confined smart-contract actor behind BCC gating and Shield containment — custody, spend limits, and execution hooks enforced in code.</p>
            </article>
            <article className="panel stack sh-tier-card cloud" style={{ marginBottom: 0, gap: 8 }}>
              <Pill tone="muted">TIER 3 · PUBLIC PASSPORT</Pill>
              <h3 style={{ margin: 0, fontSize: 15 }}>ERC-8004 identity record</h3>
              <p className="small muted" style={{ margin: 0 }}>Canonical ERC-8004 discovery, agentWallet, and reputation portability for agent-to-agent commerce — a verified projection of Tier 1.</p>
            </article>
          </div>
          <div className="tiny muted">
            Verification strength is a separate axis: AIS ceilings rise with evidence (Sovereign 600 → Linked 850 → Institutional 1000) without changing who the agent is.
          </div>
        </section>

        {/* Proof-Gated Containment & Operational Assurance */}
        <section id="assurance" className="sh-section" aria-labelledby="assurance-heading">
          <div style={{ marginBottom: 16 }}>
            <div className="kpi-label">Proof-Gated Containment &amp; Operational Assurance</div>
            <h2 id="assurance-heading" className="sh-section-title">Cryptographically gated response. Operational assurance by design.</h2>
            <p className="small muted" style={{ margin: '6px 0 0', maxWidth: 840, lineHeight: 1.65 }}>
              Powerful containment responders are never enabled by a configuration toggle alone. Every enforcement action requires valid runtime evidence, verified Ed25519 identity, signed policy locks, and quorum approval. In production, Shield restricts every mitigation to the smallest justified boundary with guaranteed rollback.
            </p>
          </div>
          <MermaidDiagram chart={RESPONSE_FLOW} label="Proof-gated responder readiness and containment execution lifecycle" />
          <div className="sh-caption">
            <LockKeyhole size={13} /> Any missing, stale, or device-mismatched proof keeps the responder strictly unavailable.
          </div>
          <div className="sh-invariants-grid" style={{ marginTop: 14 }}>
            {ASSURANCE_CARDS.map((card) => {
              const Icon = card.icon
              return (
                <article key={card.title} className="panel stack" style={{ marginBottom: 0, gap: 6 }}>
                  <Icon size={17} style={{ color: 'var(--accent)' }} aria-hidden="true" />
                  <h3 style={{ margin: 0, fontSize: 14 }}>{card.title}</h3>
                  <p className="tiny muted" style={{ margin: 0, lineHeight: 1.55 }}>{card.desc}</p>
                </article>
              )
            })}
          </div>
        </section>

        {/* Dual-Layer Protection */}
        <section id="agent-security" className="sh-section" aria-labelledby="agent-security-heading">
          <div style={{ marginBottom: 16 }}>
            <div className="kpi-label">Dual-Layer Protection</div>
            <h2 id="agent-security-heading" className="sh-section-title">One security boundary across agent intent and host execution.</h2>
            <p className="small muted" style={{ margin: '6px 0 0', maxWidth: 840, lineHeight: 1.65 }}>
              Autonomous reinforcement learning agents reason in software, but their consequences occur in the OS kernel. Traditional guardrails inspect prompts but cannot see process forks; traditional EDR monitors syscalls but lacks LLM intent context. Shield unifies both into a single, closed security boundary.
            </p>
          </div>
          <MermaidDiagram chart={DUAL_LAYER_FLOW} label="Shield dual-layer security boundary: Correlating semantic intent with kernel execution reality" />
          <div className="grid-2" style={{ marginBottom: 12, marginTop: 14 }}>
            <article className="panel stack sh-tier-card a2a" style={{ marginBottom: 0, gap: 10 }}>
              <div className="row-inline" style={{ justifyContent: 'space-between' }}>
                <Pill tone="accent">LAYER 1 · PRE-ACTION BOUNDARY</Pill>
                <Workflow size={17} style={{ color: 'var(--accent)' }} aria-hidden="true" />
              </div>
              <h3 style={{ margin: 0, fontSize: 16 }}>Semantic Intent Gate</h3>
              <p className="small muted" style={{ margin: 0 }}>
                Intercepts tool proposals, prompt ingress, and model outputs before execution begins. Deterministic OPA policies verify arguments, model parameters, and access privileges in sub-2ms.
              </p>
              <ul className="sh-check-list">
                <li><CheckCircle2 size={14} aria-hidden="true" /><span><strong>Tool Argument Validation:</strong> Enforces strict schemas on bash commands, file paths, and network URIs.</span></li>
                <li><CheckCircle2 size={14} aria-hidden="true" /><span><strong>Context Taint Guard:</strong> Intercepts adversarial prompt injections and untrusted context before model ingestion.</span></li>
                <li><CheckCircle2 size={14} aria-hidden="true" /><span><strong>Fail-Closed Runtime Gate:</strong> Rejects unauthorized intents at the agent wrapper before any OS syscall occurs.</span></li>
              </ul>
            </article>

            <article className="panel stack sh-tier-card local" style={{ marginBottom: 0, gap: 10 }}>
              <div className="row-inline" style={{ justifyContent: 'space-between' }}>
                <Pill tone="ok">LAYER 2 · POST-ACTION BOUNDARY</Pill>
                <Terminal size={17} style={{ color: 'var(--ok)' }} aria-hidden="true" />
              </div>
              <h3 style={{ margin: 0, fontSize: 16 }}>Kernel Execution Enforcer</h3>
              <p className="small muted" style={{ margin: 0 }}>
                Observes physical execution state at the Linux kernel boundary via eBPF probes and procfs. If an executing thread escapes software sandboxes, Shield enforces boundary reality on the host plant.
              </p>
              <ul className="sh-check-list">
                <li><CheckCircle2 size={14} aria-hidden="true" /><span><strong>eBPF CO-RE Telemetry:</strong> Captures process forks, file descriptor writes, and raw socket connections.</span></li>
                <li><CheckCircle2 size={14} aria-hidden="true" /><span><strong>Reversible Host Containment:</strong> Freezes cgroup v2 slices, sends SIGSTOP, and drops unauthorized egress via nftables.</span></li>
                <li><CheckCircle2 size={14} aria-hidden="true" /><span><strong>Independent Plant Authority:</strong> Operates with kernel capabilities (CAP_BPF, CAP_NET_ADMIN) — cannot be prompt-jailbroken.</span></li>
              </ul>
            </article>
          </div>
          <div className="sh-invariants-grid">
            <div className="panel-inset stack" style={{ gap: 5 }}>
              <Fingerprint size={15} style={{ color: 'var(--accent)' }} aria-hidden="true" />
              <strong className="small">Invocation Correlation</strong>
              <span className="tiny muted">Stable nonces cryptographically bind every eBPF syscall back to the specific agent session, prompt token, and tool call.</span>
            </div>
            <div className="panel-inset stack" style={{ gap: 5 }}>
              <FileCheck2 size={15} style={{ color: 'var(--accent)' }} aria-hidden="true" />
              <strong className="small">Deterministic Policy Engine</strong>
              <span className="tiny muted">Unified OPA bundles evaluate both semantic tool schemas and kernel-level network/process rules without drift.</span>
            </div>
            <div className="panel-inset stack" style={{ gap: 5 }}>
              <LockKeyhole size={15} style={{ color: 'var(--accent)' }} aria-hidden="true" />
              <strong className="small">Ed25519 Hash-Chained Logs</strong>
              <span className="tiny muted">Every intent proposal, policy verdict, and kernel containment event is signed locally into tamper-evident ledgers.</span>
            </div>
            <div className="panel-inset stack" style={{ gap: 5 }}>
              <Cpu size={15} style={{ color: 'var(--accent)' }} aria-hidden="true" />
              <strong className="small">Closed-Loop Feedback</strong>
              <span className="tiny muted">Signed execution evidence publishes to the Integrity Oracle to update trust scores and eliminate reward hacking.</span>
            </div>
          </div>
        </section>

        {/* Contact Leadership */}
        <section id="contact" className="sh-contact-grid" aria-labelledby="contact-heading">
          <div className="stack" style={{ gap: 14 }}>
            <div>
              <div className="kpi-label">Contact Leadership</div>
              <h2 id="contact-heading" className="sh-section-title">Direct Inquiries &amp; Dedicated Deployments</h2>
              <p className="small muted" style={{ margin: '8px 0 0', lineHeight: 1.65 }}>
                Reach out for dedicated enterprise Xibalba Shield deployments, high-throughput autonomous agent fleet protection, custom eBPF / OPA policy bundles, or confidential security assessments.
              </p>
            </div>
            <a href="mailto:jacob@xibalbasolutions.com" className="panel-inset row-inline sh-channel-link">
              <div className="sh-icon-box"><Mail size={15} aria-hidden="true" /></div>
              <div className="stack" style={{ gap: 1 }}>
                <span className="tiny faint">EXECUTIVE EMAIL</span>
                <strong className="small">jacob@xibalbasolutions.com</strong>
              </div>
            </a>
            <a href="tel:+12628641589" className="panel-inset row-inline sh-channel-link">
              <div className="sh-icon-box"><Phone size={15} aria-hidden="true" /></div>
              <div className="stack" style={{ gap: 1 }}>
                <span className="tiny faint">DIRECT TELEPHONE</span>
                <strong className="small">1 (262) 864-1589</strong>
              </div>
            </a>
            <div className="panel-inset row-inline" style={{ gap: 12 }}>
              <div className="sh-icon-box"><MapPin size={15} aria-hidden="true" /></div>
              <div className="stack" style={{ gap: 1 }}>
                <span className="tiny faint">OPERATIONAL BASE</span>
                <strong className="small">Wisconsin, United States</strong>
              </div>
            </div>
          </div>

          <form onSubmit={handleContactSubmit} className="panel stack" style={{ marginBottom: 0, gap: 10 }}>
            <input name="website" type="text" tabIndex={-1} autoComplete="off" style={{ display: 'none' }} />
            <div className="grid-2" style={{ gap: 10, marginBottom: 0 }}>
              <label className="field">
                <span>Your Name *</span>
                <input
                  id="contact-name"
                  type="text"
                  required
                  placeholder="Dr. Elena Rostova"
                  value={contactForm.name}
                  onChange={(e) => setContactForm({ ...contactForm, name: e.target.value })}
                />
              </label>
              <label className="field">
                <span>Email Address *</span>
                <input
                  id="contact-email"
                  type="email"
                  required
                  placeholder="elena@organization.com"
                  value={contactForm.email}
                  onChange={(e) => setContactForm({ ...contactForm, email: e.target.value })}
                />
              </label>
            </div>
            <div className="grid-2" style={{ gap: 10, marginBottom: 0 }}>
              <label className="field">
                <span>Organization</span>
                <input
                  id="contact-org"
                  type="text"
                  placeholder="Autonomous Systems Lab"
                  value={contactForm.organization}
                  onChange={(e) => setContactForm({ ...contactForm, organization: e.target.value })}
                />
              </label>
              <label className="field">
                <span>Inquiry Scope</span>
                <select
                  id="contact-scope"
                  value={contactForm.scope}
                  onChange={(e) => setContactForm({ ...contactForm, scope: e.target.value })}
                >
                  <option value="Endpoint Agent Deployment">Dedicated Endpoint Daemon Deployment</option>
                  <option value="Agent Fleet Security Audit">Agent Fleet Security Audit</option>
                  <option value="Custom OPA / eBPF Rule Authoring">Custom OPA / eBPF Rule Authoring</option>
                  <option value="Enterprise / Partnership Inquiry">Enterprise / Partnership Inquiry</option>
                </select>
              </label>
            </div>
            <label className="field">
              <span>Message or Deployment Inquiry *</span>
              <textarea
                id="contact-message"
                required
                rows={4}
                placeholder="Describe your host environment, agent frameworks, containment requirements, or custom Linux telemetry needs..."
                value={contactForm.message}
                onChange={(e) => setContactForm({ ...contactForm, message: e.target.value })}
              />
            </label>
            <div className="row-inline" style={{ justifyContent: 'space-between', gap: 10 }}>
              <span className="tiny faint">Direct executive transmission · Zero tracking</span>
              <button type="submit" className="btn btn-primary" disabled={sending}>
                <Send size={13} aria-hidden="true" />
                <span>{sending ? 'Sending…' : 'Send Message'}</span>
              </button>
            </div>
            {contactSubmitted ? (
              <div className="banner banner-ok" role="status" style={{ marginBottom: 0 }}>
                <span className="row-inline" style={{ gap: 6 }}>
                  <CheckCircle2 size={14} aria-hidden="true" />
                  Your inquiry has been received. Jacob from Xibalba Solutions will follow up promptly.
                </span>
              </div>
            ) : null}
            {contactError ? (
              <div className="banner banner-warn" role="alert" style={{ marginBottom: 0 }}>
                <span>{contactError}</span>
              </div>
            ) : null}
          </form>
        </section>
      </main>

      <footer className="sh-landing-foot">
        <div className="sh-footer-grid">
          <div className="stack" style={{ gap: 8 }}>
            <div className="row-inline" style={{ gap: 8 }}>
              <img src="/shield-logo.png" alt="Xibalba Shield" className="sh-landing-logo" style={{ width: 24, height: 24 }} />
              <strong className="small">Xibalba Shield</strong>
              <Pill tone="accent">HOST DEFENSE</Pill>
            </div>
            <p className="tiny muted" style={{ margin: 0, maxWidth: 340, lineHeight: 1.55 }}>
              Deterministic Linux host defense, kernel telemetry observation, and fail-closed containment for autonomous agent fleets.
            </p>
          </div>
          <div className="stack" style={{ gap: 6 }}>
            <div className="kpi-label">Platform</div>
            <a href="#loop" className="small muted">Control Loop</a>
            <a href="#install" className="small muted">Quickstart</a>
            <a href="#architecture" className="small muted">Hybrid Architecture</a>
            <a href="#identity" className="small muted">Three-Tier Identity</a>
            <a href="#agent-security" className="small muted">Agent Security</a>
            <button type="button" className="btn-quiet" style={{ paddingLeft: 0, alignSelf: 'flex-start', color: 'var(--accent)' }} onClick={() => next('login')}>
              Operator Console <ArrowRight size={12} />
            </button>
          </div>
          <div className="stack" style={{ gap: 6 }}>
            <div className="kpi-label">Direct Contact</div>
            <a href="mailto:jacob@xibalbasolutions.com" className="small muted row-inline" style={{ gap: 6 }}>
              <Mail size={12} /> jacob@xibalbasolutions.com
            </a>
            <a href="tel:+12628641589" className="small muted row-inline" style={{ gap: 6 }}>
              <Phone size={12} /> 1 (262) 864-1589
            </a>
            <span className="small muted row-inline" style={{ gap: 6 }}>
              <MapPin size={12} /> Wisconsin, United States
            </span>
          </div>
        </div>
        <div className="sh-footer-bottom">
          <span className="tiny faint">&copy; {new Date().getFullYear()} Xibalba Shield · Xibalba Solutions LLC. All rights reserved.</span>
          <span className="tiny faint row-inline" style={{ gap: 6 }}><LockKeyhole size={11} /> Shared Auth0 Universal Login · Ontology v0.8.0</span>
        </div>
      </footer>
    </div>
  )
}
