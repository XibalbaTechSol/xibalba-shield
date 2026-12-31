import { useState } from 'react'
import {
  Activity,
  ArrowRight,
  Check,
  Copy,
  FileCheck2,
  Fingerprint,
  Layers,
  LockKeyhole,
  Network,
  Radar,
  ShieldCheck,
  Sliders,
  Terminal,
} from 'lucide-react'
import { MermaidDiagram } from './MermaidDiagram'
import { Pill } from './v07/OntologyPrimitives'

const CONTROL_LOOP_FLOW = `flowchart LR
  subgraph PROTOCOL["Integrity Protocol (Closed-Loop Governance)"]
    direction TB
    SP["Signed Setpoint Pack<br/>boundary vector C"] --> HK["Boundary Gate Hook<br/>evaluates C on state"]
    OR["Integrity Oracle<br/>verify & epoch anchor"] --> AIS["AIS Engine<br/>adaptive gain (K, L)"]
    AIS -.->|"adapt finite bound"| SP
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
    K["Kernel Telemetry<br/>procfs · eBPF · sockets"] --> C{"Fast Classifier<br/>OPA gate"}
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

  subgraph CLOUD["Cloud Defense · shield.cloud"]
    direction TB
    LLM["Advisory Analysis<br/>Hermes judgment layer"]
    CORR["Fleet Correlation<br/>multi-agent graph"]
    POL["Policy Synthesis<br/>signed OPA bundles"]
    LLM --> CORR --> POL
  end

  C -->|"flagged detection"| MESH
  MESH -->|"verified envelope"| LLM
  POL -.->|"signed policy push"| EDGE`

const RESPONSE_FLOW = `flowchart LR
  A["Response Intent<br/>remediation proposal"] --> E{"Cryptographic Gate<br/>deterministic verify"}
  B["Actor DID & Role<br/>verified Ed25519 key"] --> E
  C["Policy Bundle<br/>signed OPA hash lock"] --> E
  D["Operator Sign-off<br/>quorum approval"] --> E
  E -->|allow / approved| F["Atomic Consume<br/>single-use execution"]
  E -->|deny / expired| G["Fail Closed<br/>terminal drop & log"]
  F --> H["Contain Host<br/>isolated interface"]
  F --> I["Kill Process<br/>targeted SIGKILL"]
  F --> J["OS Freeze<br/>cgroups & nftables"]`

const DIAGRAMS = [
  { id: 'loop', label: 'Closed-Loop Governance', title: 'Control Loop & Integrity Oracle', chart: CONTROL_LOOP_FLOW },
  { id: 'a2a', label: 'Hybrid Edge ↔ Cloud A2A', title: 'Mutual DID A2A Defense Mesh', chart: HYBRID_A2A_FLOW },
  { id: 'response', label: 'Cryptographic Response Gate', title: 'Fail-Closed Response Execution', chart: RESPONSE_FLOW },
]

const CAPABILITIES = [
  {
    icon: Fingerprint,
    kicker: 'Canonical Identity',
    title: 'Subject vs. Credential',
    desc: 'Separates durable SubjectId agents from non-rotatable LegacyKeyId pointers and ERC-8004 passport bindings with host-conflict detection.',
  },
  {
    icon: Layers,
    kicker: 'Unified Surface',
    title: 'Cloud + Local Cockpit',
    desc: 'One React bundle powers both the multi-tenant Auth0 cloud control plane and the loopback 127.0.0.1:8788 break-glass device cockpit.',
  },
  {
    icon: Radar,
    kicker: 'Runtime Sensors',
    title: 'eBPF & Host Containment',
    desc: 'Tracks process activity, sockets, listening/exposed ports, CPU/RAM/thermals, and enforces SIGSTOP/HITL containment with readiness proofs.',
  },
  {
    icon: Sliders,
    kicker: 'Deterministic Gate',
    title: 'OPA Rego v1 Policy Studio',
    desc: 'Author, inspect, version, and roll back fail-closed Rego v1 policy bundles synchronized across enrolled endpoints.',
  },
  {
    icon: Network,
    kicker: 'Fleet Defense',
    title: 'Immunity Mesh & Hermes',
    desc: 'Differential-privacy antibody promotion queue paired with toolless advisory Hermes analysis over durable Cortex outbox events.',
  },
  {
    icon: FileCheck2,
    kicker: 'Honest Telemetry',
    title: 'Live Integrity Core',
    desc: 'Resilient backend proxies to Render Oracle and BCC Middleware with explicit 429/503 classification, fallback badges, and zero mocks.',
  },
]

export function Landing({ next }) {
  const [activeDiagram, setActiveDiagram] = useState('loop')
  const [copied, setCopied] = useState(false)
  const currentDiagram = DIAGRAMS.find((d) => d.id === activeDiagram) || DIAGRAMS[0]

  const copyCmd = async () => {
    try {
      await navigator.clipboard.writeText('shield cockpit --port 8788')
      setCopied(true)
      setTimeout(() => setCopied(false), 1600)
    } catch { /* ignore */ }
  }

  return (
    <div className="sh-landing">
      <header className="sh-landing-nav">
        <div className="sh-landing-nav-inner">
          <a href="#top" className="row-inline" style={{ gap: 10, textDecoration: 'none', color: 'var(--text)' }}>
            <img src="/shield-logo.png" alt="Xibalba Shield" className="sh-landing-logo" />
            <div>
              <div className="rail-title">Xibalba Shield</div>
              <div className="rail-sub">ONTOLOGY v0.7.0</div>
            </div>
          </a>
          <nav className="sh-landing-links" aria-label="Landing sections">
            <a href="#platform">Platform</a>
            <a href="#architecture">Architecture</a>
            <a href="#capabilities">Capabilities</a>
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
        {/* Split Editorial Hero */}
        <section className="sh-hero-grid">
          <div className="stack" style={{ gap: 16 }}>
            <div className="row-inline" style={{ gap: 8 }}>
              <Pill tone="accent"><ShieldCheck size={12} /> Unified Cloud &amp; Local Cockpit</Pill>
              <Pill tone="muted">Auth0 PKCE · xibalba-ontology v0.7.0</Pill>
            </div>
            <h1 className="sh-hero-title">
              Agent-first endpoint defense.<br />Security that moves at agent speed.
            </h1>
            <p className="sh-hero-sub">
              Xibalba Shield pairs deterministic local host containment with a tenant-scoped cloud control plane—projecting durable subjects, cryptographic DID classes, ERC-8004 passports, and live Integrity Core telemetry inside one flat-dark operator console.
            </p>
            <div className="row-inline" style={{ gap: 10 }}>
              <button type="button" className="btn btn-primary" onClick={() => next('login')}>
                Sign In with Auth0 <ArrowRight size={14} />
              </button>
              <button type="button" className="btn" onClick={() => next('signup')}>
                Create Account
              </button>
              <a href="#architecture" className="btn-quiet">Explore Architecture →</a>
            </div>
            <div className="sh-cmd-strip">
              <Terminal size={13} style={{ color: 'var(--accent)', flex: 'none' }} />
              <code className="mono tiny" style={{ flex: 1, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                shield cockpit --port 8788
              </code>
              <button type="button" className="btn btn-sm" onClick={copyCmd} aria-label="Copy cockpit launch command">
                {copied ? <Check size={12} /> : <Copy size={12} />} {copied ? 'Copied' : 'Copy'}
              </button>
            </div>
          </div>

          <aside className="panel" style={{ marginBottom: 0, display: 'flex', flexDirection: 'column', gap: 10 }}>
            <div className="row-inline" style={{ justifyContent: 'space-between' }}>
              <span className="kpi-label">Runtime Defense Boundary</span>
              <Pill tone="ok"><Activity size={11} /> Live Architecture</Pill>
            </div>
            <div className="panel-inset stack" style={{ gap: 4 }}>
              <div className="row-inline" style={{ justifyContent: 'space-between' }}>
                <strong className="small">1. Edge Host Sensor &amp; Enforcer</strong>
                <span className="mono tiny faint">127.0.0.1:8788</span>
              </div>
              <div className="tiny muted">procfs · eBPF CO-RE · OPA Rego v1 · SIGSTOP &amp; nftables break-glass controls</div>
            </div>
            <div className="panel-inset stack" style={{ gap: 4 }}>
              <div className="row-inline" style={{ justifyContent: 'space-between' }}>
                <strong className="small">2. Mutual A2A &amp; Outbox Bridge</strong>
                <span className="mono tiny faint">RFC 8785</span>
              </div>
              <div className="tiny muted">Canonical Ed25519 envelopes · ERC-8004 passports · durable Cortex outbox</div>
            </div>
            <div className="panel-inset stack" style={{ gap: 4 }}>
              <div className="row-inline" style={{ justifyContent: 'space-between' }}>
                <strong className="small">3. Cloud Control Plane</strong>
                <span className="mono tiny faint">Tenant-Scoped</span>
              </div>
              <div className="tiny muted">Auth0 SSO · Fleet projection · Immunity Mesh · Live Oracle &amp; BCC proxies</div>
            </div>
          </aside>
        </section>

        {/* 4-Column Architectural Properties Strip */}
        <section id="platform" className="sh-proof-grid" aria-label="Architectural properties">
          <div className="kpi">
            <div className="kpi-label">Ontology Standard</div>
            <div className="kpi-val" style={{ fontSize: 19, color: 'var(--accent)' }}>v0.7.0</div>
            <div className="kpi-sub">5-way Subject / DID / Passport split</div>
          </div>
          <div className="kpi">
            <div className="kpi-label">Local Cockpit</div>
            <div className="kpi-val" style={{ fontSize: 19 }}>:8788</div>
            <div className="kpi-sub">Loopback bearer · zero cloud dependency</div>
          </div>
          <div className="kpi">
            <div className="kpi-label">Policy Engine</div>
            <div className="kpi-val" style={{ fontSize: 19 }}>Rego v1</div>
            <div className="kpi-sub">Fail-closed local OPA evaluation</div>
          </div>
          <div className="kpi">
            <div className="kpi-label">Evidence Integrity</div>
            <div className="kpi-val" style={{ fontSize: 19 }}>Ed25519</div>
            <div className="kpi-sub">Signed hash-chained decision spans</div>
          </div>
        </section>

        {/* Interactive Mermaid Topology Viewer */}
        <section id="architecture" className="sh-section">
          <div className="row-inline" style={{ justifyContent: 'space-between', alignItems: 'flex-end', marginBottom: 14, gap: 12 }}>
            <div>
              <div className="kpi-label">Architecture Specification</div>
              <h2 className="sh-section-title">Where Shield works inside the loop.</h2>
            </div>
            <div className="seg-group" role="tablist" aria-label="Architecture diagrams">
              {DIAGRAMS.map((d) => (
                <button
                  key={d.id}
                  type="button"
                  role="tab"
                  aria-selected={activeDiagram === d.id}
                  className={`seg-btn ${activeDiagram === d.id ? 'active' : ''}`}
                  onClick={() => setActiveDiagram(d.id)}
                >
                  {d.label}
                </button>
              ))}
            </div>
          </div>
          <MermaidDiagram key={currentDiagram.id} chart={currentDiagram.chart} label={currentDiagram.title} />
        </section>

        {/* 6-Card Capabilities Grid */}
        <section id="capabilities" className="sh-section">
          <div style={{ marginBottom: 16 }}>
            <div className="kpi-label">Unified Operator Surface</div>
            <h2 className="sh-section-title">Built for autonomous fleet operations.</h2>
          </div>
          <div className="grid-3" style={{ marginBottom: 0 }}>
            {CAPABILITIES.map((c) => {
              const Icon = c.icon
              return (
                <div key={c.title} className="panel stack" style={{ marginBottom: 0, gap: 8 }}>
                  <div className="row-inline" style={{ justifyContent: 'space-between' }}>
                    <span className="kpi-label">{c.kicker}</span>
                    <Icon size={15} style={{ color: 'var(--accent)' }} />
                  </div>
                  <h3 style={{ margin: 0, fontSize: 15 }}>{c.title}</h3>
                  <p className="small muted" style={{ margin: 0 }}>{c.desc}</p>
                </div>
              )
            })}
          </div>
        </section>
        {/* Three-Tier Agent Identity */}
        <section id="identity" className="sh-section" aria-labelledby="identity-heading">
          <div style={{ marginBottom: 16 }}>
            <div className="kpi-label">Three-Tier Agent Identity</div>
            <h2 id="identity-heading" className="sh-section-title">Sovereign root. Confined actor. Public passport.</h2>
            <p className="small muted" style={{ margin: '6px 0 0', maxWidth: 760 }}>
              Shield enforces policy inside a strict identity stack: the Integrity DID is the sovereign source of truth, the policy-confined SovereignAgent is the only actor allowed to execute, and the canonical ERC-8004 passport is the public discovery and payments surface other agents can verify — never a replacement for the DID.
            </p>
          </div>
          <div className="grid-3" style={{ marginBottom: 12 }}>
            <article className="panel stack" style={{ marginBottom: 0, gap: 8 }}>
              <div className="row-inline" style={{ justifyContent: 'space-between' }}>
                <Pill tone="ok">TIER 1 · SOVEREIGN</Pill>
              </div>
              <h3 style={{ margin: 0, fontSize: 15 }}>Integrity DID + AgentRegistry</h3>
              <p className="small muted" style={{ margin: 0 }}>
                The source of truth: Ed25519 DID registered on Base, guardian-bound, memory-anchored. Nothing downstream overrides it.
              </p>
            </article>
            <article className="panel stack" style={{ marginBottom: 0, gap: 8 }}>
              <div className="row-inline" style={{ justifyContent: 'space-between' }}>
                <Pill tone="accent">TIER 2 · CONFINED ACTOR</Pill>
              </div>
              <h3 style={{ margin: 0, fontSize: 15 }}>SovereignAgent execution</h3>
              <p className="small muted" style={{ margin: 0 }}>
                Policy-confined smart-contract actor behind BCC gating and Shield containment — custody, spend limits, and execution hooks enforced in code.
              </p>
            </article>
            <article className="panel stack" style={{ marginBottom: 0, gap: 8 }}>
              <div className="row-inline" style={{ justifyContent: 'space-between' }}>
                <Pill tone="muted">TIER 3 · PUBLIC PASSPORT</Pill>
              </div>
              <h3 style={{ margin: 0, fontSize: 15 }}>ERC-8004 identity record</h3>
              <p className="small muted" style={{ margin: 0 }}>
                Canonical ERC-8004 discovery, agentWallet, and reputation portability for agent-to-agent commerce — a verified projection of Tier 1.
              </p>
            </article>
          </div>
          <p className="tiny muted" style={{ margin: 0 }}>
            Verification strength is a separate axis: AIS ceilings rise with evidence (Sovereign 600 → Linked 850 → Institutional 1000) without changing who the agent is.
          </p>
        </section>
      </main>

      <footer className="sh-landing-foot">
        <div className="sh-landing-nav-inner" style={{ flexWrap: 'wrap', gap: 12 }}>
          <div className="row-inline" style={{ gap: 10 }}>
            <img src="/shield-logo.png" alt="Xibalba Shield" className="sh-landing-logo" style={{ width: 22, height: 22 }} />
            <span className="small muted">Xibalba Shield · <span className="mono">xibalba-ontology v0.7.0</span></span>
          </div>
          <div className="row-inline" style={{ gap: 10 }}>
            <span className="tiny faint row-inline" style={{ gap: 5 }}><LockKeyhole size={11} /> Shared Auth0 Universal Login</span>
            <button type="button" className="btn btn-primary btn-sm" onClick={() => next('login')}>
              Launch Console <ArrowRight size={12} />
            </button>
          </div>
        </div>
      </footer>
    </div>
  )
}
