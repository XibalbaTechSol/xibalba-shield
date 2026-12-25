import { useEffect, useState } from 'react'
import {
  AlertTriangle,
  Check,
  Copy,
  KeyRound,
  RefreshCw,
  Server,
  Shield,
  ShieldAlert,
  X,
  ChevronDown,
  ChevronRight,
  ExternalLink,
} from 'lucide-react'
import {
  allErc8004Credentials,
  classifyDid,
  controlZoneSpec,
  formatHarness,
  formatPassportKey,
  formatRole,
  formatTimeAgo,
  hasIdentityConflict,
  normalizeAnchorState,
  normalizeBindingState,
  normalizeDeploymentScope,
  normalizeLiveness,
  normalizeRegistrationState,
  shortId,
  splitRealAndSynthetic,
  upstreamStateMeta,
} from '../../ontology/v07'

export function Pill({ tone = 'muted', children, title = '' }) {
  return (
    <span className={`pill pill-${tone}`} title={title || undefined}>
      {children}
    </span>
  )
}

export function StatusDot({ tone = 'muted' }) {
  return <span className={`dot dot-${tone}`} aria-hidden="true" />
}

export function UpstreamStatusPill({ label, state, latencyMs = null, title = '' }) {
  const meta = upstreamStateMeta(state)
  return (
    <span className={`pill pill-${meta.tone}`} title={title || `${label}: ${meta.label}`}>
      <StatusDot tone={meta.tone} />
      <span>{label}: {meta.label}</span>
      {typeof latencyMs === 'number' && meta.tone === 'ok' ? (
        <span className="faint">{latencyMs}ms</span>
      ) : null}
    </span>
  )
}

export function KpiCard({ label, value, sub, tone = '' }) {
  return (
    <div className="kpi">
      <div className="kpi-label">{label}</div>
      <div className="kpi-val" style={tone ? { color: `var(--${tone})` } : undefined}>
        {value}
      </div>
      {sub ? <div className="kpi-sub">{sub}</div> : null}
    </div>
  )
}

export function EmptyState({ title, description, action = null }) {
  return (
    <div className="empty-state">
      <strong>{title}</strong>
      <div>{description}</div>
      {action ? <div style={{ marginTop: 12 }}>{action}</div> : null}
    </div>
  )
}

export function DidChip({ value, explicitClass = null, showClass = true, full = false }) {
  const [copied, setCopied] = useState(false)
  if (!value) return <span className="faint small">not reported</span>
  const cls = classifyDid(value, explicitClass)
  const copy = async (e) => {
    e.stopPropagation()
    try {
      await navigator.clipboard.writeText(value)
      setCopied(true)
      setTimeout(() => setCopied(false), 1400)
    } catch {
      /* clipboard may be unavailable */
    }
  }
  return (
    <span className="row-inline" style={{ gap: 6 }}>
      <span className="did-chip" title={value}>
        <span style={{ wordBreak: full ? 'break-all' : 'normal' }}>
          {full ? value : shortId(value, 16, 8)}
        </span>
        <button
          type="button"
          className="did-chip-copy"
          onClick={copy}
          aria-label={`Copy DID ${value}`}
          title="Copy full DID"
        >
          {copied ? <Check size={12} /> : <Copy size={12} />}
        </button>
      </span>
      {showClass ? (
        <Pill tone={cls.tone} title={cls.detail}>
          <KeyRound size={11} />
          {cls.id === 'LegacyKeyId' ? 'LegacyKeyId (non-rotatable)' : cls.label}
        </Pill>
      ) : null}
    </span>
  )
}

export function LivenessBadge({ value }) {
  const meta = normalizeLiveness(value)
  return (
    <Pill tone={meta.tone} title={`xb:livenessState = ${meta.canonical}`}>
      <StatusDot tone={meta.tone} />
      {meta.label}
    </Pill>
  )
}

export function RegistrationBadge({ value, oracleRegistered = null }) {
  const meta = normalizeRegistrationState(value, oracleRegistered)
  return (
    <Pill tone={meta.tone} title={`xb:registrationState = ${meta.id}`}>
      {meta.label}
    </Pill>
  )
}

export function DeploymentScopeBadge({ value }) {
  const meta = normalizeDeploymentScope(value)
  return (
    <Pill tone={meta.tone} title={`xb:deploymentScope = ${meta.id}`}>
      {meta.label}
    </Pill>
  )
}

export function ControlZoneBadge({ zone }) {
  const spec = controlZoneSpec(zone)
  return (
    <Pill
      tone={spec.tone}
      title={spec.ceiling !== '—' ? `xb:ControlZone ceiling: ${spec.ceiling} (Escalate always permitted)` : 'No Oracle control zone reported'}
    >
      <StatusDot tone={spec.tone} />
      {spec.label}
      {spec.ceiling !== '—' ? <span className="faint">≤ {spec.ceiling}</span> : null}
    </Pill>
  )
}

export function AnchorStateBadge({ state }) {
  const meta = normalizeAnchorState(state)
  return <Pill tone={meta.tone}>{meta.label}</Pill>
}

export function Erc8004CredentialList({ agent, compact = false }) {
  const creds = allErc8004Credentials(agent)
  if (!creds.length) {
    return <span className="faint small">No ERC-8004 passport bound</span>
  }
  return (
    <div className={compact ? 'row-inline' : 'stack'} style={{ gap: 6 }}>
      {creds.map((cred) => {
        const key = `${String(cred.registry || '').toLowerCase()}:${cred.chain_id}:${cred.token_id}`
        const st = normalizeBindingState(cred.binding_state || cred.binding_status)
        if (compact) {
          return (
            <Pill key={key} tone={st.tone} title={`ERC-8004 Passport Credential (${cred.registry})`}>
              {formatPassportKey(cred)}
            </Pill>
          )
        }
        return (
          <div key={key} className="panel-inset stack" style={{ gap: 6 }}>
            <div className="row-inline" style={{ justifyContent: 'space-between' }}>
              <span className="mono small" style={{ fontWeight: 600 }}>
                {formatPassportKey(cred)}
              </span>
              <Pill tone={st.tone}>{st.label}</Pill>
            </div>
            <div className="kv-grid">
              <div className="kv">
                <div className="kv-k">Registry Contract</div>
                <div className="kv-v mono tiny">{cred.registry || 'not reported'}</div>
              </div>
              <div className="kv">
                <div className="kv-k">Token Custody (xb:nftOwner)</div>
                <div className="kv-v mono tiny">{cred.nft_owner || 'not reported'}</div>
              </div>
              <div className="kv">
                <div className="kv-k">Agent Wallet</div>
                <div className="kv-v mono tiny">{cred.agent_wallet || 'not reported'}</div>
              </div>
              <div className="kv">
                <div className="kv-k">Verified At</div>
                <div className="kv-v mono tiny">{cred.verified_at || 'not verified'}</div>
              </div>
            </div>
            {cred.registration_uri ? (
              <div className="tiny muted mono" style={{ wordBreak: 'break-all' }}>
                URI: {cred.registration_uri}
              </div>
            ) : null}
          </div>
        )
      })}
    </div>
  )
}

function agentPrimaryName(agent) {
  return agent.display_name || agent.name || agent.instance_label || agent.handle || shortId(agent.did || agent.agent_id, 12, 6)
}

function agentHostSummary(agent) {
  if (Array.isArray(agent.hosts) && agent.hosts.length > 0) {
    return agent.hosts.map((h) => h.host_name || h.host).filter(Boolean).join(', ')
  }
  if (Array.isArray(agent.devices) && agent.devices.length > 0) {
    return agent.devices.map((d) => d.device_id).filter(Boolean).join(', ')
  }
  return 'not reported'
}

export function AgentCard({ agent, onSelect }) {
  const did = agent.did || agent.agent_id || ''
  const conflict = hasIdentityConflict(agent)
  const asserted = agent.asserted_by || (Array.isArray(agent.sources) ? agent.sources.join(', ') : '') || 'not reported'
  const observedOn = Array.isArray(agent.observed_on) && agent.observed_on.length > 0
    ? agent.observed_on.join(', ')
    : 'not reported'

  return (
    <div
      role="button"
      tabIndex={0}
      className="panel"
      style={{
        marginBottom: 0,
        cursor: 'pointer',
        borderColor: conflict ? 'var(--err-border)' : undefined,
        display: 'flex',
        flexDirection: 'column',
        gap: 10,
      }}
      onClick={() => onSelect(agent)}
      onKeyDown={(e) => {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault()
          onSelect(agent)
        }
      }}
    >
      <div className="row-inline" style={{ justifyContent: 'space-between', alignItems: 'flex-start', flexWrap: 'wrap', gap: 8 }}>
        <div style={{ minWidth: 0, flex: '1 1 160px' }}>
          <div style={{ fontSize: 14.5, fontWeight: 650, color: 'var(--text)', overflowWrap: 'anywhere' }}>
            {agentPrimaryName(agent)}
          </div>
          <div className="small muted mono" style={{ overflowWrap: 'anywhere' }}>
            {agent.handle ? `@${agent.handle}` : 'no handle'}
            {agent.instance_label && agent.instance_label !== agentPrimaryName(agent) ? ` · ${agent.instance_label}` : ''}
          </div>
        </div>
        <LivenessBadge value={agent.liveness_state} />
      </div>

      {conflict ? (
        <div className="banner banner-err" style={{ marginBottom: 0, padding: '6px 9px', fontSize: 11.5 }}>
          <span className="row-inline" style={{ gap: 6 }}>
            <AlertTriangle size={13} />
            <strong>IDENTITY CONFLICT</strong> · one DID claims multiple hosts
          </span>
        </div>
      ) : null}

      <DidChip value={did} explicitClass={agent.did_class} />

      <div className="row-inline" style={{ gap: 6 }}>
        <DeploymentScopeBadge value={agent.deployment_scope} />
        <RegistrationBadge value={agent.registration_status || agent.membership_state} oracleRegistered={agent.oracle_registered} />
        {agent.harness ? <Pill tone="muted">{formatHarness(agent.harness)}</Pill> : null}
        {agent.agent_role ? <Pill tone="muted">{formatRole(agent.agent_role)}</Pill> : null}
      </div>

      <Erc8004CredentialList agent={agent} compact />

      <div
        className="tiny faint row-inline"
        style={{
          justifyContent: 'space-between',
          borderTop: '1px solid var(--border)',
          paddingTop: 8,
          marginTop: 'auto',
        }}
      >
        <span className="row-inline" style={{ gap: 5 }}>
          <Server size={11} />
          <span>{agentHostSummary(agent)}</span>
        </span>
        <span className="mono">{asserted}</span>
      </div>
      <div className="tiny faint row-inline" style={{ justifyContent: 'space-between' }}>
        <span>seen on: {observedOn}</span>
        <span>{formatTimeAgo(agent.last_seen_at)}</span>
      </div>
    </div>
  )
}

export function AgentTable({ agents, onSelect }) {
  return (
    <div className="table-wrap">
      <table className="data-table">
        <thead>
          <tr>
            <th>Subject & Handle</th>
            <th>Identity (xb:currentDid)</th>
            <th>ERC-8004 Credentials</th>
            <th>Placement & Scope</th>
            <th>Liveness</th>
            <th>Registration</th>
            <th>Asserted By</th>
          </tr>
        </thead>
        <tbody>
          {agents.map((agent) => {
            const did = agent.did || agent.agent_id || ''
            const conflict = hasIdentityConflict(agent)
            return (
              <tr key={did || agent.agent_id} className="clickable" onClick={() => onSelect(agent)}>
                <td>
                  <div style={{ fontWeight: 600 }}>{agentPrimaryName(agent)}</div>
                  <div className="tiny muted mono">
                    {agent.handle ? `@${agent.handle}` : 'no handle'}
                    {agent.harness ? ` · ${formatHarness(agent.harness)}` : ''}
                  </div>
                  {conflict ? (
                    <div className="tiny" style={{ color: 'var(--err)', marginTop: 2 }}>
                      IDENTITY CONFLICT · multiple hosts
                    </div>
                  ) : null}
                </td>
                <td>
                  <DidChip value={did} explicitClass={agent.did_class} />
                </td>
                <td>
                  <Erc8004CredentialList agent={agent} compact />
                </td>
                <td>
                  <div className="stack" style={{ gap: 4 }}>
                    <DeploymentScopeBadge value={agent.deployment_scope} />
                    <span className="tiny muted">{agentHostSummary(agent)}</span>
                  </div>
                </td>
                <td>
                  <LivenessBadge value={agent.liveness_state} />
                </td>
                <td>
                  <RegistrationBadge value={agent.registration_status || agent.membership_state} oracleRegistered={agent.oracle_registered} />
                </td>
                <td>
                  <div className="mono tiny">{agent.asserted_by || 'not reported'}</div>
                  <div className="tiny faint">
                    {Array.isArray(agent.observed_on) && agent.observed_on.length > 0
                      ? agent.observed_on.join(', ')
                      : 'not reported'}
                  </div>
                </td>
              </tr>
            )
          })}
        </tbody>
      </table>
    </div>
  )
}

export function SyntheticSection({ synthetic, onSelect }) {
  const [open, setOpen] = useState(false)
  if (!synthetic.length) return null
  return (
    <div className="panel" style={{ borderStyle: 'dashed', marginTop: 14 }}>
      <button
        type="button"
        className="btn-quiet"
        style={{ width: '100%', justifyContent: 'space-between', padding: '2px 0' }}
        onClick={() => setOpen((v) => !v)}
        aria-expanded={open}
      >
        <span className="row-inline" style={{ gap: 8 }}>
          {open ? <ChevronDown size={15} /> : <ChevronRight size={15} />}
          <strong>Demo personas — synthetic, not part of your fleet</strong>
          <Pill tone="warn">{synthetic.length} synthetic</Pill>
        </span>
        <span className="tiny faint">{open ? 'Hide' : 'Show'}</span>
      </button>
      {open ? (
        <div className="grid-3" style={{ marginTop: 12, marginBottom: 0 }}>
          {synthetic.map((agent) => (
            <AgentCard key={agent.did || agent.agent_id} agent={agent} onSelect={onSelect} />
          ))}
        </div>
      ) : null}
    </div>
  )
}

export function AgentRoster({
  agents = [],
  viewMode = 'cards',
  onSelect,
  emptyTitle = 'No agents in this scope',
  emptyDescription = 'Enroll a device or import an xb:FleetMembership snapshot to populate this roster.',
  unavailable = null,
}) {
  if (unavailable) {
    return (
      <div className="banner banner-err">
        <div>
          <strong>Fleet projection unavailable</strong>
          <div className="small">{unavailable}</div>
        </div>
      </div>
    )
  }
  const { real, synthetic } = splitRealAndSynthetic(agents)
  return (
    <div>
      {real.length === 0 ? (
        <EmptyState title={emptyTitle} description={emptyDescription} />
      ) : viewMode === 'table' ? (
        <AgentTable agents={real} onSelect={onSelect} />
      ) : (
        <div className="grid-3" style={{ marginBottom: 0 }}>
          {real.map((agent) => (
            <AgentCard key={agent.did || agent.agent_id} agent={agent} onSelect={onSelect} />
          ))}
        </div>
      )}
      <SyntheticSection synthetic={synthetic} onSelect={onSelect} />
    </div>
  )
}

export function SubjectInspectorDrawer({
  agent,
  onClose,
  fetchOracleAgent,
  fetchCortexMemories,
  localActions = false,
  onQuarantine,
  onReleaseQuarantine,
  onSetEgress,
  isCloud = false,
}) {
  const [oracleDetail, setOracleDetail] = useState(null)
  const [oracleLoading, setOracleLoading] = useState(false)
  const [memories, setMemories] = useState(null)
  const [busy, setBusy] = useState(false)
  const [actionMsg, setActionMsg] = useState('')

  const did = agent?.did || agent?.agent_id || ''

  useEffect(() => {
    if (!agent || !did) return
    let cancelled = false
    setOracleDetail(null)
    setMemories(null)
    setActionMsg('')
    if (fetchOracleAgent) {
      setOracleLoading(true)
      fetchOracleAgent(did)
        .then((res) => { if (!cancelled) setOracleDetail(res) })
        .catch((err) => {
          if (!cancelled) {
            setOracleDetail({ ok: false, state: 'offline', detail: err?.message || 'Oracle unavailable' })
          }
        })
        .finally(() => { if (!cancelled) setOracleLoading(false) })
    }
    if (fetchCortexMemories && isCloud && Array.isArray(agent.devices) && agent.devices[0]?.device_id) {
      fetchCortexMemories(agent.devices[0].device_id, did)
        .then((res) => { if (!cancelled) setMemories(res) })
        .catch(() => { if (!cancelled) setMemories({ memories: [], unavailable: true }) })
    }
    return () => { cancelled = true }
  }, [agent, did, fetchOracleAgent, fetchCortexMemories, isCloud])

  useEffect(() => {
    if (!agent) return undefined
    const onKey = (e) => { if (e.key === 'Escape') onClose() }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [agent, onClose])

  if (!agent) return null

  const conflict = hasIdentityConflict(agent)
  const aisData = oracleDetail?.ais
  const zone = aisData?.closed_loop_reward?.control_zone
  const coverage = oracleDetail?.anchoring_coverage
  const isQuarantined = normalizeLiveness(agent.liveness_state).id === 'LivenessQuarantined'

  const runAction = async (fn, label) => {
    setBusy(true)
    setActionMsg('')
    try {
      await fn()
      setActionMsg(`${label} succeeded`)
    } catch (err) {
      setActionMsg(`Error: ${err?.message || label + ' failed'}`)
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="drawer-overlay" onClick={onClose} role="presentation">
      <aside
        className="drawer-panel"
        role="dialog"
        aria-modal="true"
        aria-label={`Subject Inspector: ${agentPrimaryName(agent)}`}
        onClick={(e) => e.stopPropagation()}
      >
        <div className="drawer-head">
          <div style={{ minWidth: 0 }}>
            <div className="row-inline" style={{ gap: 8 }}>
              <Shield size={16} style={{ color: 'var(--accent)' }} />
              <h2 style={{ margin: 0, fontSize: 16, fontWeight: 650 }}>
                {agentPrimaryName(agent)}
              </h2>
              {agent.synthetic ? <Pill tone="warn">synthetic</Pill> : null}
            </div>
            <div className="small muted mono" style={{ marginTop: 4 }}>
              {agent.handle ? `@${agent.handle} (display identity — not authorization)` : 'no XNS handle claimed'}
            </div>
          </div>
          <button type="button" className="btn-quiet" onClick={onClose} aria-label="Close inspector">
            <X size={16} />
          </button>
        </div>

        <div className="drawer-body">
          {conflict ? (
            <div className="banner banner-err" style={{ marginBottom: 0 }}>
              <span className="row-inline">
                <ShieldAlert size={15} />
                <strong>IDENTITY CONFLICT:</strong> One DID claims multiple hosts. `xb:runsOn` is functional — inspect bindings.
              </span>
            </div>
          ) : null}

          <section className="panel" style={{ marginBottom: 0 }}>
            <div className="panel-head">
              <h3>1. Subject & Active Identity</h3>
              <Pill tone="accent">v0.7.0</Pill>
            </div>
            <div className="stack">
              <div>
                <div className="kv-k" style={{ marginBottom: 4 }}>Canonical DID (xb:currentDid)</div>
                <DidChip value={did} explicitClass={agent.did_class} full />
              </div>
              <div className="kv-grid">
                <div className="kv">
                  <div className="kv-k">Controller</div>
                  <div className="kv-v mono tiny">{agent.controller || 'not reported'}</div>
                </div>
                <div className="kv">
                  <div className="kv-k">Wallet Address</div>
                  <div className="kv-v mono tiny">{agent.wallet_address || 'not reported'}</div>
                </div>
                <div className="kv">
                  <div className="kv-k">Harness (descriptive)</div>
                  <div className="kv-v">{formatHarness(agent.harness)}</div>
                </div>
                <div className="kv">
                  <div className="kv-k">Role (descriptive)</div>
                  <div className="kv-v">{formatRole(agent.agent_role)}</div>
                </div>
              </div>
            </div>
          </section>

          <section className="panel" style={{ marginBottom: 0 }}>
            <div className="panel-head">
              <h3>2. ERC-8004 Passport Credentials</h3>
              <span className="tiny faint">Credentials bound to subject — not the identity</span>
            </div>
            <Erc8004CredentialList agent={agent} />
          </section>

          <section className="panel" style={{ marginBottom: 0 }}>
            <div className="panel-head">
              <h3>3. Fleet Membership & Placement (xb:runsOn)</h3>
            </div>
            <div className="row-inline" style={{ marginBottom: 10 }}>
              <DeploymentScopeBadge value={agent.deployment_scope} />
              <LivenessBadge value={agent.liveness_state} />
              <RegistrationBadge value={agent.registration_status || agent.membership_state} oracleRegistered={agent.oracle_registered} />
            </div>
            <div className="kv-grid">
              <div className="kv">
                <div className="kv-k">Host(s)</div>
                <div className="kv-v">{agentHostSummary(agent)}</div>
              </div>
              <div className="kv">
                <div className="kv-k">Instance Label</div>
                <div className="kv-v">{agent.instance_label || 'not reported'}</div>
              </div>
              <div className="kv">
                <div className="kv-k">Asserted By</div>
                <div className="kv-v mono tiny">{agent.asserted_by || 'not reported'}</div>
              </div>
              <div className="kv">
                <div className="kv-k">Observed On</div>
                <div className="kv-v mono tiny">
                  {Array.isArray(agent.observed_on) && agent.observed_on.length > 0
                    ? agent.observed_on.join(', ')
                    : 'not reported'}
                </div>
              </div>
              <div className="kv">
                <div className="kv-k">Memory Scope</div>
                <div className="kv-v mono tiny">{agent.memory_scope || 'not reported'}</div>
              </div>
              <div className="kv">
                <div className="kv-k">Last Seen</div>
                <div className="kv-v">{formatTimeAgo(agent.last_seen_at)}</div>
              </div>
            </div>
            {agent.reasoning_scope ? (
              <div className="panel-inset" style={{ marginTop: 10 }}>
                <div className="kv-k">SharedCloud Reasoning Scope</div>
                <div className="tiny muted mono" style={{ marginTop: 4 }}>
                  tenants: {(agent.reasoning_scope.tenants || []).join(', ') || 'none'} · surfaces: {(agent.reasoning_scope.surfaces || []).join(', ') || 'none'}
                </div>
              </div>
            ) : null}
          </section>

          <section className="panel" style={{ marginBottom: 0 }}>
            <div className="panel-head">
              <h3>4. Live Render Integrity Core</h3>
              <div className="row-inline">
                <UpstreamStatusPill
                  label="Oracle"
                  state={oracleLoading ? 'unknown' : (oracleDetail?.state || 'unknown')}
                />
                {fetchOracleAgent ? (
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => {
                      setOracleLoading(true)
                      fetchOracleAgent(did, { refresh: true })
                        .then(setOracleDetail)
                        .finally(() => setOracleLoading(false))
                    }}
                    disabled={oracleLoading}
                  >
                    <RefreshCw size={12} /> Refresh
                  </button>
                ) : null}
              </div>
            </div>

            {oracleLoading ? (
              <div className="small muted">Querying Integrity Oracle (Render)…</div>
            ) : oracleDetail && !oracleDetail.ok && !aisData ? (
              <div className="panel-inset small muted">
                {oracleDetail.detail || 'Oracle record unavailable for this subject.'}
              </div>
            ) : (
              <div className="stack">
                <div className="row-inline" style={{ justifyContent: 'space-between' }}>
                  <div>
                    <div className="kv-k">Autonomous Integrity Score (AIS)</div>
                    <div className="mono" style={{ fontSize: 22, fontWeight: 650 }}>
                      {aisData?.ais !== undefined && aisData?.ais !== null ? Math.round(Number(aisData.ais)) : '—'}
                      <span className="faint small"> / 1000</span>
                    </div>
                  </div>
                  <ControlZoneBadge zone={zone} />
                </div>
                <div className="tiny faint">
                  AIS is evidence, not permission. `Escalate` (human hand-off) is permitted in every control zone.
                </div>
                {aisData?.components ? (
                  <div className="kv-grid">
                    {['entropy', 'grounding', 'sacrifice', 'compliance'].map((axis) => (
                      <div key={axis} className="kv">
                        <div className="kv-k">{axis}</div>
                        <div className="kv-v mono">
                          {aisData.components[axis] !== undefined && aisData.components[axis] !== null
                            ? Number(aisData.components[axis]).toFixed(3)
                            : '—'}
                        </div>
                      </div>
                    ))}
                  </div>
                ) : null}
                {coverage ? (
                  <div className="kv-grid">
                    <div className="kv">
                      <div className="kv-k">Anchoring Coverage</div>
                      <div className="kv-v mono">
                        {coverage.coverage_ratio !== undefined && coverage.coverage_ratio !== null
                          ? `${(Number(coverage.coverage_ratio) * 100).toFixed(1)}%`
                          : 'not observed'}
                      </div>
                    </div>
                    <div className="kv">
                      <div className="kv-k">Anchored / Observed</div>
                      <div className="kv-v mono">
                        {coverage.executions_anchored ?? 0} / {coverage.executions_observed ?? 0}
                      </div>
                    </div>
                  </div>
                ) : null}
              </div>
            )}
          </section>

          {memories ? (
            <section className="panel" style={{ marginBottom: 0 }}>
              <div className="panel-head">
                <h3>5. Cortex Memory Records</h3>
                <span className="tiny faint">{(memories.memories || []).length} loaded</span>
              </div>
              {memories.unavailable ? (
                <div className="small muted">Cortex memory proxy unavailable for this agent.</div>
              ) : (memories.memories || []).length === 0 ? (
                <div className="small muted">No memory records returned.</div>
              ) : (
                <div className="stack">
                  {memories.memories.slice(0, 5).map((m, idx) => (
                    <div key={m.id || idx} className="panel-inset small">
                      <div className="mono tiny faint">{m.epistemic_class || m.memory_type || 'record'} · {m.created_at || ''}</div>
                      <div style={{ marginTop: 4 }}>{m.content || m.text || JSON.stringify(m)}</div>
                    </div>
                  ))}
                </div>
              )}
            </section>
          ) : null}

          {localActions && (onQuarantine || onReleaseQuarantine || onSetEgress) ? (
            <section className="panel" style={{ marginBottom: 0 }}>
              <div className="panel-head">
                <h3>Local Endpoint Controls</h3>
                <Pill tone="accent">Loopback</Pill>
              </div>
              <div className="row-inline">
                {isQuarantined && onReleaseQuarantine ? (
                  <button
                    type="button"
                    className="btn btn-primary"
                    disabled={busy}
                    onClick={() => runAction(() => onReleaseQuarantine(did), 'Release quarantine')}
                  >
                    Release Quarantine
                  </button>
                ) : onQuarantine ? (
                  <button
                    type="button"
                    className="btn btn-danger"
                    disabled={busy}
                    onClick={() => runAction(() => onQuarantine(did), 'Quarantine agent')}
                  >
                    Quarantine Agent
                  </button>
                ) : null}
                {onSetEgress ? (
                  <select
                    aria-label="Egress profile"
                    defaultValue={agent.egress_profile || 'restricted'}
                    disabled={busy}
                    onChange={(e) => runAction(() => onSetEgress(did, e.target.value), 'Update egress profile')}
                  >
                    <option value="restricted">Egress: Restricted</option>
                    <option value="loopback_only">Egress: Loopback Only</option>
                    <option value="allowlisted">Egress: Allowlisted</option>
                    <option value="deny_all">Egress: Deny All</option>
                  </select>
                ) : null}
              </div>
              {actionMsg ? <div className="small muted" style={{ marginTop: 8 }}>{actionMsg}</div> : null}
            </section>
          ) : null}

          {oracleDetail?.agent?.onchain ? (
            <a
              className="btn"
              href={`https://sepolia.basescan.org/address/${oracleDetail.agent.onchain.agent_registry || ''}`}
              target="_blank"
              rel="noreferrer"
            >
              Inspect On-Chain Registry <ExternalLink size={13} />
            </a>
          ) : null}
        </div>
      </aside>
    </div>
  )
}
