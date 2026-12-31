import { useMemo, useState } from 'react'
import { LayoutGrid, List, RefreshCw, ShieldAlert, ShieldCheck, Unplug } from 'lucide-react'
import {
  AgentRoster,
  KpiCard,
  Pill,
  UpstreamStatusPill,
} from '../components/v07/OntologyPrimitives'
import {
  allErc8004Credentials,
  classifyDid,
  formatTimeAgo,
  hasIdentityConflict,
  normalizeBindingState,
  normalizeLiveness,
  splitRealAndSynthetic,
} from '../ontology/v07'

export function OverviewView({
  mode,
  fleet,
  fleetError,
  summary,
  coreStatus,
  localData,
  localActions,
  cortexOutbox,
  hermesStatus,
  exporterStatus,
  opaPolicies,
  telemetryHistory = [],
  onSelectAgent,
  onNavigate,
  onRefresh,
  onSetProtectionMode,
  onSetAirGap,
  onSetKillSwitch,
}) {
  const [rosterView, setRosterView] = useState('cards')
  const [busy, setBusy] = useState(false)

  const { real } = useMemo(() => splitRealAndSynthetic(fleet), [fleet])

  const metrics = useMemo(() => {
    const subjectIds = real.filter((a) => classifyDid(a.did || a.agent_id, a.did_class).id === 'SubjectId').length
    const legacyIds = real.filter((a) => classifyDid(a.did || a.agent_id, a.did_class).id === 'LegacyKeyId').length
    const ercVerified = real.filter((a) =>
      allErc8004Credentials(a).some((c) => normalizeBindingState(c.binding_state || c.binding_status).id === 'BindingVerified')
    ).length
    const activeCount = real.filter((a) =>
      ['LivenessActive', 'LivenessEnforcing'].includes(normalizeLiveness(a.liveness_state).id)
    ).length
    const conflicts = real.filter(hasIdentityConflict).length
    return { subjectIds, legacyIds, ercVerified, activeCount, conflicts }
  }, [real])

  const decisions = summary?.latest_decisions || []
  const decisionsByAction = summary?.decisions_by_action || {}
  const eventClasses = summary?.event_class_counts || {}
  const totalDecisions = Object.values(decisionsByAction).reduce((a, b) => a + Number(b || 0), 0)
  const oracle = coreStatus?.oracle
  const bcc = coreStatus?.bcc
  const frozenCount = localData?.frozen?.length ?? 0
  const hitlCount = localData?.hitl_pending?.length ?? 0
  const isAirGapped = Boolean(localData?.status?.air_gapped || localData?.kill_switches?.air_gap)
  const protectionMode = localData?.protection?.mode || localData?.status?.enforcement_mode || 'unknown'
  const expRow = exporterStatus?.exporter_status?.[0] || summary?.exporter_status?.[0]
  const expState = expRow?.status || {}
  const outbox = cortexOutbox?.outbox || null
  const hermes = hermesStatus?.hermes || null
  const activityBuckets = Array.isArray(localData?.activitySeries?.buckets) ? localData.activitySeries.buckets : []
  const maxBucket = activityBuckets.reduce((m, b) => Math.max(m, Number(b.total ?? b.count ?? b.events ?? ((b.allowed || 0) + (b.blocked || 0) + (b.escalated || 0)))), 1)
  const coreTag = (svc) => (svc?.source_target === 'local_fallback' ? `Local Live (Render ${svc.primary_state || 'down'})` : 'Render')

  const runLocalAction = async (fn) => {
    setBusy(true)
    try {
      await fn()
      await onRefresh()
    } finally {
      setBusy(false)
    }
  }

  return (
    <div>
      {/* Compact Live Render Integrity Core Strip */}
      <div className="panel" style={{ padding: '12px 16px' }}>
        <div className="row-inline" style={{ justifyContent: 'space-between', gap: 12 }}>
          <div className="row-inline" style={{ gap: 10 }}>
            <strong className="small">Integrity Core</strong>
            <UpstreamStatusPill
              label="Oracle"
              state={oracle?.state || 'unknown'}
              latencyMs={oracle?.latency_ms}
              title={`${coreTag(oracle)} · ${oracle?.detail || oracle?.url || 'https://integrity-oracle-7klo.onrender.com'}`}
            />
            <UpstreamStatusPill
              label="BCC"
              state={bcc?.state || 'unknown'}
              latencyMs={bcc?.latency_ms}
              title={`${coreTag(bcc)} · ${bcc?.detail || bcc?.url || 'https://bcc-middleware-nb45.onrender.com'}`}
            />
            {bcc?.source_target === 'local_fallback' ? (
              <Pill tone="warn">BCC local fallback (Render {bcc.primary_state || 'down'})</Pill>
            ) : null}
            {oracle?.directory?.block_number ? (
              <span className="tiny mono muted">
                Base Sepolia block #{oracle.directory.block_number.toLocaleString()}
              </span>
            ) : null}
            {bcc?.health?.mode ? (
              <Pill tone={bcc.health.mode === 'enforce' ? 'ok' : 'warn'}>
                BCC mode: {bcc.health.mode}
              </Pill>
            ) : null}
          </div>
          <div className="row-inline" style={{ gap: 8 }}>
            <button type="button" className="btn btn-sm" onClick={() => onNavigate('integrity')}>
              Inspect Core &amp; Evidence
            </button>
            <button type="button" className="btn btn-sm" onClick={() => onRefresh({ refreshCore: true })}>
              <RefreshCw size={12} /> Refresh
            </button>
          </div>
        </div>
        {(oracle?.detail && !oracle?.ok) || (bcc?.detail && !bcc?.ok) ? (
          <div className="tiny muted" style={{ marginTop: 8 }}>
            {!oracle?.ok && oracle?.detail ? <div>Oracle: {oracle.detail}</div> : null}
            {!bcc?.ok && bcc?.detail ? <div>BCC: {bcc.detail}</div> : null}
          </div>
        ) : null}
      </div>

      {/* KPI Summary Row */}
      <div className="kpi-grid">
        <KpiCard
          label="Real Subjects"
          value={real.length}
          sub={`${metrics.subjectIds} SubjectId · ${metrics.legacyIds} LegacyKeyId`}
          tone="accent"
        />
        <KpiCard
          label="Observed Active / Enforcing"
          value={metrics.activeCount}
          sub={real.length > 0 ? `of ${real.length} (absent = unknown)` : 'No subjects loaded'}
          tone={metrics.activeCount > 0 ? 'ok' : ''}
        />
        <KpiCard
          label="ERC-8004 Verified"
          value={metrics.ercVerified}
          sub={metrics.conflicts > 0 ? `${metrics.conflicts} identity conflict(s)` : 'No host conflicts'}
          tone={metrics.conflicts > 0 ? 'err' : metrics.ercVerified > 0 ? 'ok' : ''}
        />
        {mode === 'local' ? (
          <KpiCard
            label="Frozen / HITL Pending"
            value={`${frozenCount} / ${hitlCount}`}
            sub={`Protection mode: ${protectionMode}`}
            tone={frozenCount + hitlCount > 0 ? 'warn' : ''}
          />
        ) : (
          <KpiCard
            label="Policy Decisions"
            value={totalDecisions}
            sub={`${summary?.device_count ?? 0} enrolled device(s)`}
          />
        )}
      </div>

      {/* Local Break-Glass Strip */}
      {mode === 'local' && localActions ? (
        <div className="panel" style={{ padding: '12px 16px' }}>
          <div className="row-inline" style={{ justifyContent: 'space-between', gap: 12 }}>
            <div className="row-inline" style={{ gap: 10 }}>
              {isAirGapped ? <Unplug size={15} style={{ color: 'var(--err)' }} /> : <ShieldCheck size={15} style={{ color: 'var(--ok)' }} />}
              <strong className="small">This Device Protection</strong>
              <Pill tone={isAirGapped ? 'err' : 'ok'}>{isAirGapped ? 'AIR-GAPPED' : protectionMode}</Pill>
            </div>
            <div className="row-inline" style={{ gap: 8 }}>
              <select
                aria-label="Protection mode"
                value={protectionMode === 'unknown' ? 'enforce' : protectionMode}
                disabled={busy}
                onChange={(e) => runLocalAction(() => onSetProtectionMode(e.target.value))}
              >
                <option value="enforce">Mode: Enforce</option>
                <option value="audit">Mode: Audit (shadow)</option>
                <option value="monitor">Mode: Monitor</option>
              </select>
              <button
                type="button"
                className={`btn btn-sm ${isAirGapped ? 'btn-primary' : 'btn-danger'}`}
                disabled={busy}
                onClick={() => runLocalAction(() => onSetAirGap(!isAirGapped))}
              >
                {isAirGapped ? 'Disable Air-Gap' : 'Air-Gap Device'}
              </button>
              <button
                type="button"
                className="btn btn-sm"
                disabled={busy}
                onClick={() => runLocalAction(() => onSetKillSwitch({ tier3_enabled: !localData?.kill_switches?.tier3_disabled }))}
              >
                {localData?.kill_switches?.tier3_disabled ? 'Resume Tier 3' : 'Pause Tier 3'}
              </button>
            </div>
          </div>
        </div>
      ) : null}

      {/* PRIMARY HERO: Above-the-Fold Account / Local Agent Fleet */}
      <section className="panel">
        <div className="panel-head">
          <div>
            <h3>Agent Fleet &amp; Subjects</h3>
            <p>
              Canonical <span className="mono">xb:FleetMembership</span> projection (Ontology v0.7.0) — click any agent to inspect DID class, ERC-8004 passport credentials, placement, and live Render AIS.
            </p>
          </div>
          <div className="row-inline">
            <Pill tone="accent">ONTOLOGY v0.7.0</Pill>
            <button
              type="button"
              className={`btn btn-sm ${rosterView === 'cards' ? 'btn-primary' : ''}`}
              onClick={() => setRosterView('cards')}
              aria-pressed={rosterView === 'cards'}
            >
              <LayoutGrid size={12} /> Cards
            </button>
            <button
              type="button"
              className={`btn btn-sm ${rosterView === 'table' ? 'btn-primary' : ''}`}
              onClick={() => setRosterView('table')}
              aria-pressed={rosterView === 'table'}
            >
              <List size={12} /> Table
            </button>
            <button type="button" className="btn btn-sm" onClick={() => onNavigate('agents')}>
              Open Full Roster
            </button>
          </div>
        </div>

        <AgentRoster
          agents={fleet}
          viewMode={rosterView}
          onSelect={onSelectAgent}
          unavailable={fleetError}
          emptyTitle={mode === 'local' ? 'No agents detected on this device' : 'No agents associated with this tenant'}
          emptyDescription={
            mode === 'local'
              ? 'Ensure the local Shield daemon is running and agents are registered with this host.'
              : 'Enroll a device or configure SHIELD_FLEET_SNAPSHOT_FILE on the control plane to project your tenant fleet.'
          }
        />
      </section>

      {/* Live Telemetry & Sensor Pipeline Row */}
      {mode !== 'local' ? (
        <section className="panel">
          <div className="panel-head">
            <div>
              <h3>Live eBPF Sensor, OPA &amp; Cortex Outbox Pipeline</h3>
              <p className="tiny muted">Real-time control-plane counters from enrolled endpoints and durable outbox workers.</p>
            </div>
            <div className="row-inline" style={{ gap: 6 }}>
              <Pill tone={expState?.sensors?.attached ? 'ok' : 'muted'}>
                {expState?.sensors?.attached ? `eBPF: ${expState.sensors.attach_mode || 'attached'}` : 'No active sensor'}
              </Pill>
              {opaPolicies?.daemon_status ? (
                <Pill tone={opaPolicies.daemon_status === 'healthy' ? 'ok' : 'warn'}>
                  OPA v{opaPolicies.opa_version || '?'} · {opaPolicies.loaded_policy_count ?? 0} policies
                </Pill>
              ) : null}
            </div>
          </div>
          <div className="kv-grid">
            <div className="kv">
              <div className="kv-k">Decisions Recorded</div>
              <div className="kv-v mono">{totalDecisions.toLocaleString()}</div>
            </div>
            <div className="kv">
              <div className="kv-k">Event Classes</div>
              <div className="kv-v mono tiny">{Object.entries(eventClasses).map(([k, v]) => `${k}: ${Number(v).toLocaleString()}`).join(', ') || '—'}</div>
            </div>
            <div className="kv">
              <div className="kv-k">Exporter Queue / Failures</div>
              <div className="kv-v mono">
                {expState?.exporter ? `${(expState.exporter.queue_depth ?? 0).toLocaleString()} / ${expState.exporter.export_failures ?? 0}` : '—'}
              </div>
            </div>
            <div className="kv">
              <div className="kv-k">Cortex Outbox Delivered</div>
              <div className="kv-v mono">{outbox?.delivered_total != null ? outbox.delivered_total.toLocaleString() : '—'}</div>
            </div>
            <div className="kv">
              <div className="kv-k">Outbox Drops / Dead-Letter</div>
              <div className="kv-v mono" style={{ color: (outbox?.dead_letter ?? 0) > 0 ? 'var(--warn)' : undefined }}>
                {outbox ? `${(outbox.capacity_dropped_total ?? 0).toLocaleString()} / ${(outbox.dead_letter ?? 0).toLocaleString()}` : '—'}
              </div>
            </div>
            <div className="kv">
              <div className="kv-k">Hermes Analyst</div>
              <div className="kv-v">{hermes ? String(hermes.health || (hermes.healthy ? 'healthy' : 'degraded')) : '—'}</div>
            </div>
          </div>
          {expState?.responders?.capabilities ? (
            <div className="row-inline" style={{ gap: 6, marginTop: 10, flexWrap: 'wrap' }}>
              <span className="tiny faint mono">Responders:</span>
              {Object.entries(expState.responders.capabilities).map(([name, enabled]) => {
                const isReady = Boolean(expState.responders?.readiness?.ready?.[name])
                return (
                  <Pill key={name} tone={isReady ? 'ok' : enabled ? 'warn' : 'muted'}>
                    {name}: {isReady ? 'ready' : enabled ? 'cap-only' : 'gated'}
                  </Pill>
                )
              })}
            </div>
          ) : null}
          {telemetryHistory.length >= 2 ? (() => {
            const nums = telemetryHistory.map((p) => Number(p.decisions || 0))
            const min = Math.min(...nums)
            const max = Math.max(...nums)
            const span = max - min || 1
            const pts = nums.map((v, i) => `${((i / (nums.length - 1)) * 320).toFixed(1)},${(42 - ((v - min) / span) * 34).toFixed(1)}`).join(' ')
            const delta = nums[nums.length - 1] - nums[0]
            return (
              <div style={{ marginTop: 12, background: 'var(--bg-inset)', border: '1px solid var(--border)', borderRadius: 4, padding: '6px 8px' }}>
                <div className="row-inline" style={{ justifyContent: 'space-between', marginBottom: 4 }}>
                  <span className="tiny faint">Live Decisions Stream ({nums.length} samples · 10s cadence)</span>
                  <span className="mono tiny" style={{ color: delta > 0 ? 'var(--ok)' : 'var(--text-dim)' }}>{delta >= 0 ? `+${delta.toLocaleString()}` : delta.toLocaleString()} Δ</span>
                </div>
                <svg viewBox="0 0 320 46" width="100%" height="46" role="img" aria-label="Live Shield decisions sparkline" style={{ display: 'block' }}>
                  <polyline fill="none" stroke="var(--accent)" strokeWidth="2" strokeLinejoin="round" points={pts} />
                </svg>
              </div>
            )
          })() : null}
        </section>
      ) : null}

      {/* Secondary Row: Recent Decisions (cloud) OR Local Host Resources & Activity Series (local) */}
      <div className="grid-2">
        <section className="panel" style={{ marginBottom: 0 }}>
          <div className="panel-head">
            <h3>{mode === 'local' ? 'Host Resources & Live Activity' : 'Recent Policy Decisions'}</h3>
            <button type="button" className="btn btn-sm" onClick={() => onNavigate('response')}>
              View Response
            </button>
          </div>
          {mode === 'local' ? (
            <div className="stack">
              {(() => {
                const res = localData?.resources?.current || localData?.resources || {}
                const cpu = res.cpu_pct ?? res.cpu_percent
                const ram = res.ram_pct ?? res.memory_percent
                return (
                  <div className="kv-grid">
                    <div className="kv">
                      <div className="kv-k">CPU Load</div>
                      <div className="kv-v mono">
                        {cpu !== undefined ? `${Number(cpu).toFixed(1)}%` : 'not reported'}
                        {res.cpu_cores ? <span className="tiny faint"> ({res.cpu_cores}c · L1 {res.load_1m ?? '—'})</span> : null}
                      </div>
                    </div>
                    <div className="kv">
                      <div className="kv-k">Memory Usage</div>
                      <div className="kv-v mono">
                        {ram !== undefined ? `${Number(ram).toFixed(1)}%` : 'not reported'}
                        {res.ram_used_gb !== undefined ? <span className="tiny faint"> ({res.ram_used_gb}/{res.ram_total_gb} GB)</span> : null}
                      </div>
                    </div>
                    <div className="kv">
                      <div className="kv-k">Listening / Exposed Ports</div>
                      <div className="kv-v mono">{localData?.ports?.listening_count ?? 0} / {localData?.ports?.exposed_count ?? 0}</div>
                    </div>
                    <div className="kv">
                      <div className="kv-k">TCP / Thermal</div>
                      <div className="kv-v mono">
                        {res.tcp_established !== undefined ? `${res.tcp_established} est.` : '—'}
                        {res.cpu_temp_c !== undefined ? ` · ${res.cpu_temp_c}°C` : ''}
                      </div>
                    </div>
                  </div>
                )
              })()}
              {Array.isArray(localData?.resources?.buckets) && localData.resources.buckets.length >= 2 ? (() => {
                const rb = localData.resources.buckets
                const cpuPts = rb.map((b, i) => `${((i / (rb.length - 1)) * 320).toFixed(1)},${(44 - Math.min(100, Math.max(0, Number(b.cpu_pct ?? 0))) * 0.38).toFixed(1)}`).join(' ')
                const ramPts = rb.map((b, i) => `${((i / (rb.length - 1)) * 320).toFixed(1)},${(44 - Math.min(100, Math.max(0, Number(b.ram_pct ?? 0))) * 0.38).toFixed(1)}`).join(' ')
                return (
                  <div style={{ background: 'var(--bg-inset)', border: '1px solid var(--border)', borderRadius: 4, padding: '6px 8px' }}>
                    <div className="row-inline" style={{ justifyContent: 'space-between', marginBottom: 4 }}>
                      <span className="tiny faint">Host CPU (blue) &amp; RAM (green) · {rb.length} samples</span>
                      <span className="mono tiny muted">0–100%</span>
                    </div>
                    <svg viewBox="0 0 320 48" width="100%" height="48" role="img" aria-label="Local host CPU and RAM sparkline" style={{ display: 'block' }}>
                      <polyline fill="none" stroke="var(--accent)" strokeWidth="2" strokeLinejoin="round" points={cpuPts} />
                      <polyline fill="none" stroke="var(--ok)" strokeWidth="2" strokeLinejoin="round" points={ramPts} />
                    </svg>
                  </div>
                )
              })() : null}
              {activityBuckets.length > 0 ? (
                <div>
                  <div className="kv-k" style={{ marginBottom: 6 }}>Activity Series ({activityBuckets.length} buckets)</div>
                  <svg viewBox="0 0 320 56" width="100%" height="56" role="img" aria-label="Local host live activity series" style={{ display: 'block', background: 'var(--bg-inset)', borderRadius: 4, border: '1px solid var(--border)' }}>
                    {activityBuckets.map((b, i) => {
                      const val = Number(b.total ?? b.count ?? b.events ?? ((b.allowed || 0) + (b.blocked || 0) + (b.escalated || 0)))
                      const w = Math.max(2, (320 / activityBuckets.length) - 2)
                      const h = Math.max(2, Math.round((val / maxBucket) * 44))
                      const x = i * (320 / activityBuckets.length) + 1
                      return <rect key={b.ts || b.bucket || i} x={x} y={52 - h} width={w} height={h} fill={b.blocked > 0 ? 'var(--err)' : 'var(--accent)'} rx="1" />
                    })}
                  </svg>
                </div>
              ) : null}
            </div>
          ) : decisions.length === 0 ? (
            <div className="small muted">No recent policy decisions recorded for this tenant.</div>
          ) : (
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Action</th>
                    <th>Rule</th>
                    <th>Device</th>
                    <th>When</th>
                  </tr>
                </thead>
                <tbody>
                  {decisions.slice(0, 8).map((row, i) => {
                    const d = row.decision || row
                    const act = d.decision?.action || d.action || 'observe'
                    const tone = act === 'contain' || act === 'deny' ? 'err' : act === 'escalate' ? 'warn' : 'ok'
                    return (
                      <tr key={d.invocation_id || d.event_ref?.event_id || i}>
                        <td><Pill tone={tone}>{act}</Pill></td>
                        <td className="mono tiny">{d.rule?.name || d.rule?.rule_id || d.class || '—'}</td>
                        <td className="mono tiny">{d.device_id || '—'}</td>
                        <td className="tiny muted">{formatTimeAgo(row.received_at || d.time)}</td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            </div>
          )}
        </section>

        <section className="panel" style={{ marginBottom: 0 }}>
          <div className="panel-head">
            <h3>Unregistered Agents &amp; Signals</h3>
            {metrics.conflicts > 0 ? <Pill tone="err"><ShieldAlert size={11} /> {metrics.conflicts} conflict</Pill> : <Pill tone="ok">Clean</Pill>}
          </div>
          {Array.isArray(oracle?.unregistered_agents) && oracle.unregistered_agents.length > 0 ? (
            <div className="stack">
              {oracle.unregistered_agents.slice(0, 6).map((u, idx) => (
                <div key={u.agent_id || idx} className="panel-inset row-inline" style={{ justifyContent: 'space-between' }}>
                  <span className="mono tiny">{u.agent_id}</span>
                  <span className="tiny muted">{u.source || 'oracle'}</span>
                </div>
              ))}
            </div>
          ) : (
            <div className="small muted">
              {oracle?.ok
                ? 'No unregistered agents reported by the Integrity Oracle.'
                : `Unregistered agent feed unavailable (${oracle?.detail || 'Oracle not reachable'}).`}
            </div>
          )}
        </section>
      </div>
    </div>
  )
}
