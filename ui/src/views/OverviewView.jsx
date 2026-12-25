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
  const totalDecisions = Object.values(decisionsByAction).reduce((a, b) => a + Number(b || 0), 0)
  const oracle = coreStatus?.oracle
  const bcc = coreStatus?.bcc
  const frozenCount = localData?.frozen?.length ?? 0
  const hitlCount = localData?.hitl_pending?.length ?? 0
  const isAirGapped = Boolean(localData?.status?.air_gapped || localData?.kill_switches?.air_gap)
  const protectionMode = localData?.protection?.mode || localData?.status?.enforcement_mode || 'unknown'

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
            <strong className="small">Integrity Core (Render)</strong>
            <UpstreamStatusPill
              label="Oracle"
              state={oracle?.state || 'unknown'}
              latencyMs={oracle?.latency_ms}
              title={oracle?.detail || oracle?.url || 'https://integrity-oracle.onrender.com'}
            />
            <UpstreamStatusPill
              label="BCC"
              state={bcc?.state || 'unknown'}
              latencyMs={bcc?.latency_ms}
              title={bcc?.detail || bcc?.url || 'https://bcc-middleware.onrender.com'}
            />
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

      {/* Secondary Row: Recent Decisions (cloud) OR Local Host Resources (local) */}
      <div className="grid-2">
        <section className="panel" style={{ marginBottom: 0 }}>
          <div className="panel-head">
            <h3>{mode === 'local' ? 'Host Resources & Posture' : 'Recent Policy Decisions'}</h3>
            <button type="button" className="btn btn-sm" onClick={() => onNavigate('response')}>
              View Response
            </button>
          </div>
          {mode === 'local' ? (
            <div className="kv-grid">
              <div className="kv">
                <div className="kv-k">CPU Load</div>
                <div className="kv-v mono">
                  {localData?.resources?.cpu_percent !== undefined
                    ? `${Number(localData.resources.cpu_percent).toFixed(1)}%`
                    : 'not reported'}
                </div>
              </div>
              <div className="kv">
                <div className="kv-k">Memory Usage</div>
                <div className="kv-v mono">
                  {localData?.resources?.memory_percent !== undefined
                    ? `${Number(localData.resources.memory_percent).toFixed(1)}%`
                    : 'not reported'}
                </div>
              </div>
              <div className="kv">
                <div className="kv-k">Listening Ports</div>
                <div className="kv-v mono">{localData?.ports?.listening_count ?? 0}</div>
              </div>
              <div className="kv">
                <div className="kv-k">Posture Status</div>
                <div className="kv-v">{localData?.posture?.status || localData?.posture?.overall || 'not reported'}</div>
              </div>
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
