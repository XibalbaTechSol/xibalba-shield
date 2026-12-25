import { useState } from 'react'
import { Check, PauseCircle, Play, RefreshCw, ShieldAlert, X } from 'lucide-react'
import { EmptyState, KpiCard, Pill } from '../components/v07/OntologyPrimitives'
import { formatTimeAgo } from '../ontology/v07'

export function ResponseView({
  mode,
  localData,
  localActions,
  responseLedger,
  edrConnectors = [],
  enforcementOutcomes,
  exporterStatus,
  onRefresh,
  onResumeFrozen,
  onDecideHitl,
  onSetAirGap,
  onSetKillSwitch,
}) {
  const [busyId, setBusyId] = useState('')
  const [feedback, setFeedback] = useState('')

  const frozen = localData?.frozen || []
  const hitl = localData?.hitl_pending || []
  const malicious = localData?.malicious_tasks || []
  const ledgerRows = responseLedger?.entries || responseLedger?.ledger || responseLedger?.items || []
  const outcomeRows = enforcementOutcomes?.enforcement_outcomes || []
  const responders = exporterStatus?.exporter_status?.[0]?.status?.responders || null
  const isAirGapped = Boolean(localData?.status?.air_gapped || localData?.kill_switches?.air_gap)

  const run = async (id, fn, okText) => {
    setBusyId(id)
    setFeedback('')
    try {
      await fn()
      setFeedback(okText)
      await onRefresh()
    } catch (err) {
      setFeedback(`Error: ${err?.message || 'action failed'}`)
    } finally {
      setBusyId('')
    }
  }

  return (
    <div>
      <div className="view-head">
        <div>
          <h2>Response &amp; Containment</h2>
          <p>
            {mode === 'local'
              ? 'Loopback break-glass controls: frozen SIGSTOP processes, local HITL decisions, malicious tasks, and kill switches.'
              : 'Tenant EDR response ledger, intent approvals, and connected enforcement integrations.'}
          </p>
        </div>
        <div className="view-actions">
          <button type="button" className="btn btn-sm" onClick={onRefresh}>
            <RefreshCw size={12} /> Refresh
          </button>
        </div>
      </div>

      {feedback ? <div className="banner">{feedback}</div> : null}

      {mode === 'local' ? (
        <>
          <div className="kpi-grid">
            <KpiCard label="Frozen (SIGSTOP)" value={frozen.length} tone={frozen.length > 0 ? 'warn' : 'ok'} />
            <KpiCard label="HITL Pending" value={hitl.length} tone={hitl.length > 0 ? 'warn' : 'ok'} />
            <KpiCard label="Malicious Tasks" value={malicious.length} tone={malicious.length > 0 ? 'err' : 'ok'} />
            <KpiCard label="Air-Gap" value={isAirGapped ? 'ON' : 'OFF'} tone={isAirGapped ? 'err' : 'ok'} />
          </div>

          {localActions ? (
            <div className="panel">
              <div className="row-inline" style={{ justifyContent: 'space-between' }}>
                <span className="row-inline">
                  <ShieldAlert size={15} style={{ color: 'var(--warn)' }} />
                  <strong className="small">Break-Glass Kill Switches</strong>
                </span>
                <div className="row-inline">
                  <button
                    type="button"
                    className={`btn btn-sm ${isAirGapped ? 'btn-primary' : 'btn-danger'}`}
                    disabled={busyId === 'airgap'}
                    onClick={() => run('airgap', () => onSetAirGap(!isAirGapped), `Air-gap ${!isAirGapped ? 'enabled' : 'disabled'}`)}
                  >
                    {isAirGapped ? 'Disable Air-Gap' : 'Enable Air-Gap'}
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm"
                    disabled={busyId === 't3'}
                    onClick={() => run('t3', () => onSetKillSwitch({ tier3_disabled: !localData?.kill_switches?.tier3_disabled }), 'Tier-3 kill switch toggled')}
                  >
                    {localData?.kill_switches?.tier3_disabled ? 'Enable Tier 3' : 'Kill Tier 3'}
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm"
                    disabled={busyId === 'a2a'}
                    onClick={() => run('a2a', () => onSetKillSwitch({ remote_a2a_disabled: !localData?.kill_switches?.remote_a2a_disabled }), 'Remote A2A kill switch toggled')}
                  >
                    {localData?.kill_switches?.remote_a2a_disabled ? 'Enable Remote A2A' : 'Kill Remote A2A'}
                  </button>
                </div>
              </div>
            </div>
          ) : null}

          <div className="grid-2">
            <section className="panel" style={{ marginBottom: 0 }}>
              <div className="panel-head">
                <h3>Frozen Processes</h3>
                <Pill tone={frozen.length ? 'warn' : 'ok'}>{frozen.length}</Pill>
              </div>
              {frozen.length === 0 ? (
                <EmptyState title="No frozen processes" description="Processes stopped by local SIGSTOP containment appear here with break-glass resume." />
              ) : (
                <div className="stack">
                  {frozen.map((p) => (
                    <div key={p.pid} className="panel-inset row-inline" style={{ justifyContent: 'space-between' }}>
                      <div>
                        <div className="mono small" style={{ fontWeight: 600 }}>PID {p.pid} · {p.comm || p.name || 'process'}</div>
                        <div className="tiny muted">{p.reason || 'contained'}</div>
                      </div>
                      {localActions ? (
                        <button
                          type="button"
                          className="btn btn-sm btn-primary"
                          disabled={busyId === `pid:${p.pid}`}
                          onClick={() => run(`pid:${p.pid}`, () => onResumeFrozen(p.pid), `Resumed PID ${p.pid}`)}
                        >
                          <Play size={12} /> Resume
                        </button>
                      ) : null}
                    </div>
                  ))}
                </div>
              )}
            </section>

            <section className="panel" style={{ marginBottom: 0 }}>
              <div className="panel-head">
                <h3>Local HITL Approvals</h3>
                <Pill tone={hitl.length ? 'warn' : 'ok'}>{hitl.length}</Pill>
              </div>
              {hitl.length === 0 ? (
                <EmptyState title="No pending HITL requests" description="Escalated agent actions waiting for a human operator decision appear here." />
              ) : (
                <div className="stack">
                  {hitl.map((req) => {
                    const id = req.request_id || req.id
                    return (
                      <div key={id} className="panel-inset stack" style={{ gap: 6 }}>
                        <div className="row-inline" style={{ justifyContent: 'space-between' }}>
                          <span className="mono small" style={{ fontWeight: 600 }}>{req.action || req.title || id}</span>
                          <Pill tone="warn">escalate</Pill>
                        </div>
                        <div className="tiny muted">{req.reason || req.summary || 'Human review required'}</div>
                        {localActions ? (
                          <div className="row-inline">
                            <button
                              type="button"
                              className="btn btn-sm btn-primary"
                              disabled={busyId === `hitl:${id}`}
                              onClick={() => run(`hitl:${id}`, () => onDecideHitl(id, 'approve'), `Approved ${id}`)}
                            >
                              <Check size={12} /> Approve
                            </button>
                            <button
                              type="button"
                              className="btn btn-sm btn-danger"
                              disabled={busyId === `hitl:${id}`}
                              onClick={() => run(`hitl:${id}`, () => onDecideHitl(id, 'deny'), `Denied ${id}`)}
                            >
                              <X size={12} /> Deny
                            </button>
                          </div>
                        ) : null}
                      </div>
                    )
                  })}
                </div>
              )}
            </section>
          </div>

          <section className="panel">
            <div className="panel-head">
              <h3>Flagged Malicious Tasks</h3>
              <Pill tone={malicious.length ? 'err' : 'ok'}>{malicious.length}</Pill>
            </div>
            {malicious.length === 0 ? (
              <div className="small muted">No malicious tasks detected on this endpoint.</div>
            ) : (
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Task</th>
                      <th>Agent</th>
                      <th>Severity</th>
                      <th>Action</th>
                    </tr>
                  </thead>
                  <tbody>
                    {malicious.map((t, i) => (
                      <tr key={t.id || i}>
                        <td className="mono small">{t.command || t.summary || t.id}</td>
                        <td className="mono tiny">{t.agent_id || '—'}</td>
                        <td><Pill tone="err">{t.severity || 'high'}</Pill></td>
                        <td><Pill tone="muted">{t.action || 'flagged'}</Pill></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </>
      ) : (
        <>
          <section className="panel">
            <div className="panel-head">
              <h3>Response Ledger</h3>
              <span className="tiny faint">{ledgerRows.length} entries</span>
            </div>
            {ledgerRows.length === 0 ? (
              <EmptyState title="No response ledger entries" description="Containment intents and operator approvals recorded by the Shield cloud control plane appear here." />
            ) : (
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Intent</th>
                      <th>Action</th>
                      <th>Status</th>
                      <th>Device</th>
                      <th>Time</th>
                    </tr>
                  </thead>
                  <tbody>
                    {ledgerRows.slice(0, 30).map((r, i) => (
                      <tr key={r.intent_hash || r.id || i}>
                        <td className="mono tiny">{(r.intent_hash || r.id || '—').slice(0, 14)}</td>
                        <td className="small">{r.action || r.intent_type || '—'}</td>
                        <td><Pill tone={r.status === 'executed' ? 'ok' : r.status === 'pending' ? 'warn' : 'muted'}>{r.status || 'recorded'}</Pill></td>
                        <td className="mono tiny">{r.device_id || '—'}</td>
                        <td className="tiny muted">{formatTimeAgo(r.created_at || r.updated_at)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          {responders?.capabilities ? (
            <section className="panel">
              <div className="panel-head">
                <h3>Endpoint Responder Readiness &amp; Missing Proofs</h3>
                <Pill tone="accent">fail-closed</Pill>
              </div>
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Responder</th>
                      <th>Capability</th>
                      <th>Ready</th>
                      <th>Missing Proofs</th>
                    </tr>
                  </thead>
                  <tbody>
                    {Object.entries(responders.capabilities).map(([name, cap]) => {
                      const ready = Boolean(responders.readiness?.ready?.[name])
                      const missing = responders.readiness?.missing?.[name] || []
                      return (
                        <tr key={name}>
                          <td className="mono small" style={{ fontWeight: 600 }}>{name}</td>
                          <td><Pill tone={cap ? 'ok' : 'muted'}>{cap ? 'enabled' : 'disabled'}</Pill></td>
                          <td><Pill tone={ready ? 'ok' : 'warn'}>{ready ? 'ready' : 'gated'}</Pill></td>
                          <td className="tiny muted mono">{missing.length ? missing.join(', ') : 'none'}</td>
                        </tr>
                      )
                    })}
                  </tbody>
                </table>
              </div>
            </section>
          ) : null}

          <section className="panel">
            <div className="panel-head">
              <h3>Enforcement Outcomes</h3>
              <span className="tiny faint">{outcomeRows.length} entries</span>
            </div>
            {outcomeRows.length === 0 ? (
              <div className="small muted">No enforcement execution outcomes recorded for this tenant yet.</div>
            ) : (
              <div className="table-wrap">
                <table className="data-table">
                  <thead><tr><th>Action</th><th>Result</th><th>Device</th><th>When</th></tr></thead>
                  <tbody>
                    {outcomeRows.slice(0, 20).map((o, i) => (
                      <tr key={o.id || o.outcome_id || i}>
                        <td className="mono small">{o.action || '—'}</td>
                        <td><Pill tone={o.success || o.status === 'succeeded' ? 'ok' : 'warn'}>{o.status || (o.success ? 'succeeded' : 'recorded')}</Pill></td>
                        <td className="mono tiny">{o.device_id || '—'}</td>
                        <td className="tiny muted">{formatTimeAgo(o.recorded_at || o.created_at)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          <section className="panel">
            <div className="panel-head">
              <h3>EDR Connectors</h3>
              <Pill tone="muted">{edrConnectors.length} configured</Pill>
            </div>
            {edrConnectors.length === 0 ? (
              <div className="small muted">No external EDR connectors reported for this tenant.</div>
            ) : (
              <div className="grid-3" style={{ marginBottom: 0 }}>
                {edrConnectors.map((c, i) => (
                  <div key={c.vendor || c.id || i} className="panel-inset">
                    <div className="row-inline" style={{ justifyContent: 'space-between' }}>
                      <strong className="small">{c.name || c.vendor}</strong>
                      <PauseCircle size={13} className="faint" />
                    </div>
                    <div className="tiny muted">{c.status || 'configured'}</div>
                  </div>
                ))}
              </div>
            )}
          </section>
        </>
      )}
    </div>
  )
}
