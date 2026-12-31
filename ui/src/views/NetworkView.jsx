import { useState } from 'react'
import { Lock, RefreshCw, ShieldBan, Unlock } from 'lucide-react'
import { EmptyState, KpiCard, Pill } from '../components/v07/OntologyPrimitives'

export function NetworkView({
  mode,
  localData,
  localActions,
  networkConfig,
  onRefresh,
  onBlockPort,
  onBlockFlow,
  onToggleVault,
}) {
  const [msg, setMsg] = useState('')
  const [busy, setBusy] = useState(false)

  const ports = localData?.ports?.ports || []
  const flows = localData?.agentNetwork?.flows || []
  const blocked = localData?.agentNetwork?.blocked_destinations || []
  const vaultEntries = Array.isArray(localData?.vault?.entries)
    ? localData.vault.entries
    : Array.isArray(localData?.vault?.paths)
      ? localData.vault.paths
      : []

  const run = async (fn, text) => {
    setBusy(true)
    setMsg('')
    try {
      await fn()
      setMsg(text)
      await onRefresh()
    } catch (err) {
      setMsg(`Error: ${err?.message || 'action failed'}`)
    } finally {
      setBusy(false)
    }
  }

  return (
    <div>
      <div className="view-head">
        <div>
          <h2>Network &amp; Vault</h2>
          <p>
            {mode === 'local'
              ? 'Live TCP listeners, agent network egress flows, destination blocking, and local credential vault locks.'
              : 'Tenant network policy configuration, allowlists, and blocked egress posture.'}
          </p>
        </div>
        <div className="view-actions">
          <button type="button" className="btn btn-sm" onClick={onRefresh}>
            <RefreshCw size={12} /> Refresh
          </button>
        </div>
      </div>

      {msg ? <div className="banner">{msg}</div> : null}

      {mode === 'local' ? (
        <>
          <div className="kpi-grid">
            <KpiCard label="Listening Ports" value={localData?.ports?.listening_count ?? ports.length} />
            <KpiCard label="Exposed Ports" value={localData?.ports?.exposed_count ?? 0} tone={(localData?.ports?.exposed_count ?? 0) > 0 ? 'warn' : 'ok'} />
            <KpiCard label="Active Agent Flows" value={flows.length} />
            <KpiCard label="Blocked Destinations" value={blocked.length} tone={blocked.length > 0 ? 'accent' : ''} />
          </div>

          <section className="panel">
            <div className="panel-head">
              <h3>Listening TCP / UDP Ports</h3>
              <span className="tiny faint">Local socket snapshot</span>
            </div>
            {ports.length === 0 ? (
              <EmptyState title="No listening ports reported" description="The local cockpit did not return active socket rows." />
            ) : (
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Bind Address</th>
                      <th>Port</th>
                      <th>Proto</th>
                      <th>Process</th>
                      <th>Exposure</th>
                      <th>Action</th>
                    </tr>
                  </thead>
                  <tbody>
                    {ports.slice(0, 40).map((p, i) => (
                      <tr key={`${p.protocol}:${p.bind_address}:${p.port}:${i}`}>
                        <td className="mono tiny">{p.bind_address}</td>
                        <td className="mono small" style={{ fontWeight: 600 }}>{p.port}</td>
                        <td className="mono tiny">{p.protocol}</td>
                        <td className="mono tiny muted">{p.process || p.comm || '—'}</td>
                        <td>
                          <Pill tone={p.exposed ? 'warn' : 'ok'}>{p.exposed ? 'exposed' : 'loopback'}</Pill>
                        </td>
                        <td>
                          {localActions ? (
                            <button
                              type="button"
                              className="btn btn-sm btn-danger"
                              disabled={busy}
                              onClick={() => run(() => onBlockPort(p.port, p.protocol), `Blocked ${p.protocol} port ${p.port}`)}
                            >
                              <ShieldBan size={12} /> Block
                            </button>
                          ) : <span className="tiny faint">read-only</span>}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>

          <div className="grid-2">
            <section className="panel" style={{ marginBottom: 0 }}>
              <div className="panel-head">
                <h3>Agent Egress Flows</h3>
                <span className="tiny faint">{blocked.length} blocked</span>
              </div>
              {flows.length === 0 ? (
                <div className="small muted">No active outbound agent flows observed.</div>
              ) : (
                <div className="table-wrap">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>Destination</th>
                        <th>Agent</th>
                        <th>Action</th>
                      </tr>
                    </thead>
                    <tbody>
                      {flows.slice(0, 20).map((f, i) => (
                        <tr key={`${f.dst_ip}:${f.dst_port}:${i}`}>
                          <td className="mono tiny">{f.dst_ip}:{f.dst_port}</td>
                          <td className="mono tiny muted">{f.agent_id || 'unknown'}</td>
                          <td>
                            {localActions ? (
                              <button
                                type="button"
                                className="btn btn-sm btn-danger"
                                disabled={busy}
                                onClick={() => run(() => onBlockFlow(f.dst_ip, f.dst_port, f.agent_id || ''), `Blocked ${f.dst_ip}:${f.dst_port}`)}
                              >
                                Block
                              </button>
                            ) : '—'}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </section>

            <section className="panel" style={{ marginBottom: 0 }}>
              <div className="panel-head">
                <h3>Local Credential Vault Locks</h3>
                <span className="tiny faint">{vaultEntries.length} paths</span>
              </div>
              {vaultEntries.length === 0 ? (
                <div className="small muted">No vault paths reported by the local cockpit.</div>
              ) : (
                <div className="stack">
                  {vaultEntries.map((entry, i) => {
                    const p = entry.path || entry
                    const locked = Boolean(entry.locked)
                    return (
                      <div key={p || i} className="panel-inset row-inline" style={{ justifyContent: 'space-between' }}>
                        <span className="mono tiny">{p}</span>
                        {localActions ? (
                          <button
                            type="button"
                            className={`btn btn-sm ${locked ? 'btn-primary' : ''}`}
                            disabled={busy}
                            onClick={() => run(() => onToggleVault(p, !locked), `${locked ? 'Unlocked' : 'Locked'} ${p}`)}
                          >
                            {locked ? <><Unlock size={12} /> Unlock</> : <><Lock size={12} /> Lock</>}
                          </button>
                        ) : (
                          <Pill tone={locked ? 'ok' : 'muted'}>{locked ? 'locked' : 'open'}</Pill>
                        )}
                      </div>
                    )
                  })}
                </div>
              )}
            </section>
          </div>
        </>
      ) : (
        <section className="panel">
          <div className="panel-head">
            <h3>Tenant Network Configuration</h3>
            <Pill tone="accent">Cloud Policy</Pill>
          </div>
          {networkConfig ? (
            <pre className="pre-json">{JSON.stringify(networkConfig, null, 2)}</pre>
          ) : (
            <EmptyState title="No network configuration loaded" description="Cloud control plane did not return network configuration for this tenant." />
          )}
        </section>
      )}
    </div>
  )
}
