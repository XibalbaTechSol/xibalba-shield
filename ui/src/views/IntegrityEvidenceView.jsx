import { useState } from 'react'
import { Download, RefreshCw } from 'lucide-react'
import { DidChip, EmptyState, KpiCard, Pill, UpstreamStatusPill } from '../components/v07/OntologyPrimitives'
import { formatTimeAgo } from '../ontology/v07'

export function IntegrityEvidenceView({
  mode,
  coreStatus,
  decisionTrace,
  onRefreshCore,
  onExportLocalAudit,
  onInspectDid,
}) {
  const [exportMsg, setExportMsg] = useState('')
  const oracle = coreStatus?.oracle
  const bcc = coreStatus?.bcc
  const directory = oracle?.directory
  const spool = bcc?.spool
  const receipts = bcc?.receipts || []
  const traceRows = decisionTrace?.entries || decisionTrace?.trace || []

  const downloadLocalBundle = async () => {
    if (!onExportLocalAudit) return
    setExportMsg('Generating signed audit bundle…')
    try {
      const bundle = await onExportLocalAudit()
      const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: 'application/json' })
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = `shield-audit-bundle-${Date.now()}.json`
      a.click()
      URL.revokeObjectURL(url)
      setExportMsg('Signed audit bundle downloaded.')
    } catch (err) {
      setExportMsg(`Export failed: ${err?.message || 'error'}`)
    }
  }

  return (
    <div>
      <div className="view-head">
        <div>
          <h2>Integrity Core &amp; Evidence</h2>
          <p>
            Live status from deployed Render <span className="mono">integrity-core</span> components (Integrity Oracle &amp; Bounded Context Constraints middleware), plus signed decision evidence.
          </p>
        </div>
        <div className="view-actions">
          <button type="button" className="btn btn-sm" onClick={() => onRefreshCore({ refreshCore: true })}>
            <RefreshCw size={12} /> Refresh Render Core
          </button>
          {mode === 'local' && onExportLocalAudit ? (
            <button type="button" className="btn btn-primary btn-sm" onClick={downloadLocalBundle}>
              <Download size={12} /> Export Signed Bundle
            </button>
          ) : null}
        </div>
      </div>

      {exportMsg ? <div className="banner">{exportMsg}</div> : null}

      <div className="grid-2">
        <section className="panel" style={{ marginBottom: 0 }}>
          <div className="panel-head">
            <div>
              <h3>Integrity Oracle</h3>
              <p className="mono tiny">{oracle?.url || 'https://integrity-oracle-7klo.onrender.com'}</p>
            </div>
            <UpstreamStatusPill label="Oracle" state={oracle?.state || 'unknown'} latencyMs={oracle?.latency_ms} />
          </div>
          {!oracle?.ok ? (
            <div className="banner banner-warn" style={{ marginBottom: 12 }}>
              <span>{oracle?.detail || 'Oracle currently unreachable.'}</span>
            </div>
          ) : null}
          <div className="kv-grid">
            <div className="kv">
              <div className="kv-k">Chain ID</div>
              <div className="kv-v mono">{directory?.chain_id ?? 'not reported'}</div>
            </div>
            <div className="kv">
              <div className="kv-k">Block Number</div>
              <div className="kv-v mono">{directory?.block_number ?? 'not reported'}</div>
            </div>
            <div className="kv">
              <div className="kv-k">Finalized Block</div>
              <div className="kv-v mono">{directory?.finalized_block_number ?? 'not reported'}</div>
            </div>
            <div className="kv">
              <div className="kv-k">Directory Subjects</div>
              <div className="kv-v mono">{directory?.agent_count ?? '—'}</div>
            </div>
          </div>
          <div className="tiny faint" style={{ marginTop: 10 }}>
            Global Oracle directory is separate from your tenant-scoped Shield fleet.
          </div>
        </section>

        <section className="panel" style={{ marginBottom: 0 }}>
          <div className="panel-head">
            <div>
              <h3>BCC Middleware (Bounded Context Constraints)</h3>
              <p className="mono tiny">{bcc?.url || 'https://bcc-middleware-nb45.onrender.com'}</p>
            </div>
            <UpstreamStatusPill label="BCC" state={bcc?.state || 'unknown'} latencyMs={bcc?.latency_ms} />
          </div>
          {bcc?.source_target === 'local_fallback' ? (
            <div className="banner banner-warn" style={{ marginBottom: 12 }}>
              <span>Render BCC is <strong>{bcc.primary_state || 'unavailable'}</strong>; displaying live local fallback ({bcc.url}).</span>
            </div>
          ) : null}
          {!bcc?.ok ? (
            <div className="banner banner-warn" style={{ marginBottom: 12 }}>
              <span>{bcc?.detail || 'BCC Middleware currently unreachable.'}</span>
            </div>
          ) : null}
          <div className="kv-grid">
            <div className="kv">
              <div className="kv-k">Gate Mode</div>
              <div className="kv-v mono">{bcc?.health?.mode || 'not reported'}</div>
            </div>
            <div className="kv">
              <div className="kv-k">OPA Reachable</div>
              <div className="kv-v">{bcc?.health ? (bcc.health.opa_reachable ? 'yes' : 'no') : 'not reported'}</div>
            </div>
            <div className="kv">
              <div className="kv-k">Chain Reachable</div>
              <div className="kv-v">{bcc?.health ? (bcc.health.chain_reachable ? 'yes' : 'no') : 'not reported'}</div>
            </div>
            <div className="kv">
              <div className="kv-k">Spool Pending / Dropped</div>
              <div className="kv-v mono">
                {spool ? `${Number(spool.pending ?? 0).toLocaleString()} / ${Number(spool.dropped_total ?? 0).toLocaleString()}` : 'not reported'}
              </div>
            </div>
          </div>
          {spool?.max_rows ? (
            <div style={{ marginTop: 10 }}>
              <div className="row-inline" style={{ justifyContent: 'space-between', marginBottom: 4 }}>
                <span className="tiny muted">Spool Capacity</span>
                <span className="mono tiny">{Math.min(100, Math.round((Number(spool.pending ?? 0) / Number(spool.max_rows)) * 100))}% of {Number(spool.max_rows).toLocaleString()}</span>
              </div>
              <div className="bar">
                <div className="bar-fill" style={{ width: `${Math.min(100, Math.round((Number(spool.pending ?? 0) / Number(spool.max_rows)) * 100))}%` }} />
              </div>
            </div>
          ) : null}
        </section>
      </div>

      <section className="panel">
        <div className="panel-head">
          <div>
            <h3>Global Oracle Directory Sample</h3>
            <p>Read-only preview from <span className="mono">/v1/agents/snapshot</span> (not scoped to your tenant).</p>
          </div>
        </div>
        {Array.isArray(directory?.agents) && directory.agents.length > 0 ? (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>DID</th>
                  <th>Handle</th>
                  <th>Tier</th>
                  <th>ERC-8004 Status</th>
                  <th>Created</th>
                </tr>
              </thead>
              <tbody>
                {directory.agents.slice(0, 20).map((a) => (
                  <tr
                    key={a.id}
                    className="clickable"
                    onClick={() => onInspectDid && onInspectDid({
                      did: a.id,
                      agent_id: a.id,
                      handle: a.handle,
                      display_name: a.name || a.handle || a.id,
                      oracle_registered: true,
                      registration_status: 'RegistrationStateRegistered',
                      liveness_state: 'LivenessUnknown',
                      deployment_scope: 'Unknown',
                      asserted_by: 'oracle-directory',
                      observed_on: ['oracle'],
                      sources: ['oracle-directory'],
                    })}
                  >
                    <td><DidChip value={a.id} /></td>
                    <td className="mono small">{a.handle ? `@${a.handle}` : 'not reported'}</td>
                    <td className="mono small">T{a.verification_tier ?? '—'}</td>
                    <td><Pill tone="muted">{a.erc8004_binding_status || 'none'}</Pill></td>
                    <td className="tiny muted">{formatTimeAgo(a.created_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <EmptyState
            title="Oracle directory unavailable or empty"
            description={directory?.detail || 'No snapshot agents returned by Integrity Oracle.'}
          />
        )}
      </section>

      <div className="grid-2">
        <section className="panel" style={{ marginBottom: 0 }}>
          <div className="panel-head">
            <h3>BCC Spool Receipts</h3>
            <span className="tiny faint">{receipts.length} returned</span>
          </div>
          {receipts.length === 0 ? (
            <EmptyState
              title="No spool receipts"
              description={bcc?.ok ? 'The BCC audit spool currently holds zero pending receipts.' : (bcc?.detail || 'BCC unavailable.')}
            />
          ) : (
            <pre className="pre-json">{JSON.stringify(receipts.slice(0, 10), null, 2)}</pre>
          )}
        </section>

        <section className="panel" style={{ marginBottom: 0 }}>
          <div className="panel-head">
            <h3>Shield Verified DecisionTrace</h3>
            {decisionTrace?.merkle_root ? (
              <Pill tone="ok">Merkle verified</Pill>
            ) : (
              <Pill tone="muted">No root</Pill>
            )}
          </div>
          {traceRows.length === 0 ? (
            <KpiCard label="Verified Trace Root" value={decisionTrace?.merkle_root ? decisionTrace.merkle_root.slice(0, 14) + '…' : '—'} sub={mode === 'local' ? 'Use Export Signed Bundle for local Merkle proof.' : 'No decision trace rows returned yet.'} />
          ) : (
            <pre className="pre-json">{JSON.stringify(traceRows.slice(0, 8), null, 2)}</pre>
          )}
        </section>
      </div>
    </div>
  )
}
