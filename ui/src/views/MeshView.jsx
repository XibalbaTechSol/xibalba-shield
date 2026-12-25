import { useState } from 'react'
import { RefreshCw } from 'lucide-react'
import { EmptyState, KpiCard, Pill } from '../components/v07/OntologyPrimitives'

export function MeshView({ meshStatus, meshQueue, onRefresh, onPromote, onRetract }) {
  const [msg, setMsg] = useState('')
  const items = meshQueue?.items || meshQueue?.queue || []
  const run = async (fn, text) => {
    setMsg('')
    try {
      await fn()
      setMsg(text)
      await onRefresh()
    } catch (err) {
      setMsg(`Error: ${err?.message || 'action failed'}`)
    }
  }

  return (
    <div>
      <div className="view-head">
        <div>
          <h2>Immunity Mesh</h2>
          <p>Tenant-scoped corroboration queue, antibody promotion, and signed immunity bundles.</p>
        </div>
        <button type="button" className="btn btn-sm" onClick={onRefresh}>
          <RefreshCw size={12} /> Refresh
        </button>
      </div>
      {msg ? <div className="banner">{msg}</div> : null}
      <div className="kpi-grid">
        <KpiCard label="Mesh Status" value={meshStatus?.enabled ? 'Enabled' : (meshStatus ? 'Standby' : '—')} />
        <KpiCard label="Queue Pending" value={items.length} />
        <KpiCard label="Active Rules" value={meshStatus?.active_rules ?? '—'} />
        <KpiCard label="Bundle Version" value={meshStatus?.bundle_version ?? '—'} />
      </div>
      <section className="panel">
        <div className="panel-head"><h3>Corroboration Queue</h3></div>
        {items.length === 0 ? (
          <EmptyState title="Queue is empty" description="Corroborated tenant antibodies awaiting operator promotion appear here." />
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Descriptor Hash</th>
                  <th>Corroborations</th>
                  <th>Status</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {items.map((item, i) => (
                  <tr key={item.descriptor_hash || item.rule_id || i}>
                    <td className="mono tiny">{item.descriptor_hash || item.rule_id}</td>
                    <td className="mono small">{item.count ?? item.corroborations ?? 1}</td>
                    <td><Pill tone="warn">{item.status || 'pending'}</Pill></td>
                    <td className="row-inline">
                      {onPromote && item.descriptor_hash ? (
                        <button type="button" className="btn btn-sm btn-primary" onClick={() => run(() => onPromote({ descriptorHash: item.descriptor_hash }), 'Promoted rule')}>
                          Promote
                        </button>
                      ) : null}
                      {onRetract && item.rule_id ? (
                        <button type="button" className="btn btn-sm btn-danger" onClick={() => run(() => onRetract({ ruleId: item.rule_id }), 'Retracted rule')}>
                          Retract
                        </button>
                      ) : null}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  )
}
