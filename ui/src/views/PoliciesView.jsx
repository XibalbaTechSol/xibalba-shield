import { useState } from 'react'
import { RefreshCw } from 'lucide-react'
import { EmptyState, Pill } from '../components/v07/OntologyPrimitives'

export function PoliciesView({ opaPolicies, onRefresh, onUpdatePolicy }) {
  const [selectedId, setSelectedId] = useState('')
  const [regoDraft, setRegoDraft] = useState('')
  const [msg, setMsg] = useState('')

  const policies = Array.isArray(opaPolicies?.policies)
    ? opaPolicies.policies
    : Array.isArray(opaPolicies)
      ? opaPolicies
      : []

  const select = (p) => {
    setSelectedId(p.policy_id || p.id || p.name)
    setRegoDraft(p.rego || p.content || '')
    setMsg('')
  }

  const save = async () => {
    if (!selectedId || !onUpdatePolicy) return
    setMsg('Updating policy…')
    try {
      await onUpdatePolicy(selectedId, regoDraft, true)
      setMsg('Policy updated and queued for deployment.')
      await onRefresh()
    } catch (err) {
      setMsg(`Error: ${err?.message || 'update failed'}`)
    }
  }

  return (
    <div>
      <div className="view-head">
        <div>
          <h2>OPA / Rego Policy Studio</h2>
          <p>Inspect and deploy deterministic Open Policy Agent rules across enrolled tenant devices.</p>
        </div>
        <div className="view-actions">
          <Pill tone={opaPolicies?.healthy === false ? 'err' : 'ok'}>
            {opaPolicies?.healthy === false ? 'OPA Degraded' : 'OPA Studio'}
          </Pill>
          <button type="button" className="btn btn-sm" onClick={onRefresh}>
            <RefreshCw size={12} /> Refresh
          </button>
        </div>
      </div>

      {msg ? <div className="banner">{msg}</div> : null}

      {policies.length === 0 ? (
        <EmptyState
          title="No OPA policies returned"
          description="The Shield control plane returned no editable policy bundles for this tenant."
        />
      ) : (
        <div className="grid-2">
          <section className="panel" style={{ marginBottom: 0 }}>
            <div className="panel-head"><h3>Active Policies</h3></div>
            <div className="stack">
              {policies.map((p, i) => {
                const id = p.policy_id || p.id || p.name || String(i)
                return (
                  <button
                    key={id}
                    type="button"
                    className="panel-inset"
                    style={{
                      textAlign: 'left',
                      borderColor: selectedId === id ? 'var(--accent)' : undefined,
                      cursor: 'pointer',
                    }}
                    onClick={() => select(p)}
                  >
                    <div className="mono small" style={{ fontWeight: 600 }}>{id}</div>
                    <div className="tiny muted">{p.description || p.version || 'Rego policy'}</div>
                  </button>
                )
              })}
            </div>
          </section>
          <section className="panel" style={{ marginBottom: 0 }}>
            <div className="panel-head">
              <h3>{selectedId || 'Select a policy'}</h3>
              {selectedId ? (
                <button type="button" className="btn btn-sm btn-primary" onClick={save}>
                  Save &amp; Deploy
                </button>
              ) : null}
            </div>
            <textarea
              className="code-area"
              style={{ minHeight: 280 }}
              value={regoDraft}
              onChange={(e) => setRegoDraft(e.target.value)}
              placeholder="Select a policy on the left to inspect or edit Rego source."
            />
          </section>
        </div>
      )}
    </div>
  )
}
