import { useState } from 'react'
import { RefreshCw } from 'lucide-react'
import { Pill } from '../components/v07/OntologyPrimitives'

export function SettingsView({
  mode,
  connection,
  localData,
  localActions,
  tenantSettings,
  integrations = [],
  onRefresh,
  onEnrollLocal,
  onSyncCloud,
  onResolveXns,
}) {
  const [enrollToken, setEnrollToken] = useState('')
  const [xnsQuery, setXnsQuery] = useState('')
  const [xnsResult, setXnsResult] = useState(null)
  const [msg, setMsg] = useState('')

  const handleEnroll = async (e) => {
    e.preventDefault()
    if (!enrollToken.trim() || !onEnrollLocal) return
    setMsg('Enrolling device…')
    try {
      await onEnrollLocal(enrollToken.trim())
      setMsg('Enrollment claim recorded.')
      setEnrollToken('')
      await onRefresh()
    } catch (err) {
      setMsg(`Error: ${err?.message || 'enrollment failed'}`)
    }
  }

  const handleSync = async () => {
    if (!onSyncCloud) return
    setMsg('Syncing with cloud gateway…')
    try {
      const res = await onSyncCloud()
      setMsg(`Sync completed: ${res?.status || 'ok'}`)
      await onRefresh()
    } catch (err) {
      setMsg(`Error: ${err?.message || 'sync failed'}`)
    }
  }

  const lookupXns = async (e) => {
    e.preventDefault()
    if (!xnsQuery.trim() || !onResolveXns) return
    try {
      const res = await onResolveXns(xnsQuery.trim())
      setXnsResult(res)
    } catch (err) {
      setXnsResult({ error: err?.message || 'not found' })
    }
  }

  return (
    <div>
      <div className="view-head">
        <div>
          <h2>Settings &amp; Enrollment</h2>
          <p>
            {mode === 'local'
              ? 'Device identity, cloud gateway enrollment, XNS handle resolution, and local Cortex linkage.'
              : 'Tenant configuration, SIEM/EDR integrations, and active operator identity.'}
          </p>
        </div>
        <button type="button" className="btn btn-sm" onClick={onRefresh}>
          <RefreshCw size={12} /> Refresh
        </button>
      </div>

      {msg ? <div className="banner">{msg}</div> : null}

      <div className="grid-2">
        <section className="panel" style={{ marginBottom: 0 }}>
          <div className="panel-head">
            <h3>{mode === 'local' ? 'This Device Identity' : 'Operator & Tenant Scope'}</h3>
            <Pill tone="accent">v0.7.0</Pill>
          </div>
          <div className="kv-grid">
            <div className="kv">
              <div className="kv-k">Tenant</div>
              <div className="kv-v mono">{localData?.device_info?.tenant_id || connection?.tenant || 'unscoped'}</div>
            </div>
            <div className="kv">
              <div className="kv-k">{mode === 'local' ? 'Device ID' : 'Operator'}</div>
              <div className="kv-v mono">{mode === 'local' ? (localData?.device_info?.device_id || 'not reported') : (connection?.account?.email || connection?.account?.display_name || 'signed in')}</div>
            </div>
            {mode === 'local' ? (
              <div className="kv" style={{ gridColumn: '1 / -1' }}>
                <div className="kv-k">Device DID</div>
                <div className="kv-v mono tiny">{localData?.device_info?.agent_did || 'not reported'}</div>
              </div>
            ) : null}
          </div>
        </section>

        {mode === 'local' ? (
          <section className="panel" style={{ marginBottom: 0 }}>
            <div className="panel-head">
              <h3>Cloud Uplink &amp; Enrollment</h3>
              <button type="button" className="btn btn-sm" disabled={!localActions} onClick={handleSync}>
                Sync Gateway
              </button>
            </div>
            <form onSubmit={handleEnroll} className="field-row">
              <label className="field grow">
                <span>Enrollment Token</span>
                <input
                  type="password"
                  placeholder="Paste enrollment token…"
                  value={enrollToken}
                  onChange={(e) => setEnrollToken(e.target.value)}
                />
              </label>
              <button type="submit" className="btn btn-primary" disabled={!localActions}>Enroll</button>
            </form>
            <div className="tiny muted" style={{ marginTop: 10 }}>
              Cortex status: <span className="mono">{localData?.cortexStatus?.status || 'unavailable'}</span> · scopes: {(localData?.cortexScopes || []).length}
            </div>
          </section>
        ) : (
          <section className="panel" style={{ marginBottom: 0 }}>
            <div className="panel-head"><h3>Integrations</h3><Pill tone="muted">{integrations.length}</Pill></div>
            {integrations.length === 0 ? (
              <div className="small muted">No SIEM or alert integrations configured for this tenant.</div>
            ) : (
              <div className="stack">
                {integrations.map((item) => (
                  <div key={item.integration_id} className="panel-inset row-inline" style={{ justifyContent: 'space-between' }}>
                    <span className="mono small">{item.integration_id}</span>
                    <Pill tone="muted">{item.kind}</Pill>
                  </div>
                ))}
              </div>
            )}
          </section>
        )}
      </div>

      {mode === 'local' ? (
        <section className="panel">
          <div className="panel-head"><h3>XNS Handle Lookup (Oracle)</h3></div>
          <form onSubmit={lookupXns} className="field-row">
            <input
              type="text"
              className="mono grow"
              placeholder="@handle"
              value={xnsQuery}
              onChange={(e) => setXnsQuery(e.target.value)}
            />
            <button type="submit" className="btn">Resolve</button>
          </form>
          {xnsResult ? <pre className="pre-json" style={{ marginTop: 10 }}>{JSON.stringify(xnsResult, null, 2)}</pre> : null}
        </section>
      ) : tenantSettings ? (
        <section className="panel">
          <div className="panel-head"><h3>Tenant Settings Snapshot</h3></div>
          <pre className="pre-json">{JSON.stringify(tenantSettings, null, 2)}</pre>
        </section>
      ) : null}
    </div>
  )
}
