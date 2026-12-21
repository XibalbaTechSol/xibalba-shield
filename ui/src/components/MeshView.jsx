import { useCallback, useEffect, useMemo, useState } from 'react'
import { Bug, CheckCircle2, RefreshCw, ShieldCheck, TriangleAlert } from 'lucide-react'
import { Resource } from './Common'

const TABS = [
  { id: 'feed', label: 'Immunity Feed' },
  { id: 'queue', label: 'Promotion Queue' },
  { id: 'bundles', label: 'Bundle Versions' },
]

function MeshMetric({ Icon, label, value, detail }) {
  return (
    <article className="metric">
      <div>
        <span><Icon aria-hidden="true" /></span>
        {label}
      </div>
      <b>{value}</b>
      <small>{detail}</small>
    </article>
  )
}

function BundleStrip({ bundle }) {
  if (!bundle) {
    return (
      <div className="empty">
        <ShieldCheck aria-hidden="true" />
        <h3>No immunity bundle published</h3>
        <p>Promoted rules will appear here as a signed, versioned bundle.</p>
      </div>
    )
  }
  return (
    <div className="evidence-runtime-strip">
      <span><b>Bundle</b>{bundle.bundle_id}</span>
      <span><b>Version</b>{bundle.version}</span>
      <span><b>Signer</b>{bundle.signer_key_id || 'unsigned'}</span>
      <span><b>Expires</b>{bundle.expires_at}</span>
      <span><b>Hash</b>{String(bundle.bundle_hash || '').slice(0, 20)}…</span>
    </div>
  )
}

export function MeshView({ api, activeTab = 'feed', onTabChange, searchQuery = '' }) {
  const [status, setStatus] = useState(null)
  const [queue, setQueue] = useState([])
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [busy, setBusy] = useState('')
  const [action, setAction] = useState('escalate')
  const [approver, setApprover] = useState('tenant-admin')

  const load = useCallback(async () => {
    setError('')
    try {
      const [statusPayload, queuePayload] = await Promise.all([api.meshStatus(), api.meshQueue()])
      setStatus(statusPayload)
      setQueue(queuePayload.candidates || [])
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err))
    }
  }, [api])

  useEffect(() => { load() }, [load])

  const filteredQueue = useMemo(() => {
    const query = searchQuery.trim().toLowerCase()
    if (!query) return queue
    return queue.filter((candidate) =>
      `${candidate.behavior_class} ${(candidate.sources || []).join(' ')} ${candidate.reason}`
        .toLowerCase()
        .includes(query)
    )
  }, [queue, searchQuery])

  const promote = async (candidate) => {
    setBusy(candidate.descriptor_hash)
    setNotice('')
    setError('')
    try {
      const result = await api.promoteMeshRule({
        descriptorHash: candidate.descriptor_hash,
        action,
        approvedBy: approver,
      })
      setNotice(`Promoted ${result.rule?.rule_id || 'rule'}; active bundle v${result.bundle?.version ?? '?'}`)
      await load()
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err))
    } finally {
      setBusy('')
    }
  }

  const retract = async (ruleId) => {
    if (!window.confirm(`Retract ${ruleId}? A new signed bundle will be published.`)) return
    setBusy(ruleId)
    setNotice('')
    setError('')
    try {
      const result = await api.retractMeshRule({ ruleId, approvedBy: approver })
      setNotice(`Retracted ${ruleId}; active bundle v${result.bundle?.version ?? '?'}`)
      await load()
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err))
    } finally {
      setBusy('')
    }
  }

  return (
    <>
      <div className="workspace-header">
        <p className="eyebrow">SECURITY / MESH</p>
        <h2>Immunity Mesh</h2>
        <p>
          Tenant-scoped herd immunity: corroborated behavior from real devices and agents,
          distributed as signed bundles that can only escalate or observe on top of Tier 1.
        </p>
      </div>

      <div className="workspace-tabs" role="tablist" aria-label="Mesh sections">
        {TABS.map((tab) => (
          <button
            key={tab.id}
            type="button"
            role="tab"
            aria-selected={activeTab === tab.id}
            className={activeTab === tab.id ? 'active' : ''}
            onClick={() => onTabChange?.(tab.id)}
          >
            {tab.label}
          </button>
        ))}
        <button type="button" className="secondary-btn" onClick={load}>
          <RefreshCw size={14} aria-hidden="true" /> Refresh
        </button>
      </div>

      {error && <p className="form-message error" role="alert">{error}</p>}
      {notice && <p className="form-message success" aria-live="polite">{notice}</p>}

      {activeTab === 'feed' && (
        <>
          <div className="cards">
            <MeshMetric Icon={Bug} label="Antibodies" value={status?.antibodies ?? '—'} detail="accepted, class-only" />
            <MeshMetric Icon={ShieldCheck} label="Reporters" value={status?.reporters ?? '—'} detail="independent device keys" />
            <MeshMetric Icon={CheckCircle2} label="Active rules" value={status?.promotions ?? '—'} detail={`${status?.retracted ?? 0} retracted`} />
            <MeshMetric Icon={TriangleAlert} label="Bundles" value={status?.bundles ?? '—'} detail="signed versions" />
          </div>
          <Resource title="Latest immunity bundle" copy="What this tenant's endpoints would fetch right now">
            <BundleStrip bundle={status?.latest_bundle} />
          </Resource>
          <Resource title="Tenant isolation" copy="Every antibody, promotion and bundle query is tenant-scoped">
            <p className="field-hint">
              This console shows only <b>{status?.tenant_id || 'the authenticated tenant'}</b>. Cross-tenant
              reads are rejected by the control plane, not hidden by the UI.
            </p>
          </Resource>
        </>
      )}

      {activeTab === 'queue' && (
        <Resource title="Promotion queue" copy="Behavior clusters and their corroboration state">
          {filteredQueue.length === 0 ? (
            <div className="empty">
              <Bug aria-hidden="true" />
              <h3>No candidates</h3>
              <p>No antibody cluster has been contributed for this tenant yet.</p>
            </div>
          ) : (
            <div className="json-rows">
              {filteredQueue.map((candidate) => (
                <details key={candidate.descriptor_hash} open={candidate.eligible}>
                  <summary>
                    <span>{candidate.behavior_class || 'unknown_activity'} · {candidate.reporter_count} reporters</span>
                    <span>{candidate.eligible ? 'ELIGIBLE' : 'HOLD'}</span>
                  </summary>
                  <div className="action-form">
                    <p>{candidate.reason}</p>
                    <p>
                      Weighted reporters: <b>{candidate.weighted_reporters}</b> · sources:{' '}
                      {(candidate.sources || []).join(', ') || 'none'} · label: {candidate.label || 'unknown'}
                    </p>
                    <code>{candidate.descriptor_hash}</code>
                    <label>
                      Rule action
                      <select className="form-select" value={action} onChange={(event) => setAction(event.target.value)}>
                        <option value="escalate">Escalate</option>
                        <option value="observe">Observe</option>
                      </select>
                    </label>
                    <label>
                      Approved by
                      <input value={approver} onChange={(event) => setApprover(event.target.value)} />
                    </label>
                    <button
                      type="button"
                      className="primary"
                      disabled={!candidate.eligible || busy === candidate.descriptor_hash}
                      onClick={() => promote(candidate)}
                    >
                      {busy === candidate.descriptor_hash ? 'Promoting…' : `Promote as ${action}`}
                    </button>
                  </div>
                </details>
              ))}
            </div>
          )}
        </Resource>
      )}

      {activeTab === 'bundles' && (
        <>
          <Resource title="Active bundle" copy="Signed and cached atomically; rollback keeps the previous version">
            <BundleStrip bundle={status?.latest_bundle} />
          </Resource>
          <Resource title="Active promotions" copy="Retracting a rule publishes a new signed bundle immediately">
            {(status?.active_promotions || []).length === 0 ? (
              <div className="empty">
                <ShieldCheck aria-hidden="true" />
                <h3>No active promotions</h3>
                <p>Promote a corroborated candidate to start the immunity chain.</p>
              </div>
            ) : (
              <div className="json-rows">
                {status.active_promotions.map((promotion) => (
                  <details key={promotion.rule_id} open>
                    <summary>
                      <span>{promotion.rule_id}</span>
                      <span>{promotion.created_at}</span>
                    </summary>
                    <div className="action-form">
                      <p>Descriptor <code>{promotion.descriptor_hash}</code></p>
                      <p>Approved by {promotion.approved_by}</p>
                      <button
                        type="button"
                        className="secondary-btn"
                        disabled={busy === promotion.rule_id}
                        onClick={() => retract(promotion.rule_id)}
                      >
                        {busy === promotion.rule_id ? 'Retracting…' : 'Retract rule'}
                      </button>
                    </div>
                  </details>
                ))}
              </div>
            )}
          </Resource>
        </>
      )}
    </>
  )
}

export default MeshView
