import { useMemo, useState } from 'react'
import { LayoutGrid, List, Plus, RefreshCw, Search } from 'lucide-react'
import {
  AgentRoster,
  DidChip,
  KpiCard,
  Pill,
  EmptyState,
} from '../components/v07/OntologyPrimitives'
import {
  allErc8004Credentials,
  classifyDid,
  formatPassportKey,
  hasIdentityConflict,
  normalizeBindingState,
  normalizeDeploymentScope,
  normalizeLiveness,
  splitRealAndSynthetic,
} from '../ontology/v07'

export function FleetView({
  mode,
  fleet,
  fleetError,
  fleetSources,
  devices = [],
  onSelectAgent,
  onRefresh,
  onRegisterAgent,
}) {
  const [tab, setTab] = useState('roster')
  const [viewMode, setViewMode] = useState('cards')
  const [search, setSearch] = useState('')
  const [scopeFilter, setScopeFilter] = useState('all')
  const [didClassFilter, setDidClassFilter] = useState('all')
  const [livenessFilter, setLivenessFilter] = useState('all')
  const [regDeviceId, setRegDeviceId] = useState('')
  const [regDid, setRegDid] = useState('')
  const [regStatus, setRegStatus] = useState('')

  const { real } = useMemo(() => splitRealAndSynthetic(fleet), [fleet])

  const counts = useMemo(() => {
    const subjectIds = real.filter((a) => classifyDid(a.did || a.agent_id, a.did_class).id === 'SubjectId').length
    const legacyIds = real.filter((a) => classifyDid(a.did || a.agent_id, a.did_class).id === 'LegacyKeyId').length
    const passports = real.flatMap((a) => allErc8004Credentials(a).map((c) => ({ agent: a, cred: c })))
    const verified = passports.filter((p) => normalizeBindingState(p.cred.binding_state || p.cred.binding_status).id === 'BindingVerified').length
    const pending = passports.filter((p) => normalizeBindingState(p.cred.binding_state || p.cred.binding_status).id === 'BindingPending').length
    const revoked = passports.filter((p) => normalizeBindingState(p.cred.binding_state || p.cred.binding_status).id === 'BindingRevoked').length
    const conflicts = real.filter(hasIdentityConflict).length
    return { subjectIds, legacyIds, passports, verified, pending, revoked, conflicts }
  }, [real])

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase()
    return fleet.filter((a) => {
      if (q) {
        const hay = `${a.display_name || ''} ${a.name || ''} ${a.handle || ''} ${a.did || ''} ${a.agent_id || ''} ${a.asserted_by || ''}`.toLowerCase()
        if (!hay.includes(q)) return false
      }
      if (scopeFilter !== 'all' && normalizeDeploymentScope(a.deployment_scope).id !== scopeFilter) return false
      if (didClassFilter !== 'all' && classifyDid(a.did || a.agent_id, a.did_class).id !== didClassFilter) return false
      if (livenessFilter !== 'all' && normalizeLiveness(a.liveness_state).id !== livenessFilter) return false
      return true
    })
  }, [fleet, search, scopeFilter, didClassFilter, livenessFilter])

  const handleRegister = async (e) => {
    e.preventDefault()
    if (!regDeviceId.trim() || !regDid.trim() || !onRegisterAgent) return
    setRegStatus('Submitting…')
    try {
      await onRegisterAgent(regDeviceId.trim(), regDid.trim())
      setRegStatus('Agent DID bound to device.')
      setRegDid('')
      await onRefresh()
    } catch (err) {
      setRegStatus(`Error: ${err?.message || 'registration failed'}`)
    }
  }

  return (
    <div>
      <div className="view-head">
        <div>
          <h2>Fleet &amp; Subjects</h2>
          <p>
            Single canonical <span className="mono">xb:FleetMembership</span> projection separating durable subjects, active credentials, ERC-8004 passports, host placement, and evidence provenance.
          </p>
        </div>
        <div className="view-actions">
          <Pill tone="accent">ONTOLOGY v0.7.0</Pill>
          <button type="button" className="btn btn-sm" onClick={onRefresh}>
            <RefreshCw size={12} /> Refresh
          </button>
        </div>
      </div>

      <div className="kpi-grid">
        <KpiCard label="Real Agents" value={real.length} sub="synthetic personas excluded" tone="accent" />
        <KpiCard label="SubjectId (durable)" value={counts.subjectIds} sub={`${counts.legacyIds} LegacyKeyId (non-rotatable)`} tone="ok" />
        <KpiCard
          label="ERC-8004 Passports"
          value={counts.passports.length}
          sub={`${counts.verified} verified · ${counts.pending} pending · ${counts.revoked} revoked`}
        />
        <KpiCard
          label="Host Conflicts"
          value={counts.conflicts}
          sub="one DID claiming >1 host"
          tone={counts.conflicts > 0 ? 'err' : 'ok'}
        />
      </div>

      <div className="tabs" role="tablist">
        <button
          type="button"
          role="tab"
          aria-selected={tab === 'roster'}
          className={`tab-btn ${tab === 'roster' ? 'active' : ''}`}
          onClick={() => setTab('roster')}
        >
          Agents &amp; Memberships ({real.length})
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={tab === 'passports'}
          className={`tab-btn ${tab === 'passports' ? 'active' : ''}`}
          onClick={() => setTab('passports')}
        >
          ERC-8004 Passports ({counts.passports.length})
        </button>
        {mode === 'cloud' ? (
          <button
            type="button"
            role="tab"
            aria-selected={tab === 'bind'}
            className={`tab-btn ${tab === 'bind' ? 'active' : ''}`}
            onClick={() => setTab('bind')}
          >
            Bind DID to Device
          </button>
        ) : null}
      </div>

      {tab === 'roster' ? (
        <section className="panel">
          <div className="filter-bar">
            <div className="row-inline" style={{ flex: '1 1 220px', background: 'var(--bg-inset)', border: '1px solid var(--border)', borderRadius: 4, padding: '0 8px' }}>
              <Search size={14} className="faint" />
              <input
                type="search"
                style={{ border: 'none', width: '100%', padding: '6px 4px', background: 'transparent' }}
                placeholder="Search name, @handle, DID, asserted_by…"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
              />
            </div>
            <select aria-label="Deployment scope" value={scopeFilter} onChange={(e) => setScopeFilter(e.target.value)}>
              <option value="all">Scope: All</option>
              <option value="DedicatedLocal">DedicatedLocal</option>
              <option value="SharedCloud">SharedCloud</option>
              <option value="TenantSoftware">TenantSoftware</option>
            </select>
            <select aria-label="DID class" value={didClassFilter} onChange={(e) => setDidClassFilter(e.target.value)}>
              <option value="all">DID: All</option>
              <option value="SubjectId">SubjectId (durable)</option>
              <option value="LegacyKeyId">LegacyKeyId (non-rotatable)</option>
            </select>
            <select aria-label="Liveness state" value={livenessFilter} onChange={(e) => setLivenessFilter(e.target.value)}>
              <option value="all">Liveness: All</option>
              <option value="LivenessActive">active</option>
              <option value="LivenessEnforcing">enforcing</option>
              <option value="LivenessIdle">idle</option>
              <option value="LivenessQuarantined">quarantined</option>
              <option value="LivenessUnknown">unknown</option>
            </select>
            <button
              type="button"
              className={`btn btn-sm ${viewMode === 'cards' ? 'btn-primary' : ''}`}
              onClick={() => setViewMode('cards')}
            >
              <LayoutGrid size={12} /> Cards
            </button>
            <button
              type="button"
              className={`btn btn-sm ${viewMode === 'table' ? 'btn-primary' : ''}`}
              onClick={() => setViewMode('table')}
            >
              <List size={12} /> Table
            </button>
          </div>

          <AgentRoster
            agents={filtered}
            viewMode={viewMode}
            onSelect={onSelectAgent}
            unavailable={fleetError}
          />

          {fleetSources ? (
            <div className="panel-inset tiny muted mono" style={{ marginTop: 14 }}>
              sources: enrollment={String(fleetSources.enrollment?.ok ?? '—')} · snapshot={String(fleetSources.ontology_snapshot?.ok ?? '—')} · oracle_lookup={String(fleetSources.oracle_lookup?.ok ?? '—')}
            </div>
          ) : null}
        </section>
      ) : null}

      {tab === 'passports' ? (
        <section className="panel">
          <div className="panel-head">
            <div>
              <h3>ERC-8004 Passport Credentials</h3>
              <p>Passports are credentials bound to a durable <span className="mono">xb:Subject</span> — never the identity itself. All states (verified, pending, revoked) are preserved as evidence.</p>
            </div>
          </div>
          {counts.passports.length === 0 ? (
            <EmptyState
              title="No ERC-8004 passport credentials bound"
              description="Bound passports from the Ontology snapshot or Oracle ERC-8004 lookup appear here with composite key (registry, chain_id, token_id)."
            />
          ) : (
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Passport Key</th>
                    <th>Binding State</th>
                    <th>Bound Subject</th>
                    <th>Registry</th>
                    <th>Token Custody (xb:nftOwner)</th>
                    <th>Verified At</th>
                  </tr>
                </thead>
                <tbody>
                  {counts.passports.map(({ agent, cred }) => {
                    const st = normalizeBindingState(cred.binding_state || cred.binding_status)
                    const rowKey = `${String(cred.registry || '').toLowerCase()}:${cred.chain_id}:${cred.token_id}:${agent.did || agent.agent_id}`
                    return (
                      <tr key={rowKey} className="clickable" onClick={() => onSelectAgent(agent)}>
                        <td className="mono small" style={{ fontWeight: 600 }}>{formatPassportKey(cred)}</td>
                        <td><Pill tone={st.tone}>{st.label}</Pill></td>
                        <td>
                          <div className="small" style={{ fontWeight: 600 }}>{agent.display_name || agent.name || agent.handle || 'Subject'}</div>
                          <DidChip value={agent.did || agent.agent_id} explicitClass={agent.did_class} showClass={false} />
                        </td>
                        <td className="mono tiny">{cred.registry || 'not reported'}</td>
                        <td className="mono tiny">{cred.nft_owner || 'not reported'}</td>
                        <td className="mono tiny muted">{cred.verified_at || 'not verified'}</td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            </div>
          )}
        </section>
      ) : null}

      {tab === 'bind' && mode === 'cloud' ? (
        <section className="panel">
          <div className="panel-head">
            <div>
              <h3>Bind Agent DID to Enrolled Device</h3>
              <p>Creates an explicit device-agent binding in the Shield tenant store.</p>
            </div>
          </div>
          <form onSubmit={handleRegister} className="field-row">
            <label className="field" style={{ flex: '1 1 200px' }}>
              <span>Device</span>
              <select value={regDeviceId} onChange={(e) => setRegDeviceId(e.target.value)} required>
                <option value="">Select device…</option>
                {devices.map((d) => (
                  <option key={d.device_id} value={d.device_id}>{d.device_id}</option>
                ))}
              </select>
            </label>
            <label className="field" style={{ flex: '2 1 320px' }}>
              <span>Canonical DID</span>
              <input
                type="text"
                className="mono"
                placeholder="did:integrity:agent:..."
                value={regDid}
                onChange={(e) => setRegDid(e.target.value)}
                required
              />
            </label>
            <button type="submit" className="btn btn-primary">
              <Plus size={13} /> Bind Agent
            </button>
          </form>
          {regStatus ? <div className="small muted" style={{ marginTop: 10 }}>{regStatus}</div> : null}
        </section>
      ) : null}
    </div>
  )
}
