import { useCallback, useEffect, useMemo, useState } from 'react'
import {
  Activity,
  CreditCard,
  FileCheck2,
  LayoutDashboard,
  LogOut,
  Menu,
  Network,
  Pause,
  Play,
  RefreshCw,
  Search,
  Settings,
  Share2,
  ShieldAlert,
  ShieldCheck,
  Sliders,
  User,
  Users,
  X,
} from 'lucide-react'
import { ShieldApi } from '../api'
import { createLocalApi } from '../localApi'
import { CONTEXT_MODES, resolveUiContext, setContextOverride } from '../context'
import { Pill, SubjectInspectorDrawer, UpstreamStatusPill } from './v07/OntologyPrimitives'
import { CommandPalette } from './v07/CommandPalette'
import { OverviewView } from '../views/OverviewView'
import { FleetView } from '../views/FleetView'
import { NetworkView } from '../views/NetworkView'
import { ResponseView } from '../views/ResponseView'
import { TopologyView } from '../views/TopologyView'
import { IntegrityEvidenceView } from '../views/IntegrityEvidenceView'
import { PoliciesView } from '../views/PoliciesView'
import { MeshView } from '../views/MeshView'
import { BillingCommissioningView } from '../views/BillingCommissioningView'
import { SettingsView } from '../views/SettingsView'
import { splitRealAndSynthetic } from '../ontology/v07'

const NAV_GROUPS = [
  {
    title: 'Operations',
    items: [
      { id: 'overview', label: 'Overview', icon: LayoutDashboard, local: true },
      { id: 'agents', label: 'Fleet & Subjects', icon: Users, local: true },
      { id: 'network', label: 'Network & Vault', icon: Network, local: true },
      { id: 'response', label: 'Response & Containment', icon: ShieldAlert, local: true },
      { id: 'graph', label: 'Topology Graph', icon: Share2, local: true },
    ],
  },
  {
    title: 'Protocol & Evidence',
    items: [
      { id: 'integrity', label: 'Integrity Core & Evidence', icon: FileCheck2, local: true },
    ],
  },
  {
    title: 'Governance',
    items: [
      { id: 'policies', label: 'Policy Studio', icon: Sliders, local: false },
      { id: 'mesh', label: 'Immunity Mesh', icon: Activity, local: false },
      { id: 'billing', label: 'Commissioning & Billing', icon: CreditCard, local: false },
    ],
  },
  {
    title: 'System',
    items: [
      { id: 'settings', label: 'Settings & Enrollment', icon: Settings, local: true },
    ],
  },
]

function normalizeLocalAgent(raw, deviceId) {
  const did = raw.agent_id || raw.did || ''
  const quarantined = raw.status === 'quarantined' || Boolean(raw.quarantined)
  return {
    agent_id: did,
    did,
    handle: raw.handle || null,
    name: raw.name || raw.display_name || raw.agent_label || null,
    display_name: raw.display_name || raw.name || raw.handle || raw.agent_label || did,
    instance_label: raw.instance_label || raw.agent_label || deviceId || '',
    identity_conflict: Boolean(raw.identity_conflict),
    wallet_address: raw.wallet_address || null,
    controller: raw.controller || null,
    oracle_registered: Boolean(raw.oracle_registered),
    registration_status: raw.registration_status || (raw.oracle_registered ? 'RegistrationStateRegistered' : 'RegistrationStatePendingVerification'),
    deployment_scope: raw.deployment_scope || 'DedicatedLocal',
    devices: deviceId ? [{ device_id: deviceId, agent_label: raw.agent_label || null }] : [],
    hosts: deviceId ? [{ host: deviceId, host_name: deviceId }] : [],
    memory_scope: raw.memory_scope || null,
    last_seen_at: raw.last_seen_at || null,
    did_class: raw.did_class || null,
    erc8004_identities: Array.isArray(raw.erc8004_identities) ? raw.erc8004_identities : [],
    erc8004: raw.erc8004 || null,
    asserted_by: raw.asserted_by || 'local-control-plane',
    observed_on: Array.isArray(raw.observed_on) && raw.observed_on.length ? raw.observed_on : ['local'],
    liveness_state: quarantined ? 'LivenessQuarantined' : (raw.liveness_state || (raw.status === 'active' ? 'LivenessActive' : 'LivenessUnknown')),
    harness: raw.harness || null,
    agent_role: raw.agent_role || null,
    egress_profile: raw.egress_profile || 'restricted',
    sources: Array.isArray(raw.sources) && raw.sources.length ? raw.sources : ['local-control-plane'],
    synthetic: Boolean(raw.synthetic),
  }
}

const LOCAL_CLOUD_TENANTS = ['tenant-a', 'jacob-v-universe-org', 'default']

export function Shell({ connection, logout, onUnauthorized, onSwitchTenant }) {
  const [ctx, setCtx] = useState(() => resolveUiContext())
  const mode = ctx.effectiveMode
  const isLocal = mode === 'local'
  const isLoopback = ['127.0.0.1', 'localhost', '::1'].includes(window.location.hostname)

  const [activeView, setActiveView] = useState('overview')
  const [mobileNavOpen, setMobileNavOpen] = useState(false)
  const [cmdOpen, setCmdOpen] = useState(false)
  const [menuOpen, setMenuOpen] = useState(false)
  const [selectedAgent, setSelectedAgent] = useState(null)
  const [refreshing, setRefreshing] = useState(false)
  const [autoRefresh, setAutoRefresh] = useState(() => isLoopback)
  const [lastUpdated, setLastUpdated] = useState('')

  // Data state
  const [fleet, setFleet] = useState([])
  const [fleetSources, setFleetSources] = useState(null)
  const [fleetError, setFleetError] = useState(null)
  const [summary, setSummary] = useState(null)
  const [devices, setDevices] = useState([])
  const [coreStatus, setCoreStatus] = useState(null)
  const [localData, setLocalData] = useState(null)
  const [networkConfig, setNetworkConfig] = useState(null)
  const [responseLedger, setResponseLedger] = useState(null)
  const [edrConnectors, setEdrConnectors] = useState([])
  const [opaPolicies, setOpaPolicies] = useState(null)
  const [meshStatus, setMeshStatus] = useState(null)
  const [meshQueue, setMeshQueue] = useState(null)
  const [billing, setBilling] = useState(null)
  const [quality, setQuality] = useState(null)
  const [commissioning, setCommissioning] = useState(null)
  const [tenantSettings, setTenantSettings] = useState(null)
  const [integrations, setIntegrations] = useState([])
  const [decisionTrace, setDecisionTrace] = useState(null)
  const [cortexOutbox, setCortexOutbox] = useState(null)
  const [hermesStatus, setHermesStatus] = useState(null)
  const [exporterStatus, setExporterStatus] = useState(null)
  const [enforcementOutcomes, setEnforcementOutcomes] = useState(null)
  const [runtimeResources, setRuntimeResources] = useState(null)
  const [telemetryHistory, setTelemetryHistory] = useState([])

  const localApi = useMemo(() => (ctx.isLocalDetected ? createLocalApi() : null), [ctx.isLocalDetected])
  const cloudApi = useMemo(() => {
    if (ctx.isLocalDetected) return null
    try {
      return new ShieldApi(connection?.baseUrl || window.location.origin, connection?.tenant || '', connection?.token || '')
    } catch {
      return null
    }
  }, [ctx.isLocalDetected, connection])

  const visibleGroups = useMemo(
    () => NAV_GROUPS.map((g) => ({
      ...g,
      items: g.items.filter((i) => !isLocal || i.local),
    })).filter((g) => g.items.length > 0),
    [isLocal],
  )
  const flatViews = useMemo(() => visibleGroups.flatMap((g) => g.items), [visibleGroups])

  useEffect(() => {
    if (!flatViews.some((v) => v.id === activeView)) setActiveView('overview')
  }, [flatViews, activeView])

  useEffect(() => {
    const onKey = (e) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault()
        setCmdOpen((v) => !v)
      } else if (e.key === 'Escape') {
        setMenuOpen(false)
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [])

  const loadAll = useCallback(async ({ refreshCore = false } = {}) => {
    setRefreshing(true)
    try {
      if (ctx.isLocalDetected && localApi) {
        const [ov, core] = await Promise.allSettled([
          localApi.overview(),
          localApi.integrityCoreStatus({ refresh: refreshCore }),
        ])
        if (ov.status === 'fulfilled') {
          const data = ov.value
          setLocalData(data)
          const devId = data?.device_info?.device_id || ctx.deviceId || 'this-device'
          const mapped = (data.agents || []).map((a) => normalizeLocalAgent(a, devId))
          setFleet(mapped)
          setFleetError(data.errors?.agents ? `Local agents unavailable: ${data.errors.agents}` : null)
          setFleetSources({ enrollment: { ok: true }, ontology_snapshot: { ok: false }, oracle_lookup: { ok: false } })
          setDevices(devId ? [{ device_id: devId }] : [])
        } else {
          setFleetError(ov.reason?.message || 'Unable to load local cockpit overview.')
        }
        if (core.status === 'fulfilled') setCoreStatus(core.value)
        else {
          setCoreStatus({
            oracle: { state: 'offline', ok: false, detail: core.reason?.message || 'Core proxy unavailable' },
            bcc: { state: 'offline', ok: false, detail: core.reason?.message || 'Core proxy unavailable' },
          })
        }
        setLastUpdated(new Date().toLocaleTimeString([], { hour12: false }))
        return
      }

      if (!cloudApi) return
      const reqs = await Promise.allSettled([
        cloudApi.agents(),
        cloudApi.dashboard(),
        cloudApi.devices(),
        cloudApi.integrityCoreStatus({ refresh: refreshCore }),
        cloudApi.opaPolicies(),
        cloudApi.meshStatus(),
        cloudApi.meshQueue(),
        cloudApi.billingStatus(),
        cloudApi.detectionQuality(),
        cloudApi.commissioningMetrics(),
        cloudApi.settings(),
        cloudApi.integrations(),
        cloudApi.networkConfig(),
        cloudApi.responseLedger(),
        cloudApi.edrConnectors(),
        cloudApi.request('/api/shield/decision-trace'),
        cloudApi.cortexOutbox(),
        cloudApi.hermesStatus(),
        cloudApi.exporterStatus(),
        cloudApi.enforcementOutcomes(),
        cloudApi.runtimeResources(),
      ])
      const unauthorized = reqs.some((r) => r.status === 'rejected' && /\b401\b/.test(String(r.reason?.message || '')))
      if (unauthorized && onUnauthorized) {
        onUnauthorized()
        return
      }
      const val = (i) => (reqs[i].status === 'fulfilled' ? reqs[i].value : null)
      const agentsRes = val(0)
      if (agentsRes && Array.isArray(agentsRes.agents)) {
        setFleet(agentsRes.agents)
        setFleetSources(agentsRes.sources || null)
        setFleetError(null)
      } else {
        setFleetError(reqs[0].status === 'rejected' ? (reqs[0].reason?.message || 'Fleet projection failed') : 'Fleet projection unavailable')
      }
      const dashVal = val(1)
      if (dashVal) {
        setSummary(dashVal)
        const tot = Object.values(dashVal.decisions_by_action || {}).reduce((a, b) => a + Number(b || 0), 0)
        setTelemetryHistory((prev) => [...prev.slice(-23), { ts: new Date().toLocaleTimeString([], { hour12: false }), decisions: tot }])
      }
      if (val(2)) setDevices(Array.isArray(val(2).devices) ? val(2).devices : (Array.isArray(val(2)) ? val(2) : []))
      if (val(3)) setCoreStatus(val(3))
      else {
        setCoreStatus({
          oracle: { state: 'offline', ok: false, detail: reqs[3]?.reason?.message || 'Core proxy endpoint unavailable on this backend' },
          bcc: { state: 'offline', ok: false, detail: reqs[3]?.reason?.message || 'Core proxy endpoint unavailable on this backend' },
        })
      }
      if (val(4)) setOpaPolicies(val(4))
      if (val(5)) setMeshStatus(val(5))
      if (val(6)) setMeshQueue(val(6))
      if (val(7)) setBilling(val(7))
      if (val(8)) setQuality(val(8))
      if (val(9)) setCommissioning(val(9))
      if (val(10)) setTenantSettings(val(10))
      if (val(11)) setIntegrations(val(11).integrations || [])
      if (val(12)) setNetworkConfig(val(12))
      if (val(13)) setResponseLedger(val(13))
      if (val(14)) setEdrConnectors(val(14).connectors || [])
      if (val(15)) setDecisionTrace(val(15))
      if (val(16)) setCortexOutbox(val(16))
      if (val(17)) setHermesStatus(val(17))
      if (val(18)) setExporterStatus(val(18))
      if (val(19)) setEnforcementOutcomes(val(19))
      if (val(20)) setRuntimeResources(val(20))
      setLastUpdated(new Date().toLocaleTimeString([], { hour12: false }))
    } finally {
      setRefreshing(false)
    }
  }, [ctx.isLocalDetected, ctx.deviceId, localApi, cloudApi, onUnauthorized])

  useEffect(() => {
    loadAll({ refreshCore: false })
  }, [loadAll])

  // Conservative 15s polling when enabled on loopback (pauses when hidden).
  // Passes refreshCore: false so Render 60s cache is always respected.
  useEffect(() => {
    if (!autoRefresh) return undefined
    const timer = setInterval(() => {
      if (document.visibilityState === 'visible') {
        loadAll({ refreshCore: false })
      }
    }, 10000)
    return () => clearInterval(timer)
  }, [autoRefresh, loadAll])

  const fetchOracleAgent = useCallback((did, opts) => {
    if (ctx.isLocalDetected && localApi) return localApi.integrityCoreAgent(did, opts)
    if (cloudApi) return cloudApi.integrityCoreAgent(did, opts)
    return Promise.resolve({ ok: false, state: 'offline', detail: 'No API transport available' })
  }, [ctx.isLocalDetected, localApi, cloudApi])

  const fetchCortexMemories = useCallback((deviceId, agentId) => {
    if (cloudApi) return cloudApi.cortexMemories(deviceId, agentId)
    return Promise.resolve({ memories: [] })
  }, [cloudApi])

  const handleOverride = (next) => {
    setContextOverride(next)
    setCtx(resolveUiContext())
  }

  const realCount = useMemo(() => splitRealAndSynthetic(fleet).real.length, [fleet])
  const currentViewMeta = flatViews.find((v) => v.id === activeView) || flatViews[0]

  return (
    <div className="app-shell">
      <div
        className={`rail-backdrop ${mobileNavOpen ? 'open' : ''}`}
        onClick={() => setMobileNavOpen(false)}
        role="presentation"
      />
      <aside className={`rail ${mobileNavOpen ? 'open' : ''}`} aria-label="Primary Navigation">
        <div className="rail-brand">
          <div className="rail-mark">S</div>
          <div>
            <div className="rail-title">Xibalba Shield</div>
            <div className="rail-sub">{isLocal ? 'LOCAL COCKPIT' : 'CLOUD CONSOLE'}</div>
          </div>
          <button
            type="button"
            className="btn-quiet topbar-menu-btn"
            style={{ marginLeft: 'auto' }}
            onClick={() => setMobileNavOpen(false)}
            aria-label="Close navigation"
          >
            <X size={16} />
          </button>
        </div>

        {visibleGroups.map((group) => (
          <div key={group.title}>
            <div className="nav-section">{group.title}</div>
            {group.items.map((item) => {
              const Icon = item.icon
              const isActive = activeView === item.id
              return (
                <button
                  key={item.id}
                  type="button"
                  className={`nav-btn ${isActive ? 'active' : ''}`}
                  onClick={() => {
                    setActiveView(item.id)
                    setMobileNavOpen(false)
                  }}
                >
                  <Icon className="nav-ico" />
                  <span>{item.label}</span>
                  {item.id === 'agents' ? <span className="nav-count">{realCount}</span> : null}
                </button>
              )
            })}
          </div>
        ))}

        <div className="rail-foot">
          <div className="row-inline" style={{ justifyContent: 'space-between' }}>
            <span className="mono">ONTOLOGY</span>
            <Pill tone="accent">v0.7.0</Pill>
          </div>
          <div className="mono tiny" style={{ wordBreak: 'break-all' }}>
            {isLocal ? (localData?.device_info?.device_id || ctx.deviceId || 'local-device') : (connection?.tenant || 'unscoped')}
          </div>
          {lastUpdated ? <div className="mono tiny faint">synced {lastUpdated}</div> : null}
        </div>
      </aside>

      <div className="main-col">
        <header className="topbar">
          <button
            type="button"
            className="btn-quiet topbar-menu-btn"
            onClick={() => setMobileNavOpen(true)}
            aria-label="Open navigation menu"
          >
            <Menu size={17} />
          </button>
          <div className="topbar-title-group">
            <ShieldCheck size={16} style={{ color: 'var(--accent)', flex: 'none' }} />
            <h1>{currentViewMeta?.label || 'Overview'}</h1>
            <Pill tone={isLocal ? 'accent' : 'ok'}>
              {isLocal ? 'THIS DEVICE' : 'CLOUD TENANT'}
            </Pill>
          </div>

          <div className="topbar-spacer" />

          <div className="topbar-controls">
            <UpstreamStatusPill
              label="Oracle"
              state={coreStatus?.oracle?.state || 'unknown'}
              latencyMs={coreStatus?.oracle?.latency_ms}
            />
            <UpstreamStatusPill
              label="BCC"
              state={coreStatus?.bcc?.state || 'unknown'}
              latencyMs={coreStatus?.bcc?.latency_ms}
            />
            <button
              type="button"
              className={`btn btn-sm ${autoRefresh ? 'btn-primary' : ''}`}
              onClick={() => setAutoRefresh((v) => !v)}
              title="Toggle 15s live telemetry refresh"
              aria-pressed={autoRefresh}
            >
              {autoRefresh ? <Pause size={12} /> : <Play size={12} />}
              <span>{autoRefresh ? 'Live' : 'Paused'}</span>
            </button>
            <button type="button" className="cmd-trigger" onClick={() => setCmdOpen(true)}>
              <Search size={13} />
              <span>Search agents…</span>
              <kbd>⌘K</kbd>
            </button>
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => loadAll({ refreshCore: true })}
              disabled={refreshing}
              title="Refresh data and Render Integrity Core"
            >
              <RefreshCw size={13} />
            </button>

            <div className="menu-wrap">
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => setMenuOpen((v) => !v)}
                aria-expanded={menuOpen}
                aria-label="Operator and UI context menu"
              >
                <User size={13} />
                <span>{isLocal ? 'Local' : (connection?.account?.display_name || 'Operator')}</span>
              </button>
              {menuOpen ? (
                <div className="menu-popover">
                  <div className="kv-k">UI Context Mode (view only)</div>
                  <div className="seg-group" role="group" aria-label="UI context mode">
                    {CONTEXT_MODES.map((m) => (
                      <button
                        key={m}
                        type="button"
                        className={`seg-btn ${ctx.override === m ? 'active' : ''}`}
                        onClick={() => handleOverride(m)}
                      >
                        {m === 'auto' ? 'Auto' : m === 'cloud' ? 'Cloud' : 'Device'}
                      </button>
                    ))}
                  </div>
                  <div className="tiny faint">
                    Detected: <span className="mono">{ctx.detectedMode}</span> · localActions: <span className="mono">{String(ctx.localActions)}</span>
                  </div>
                  {!ctx.isLocalDetected && connection?.token === '__shield_local_proxy__' && onSwitchTenant ? (
                    <>
                      <div className="kv-k" style={{ marginTop: 4 }}>Local Backend Tenant</div>
                      <select
                        aria-label="Switch local Shield tenant"
                        value={connection?.tenant || 'tenant-a'}
                        onChange={(e) => { onSwitchTenant(e.target.value); setMenuOpen(false) }}
                      >
                        {LOCAL_CLOUD_TENANTS.map((t) => (
                          <option key={t} value={t}>{t}</option>
                        ))}
                      </select>
                    </>
                  ) : null}
                  {!ctx.isLocalDetected && logout ? (
                    <button
                      type="button"
                      className="btn btn-sm btn-danger"
                      onClick={() => { setMenuOpen(false); logout() }}
                    >
                      <LogOut size={12} /> Sign Out
                    </button>
                  ) : null}
                </div>
              ) : null}
            </div>
          </div>
        </header>

        <main className="view-scroll">
          {activeView === 'overview' ? (
            <OverviewView
              mode={mode}
              fleet={fleet}
              fleetError={fleetError}
              summary={summary}
              coreStatus={coreStatus}
              localData={localData}
              localActions={ctx.localActions}
              cortexOutbox={cortexOutbox}
              hermesStatus={hermesStatus}
              exporterStatus={exporterStatus}
              opaPolicies={opaPolicies}
              runtimeResources={runtimeResources}
              telemetryHistory={telemetryHistory}
              onSelectAgent={setSelectedAgent}
              onNavigate={setActiveView}
              onRefresh={loadAll}
              onSetProtectionMode={(m) => localApi?.setProtectionMode(m)}
              onSetAirGap={(enabled) => localApi?.setAirGapped(enabled)}
              onSetKillSwitch={(p) => localApi?.setKillSwitch(p)}
            />
          ) : null}

          {activeView === 'agents' ? (
            <FleetView
              mode={mode}
              fleet={fleet}
              fleetError={fleetError}
              fleetSources={fleetSources}
              devices={devices}
              onSelectAgent={setSelectedAgent}
              onRefresh={() => loadAll({ refreshCore: false })}
              onRegisterAgent={cloudApi ? (d, a) => cloudApi.registerAgent(d, a) : null}
            />
          ) : null}

          {activeView === 'network' ? (
            <NetworkView
              mode={mode}
              localData={localData}
              localActions={ctx.localActions}
              networkConfig={networkConfig}
              onRefresh={() => loadAll({ refreshCore: false })}
              onBlockPort={(port, proto) => localApi?.blockPort(port, proto)}
              onBlockFlow={(ip, port, a) => localApi?.blockFlow(ip, port, a)}
              onToggleVault={(p, locked) => localApi?.toggleVaultPath(p, locked)}
            />
          ) : null}

          {activeView === 'response' ? (
            <ResponseView
              mode={mode}
              localData={localData}
              localActions={ctx.localActions}
              responseLedger={responseLedger}
              edrConnectors={edrConnectors}
              enforcementOutcomes={enforcementOutcomes}
              exporterStatus={exporterStatus}
              onRefresh={() => loadAll({ refreshCore: false })}
              onResumeFrozen={(pid) => localApi?.resumeFrozen(pid)}
              onDecideHitl={(id, dec) => localApi?.decideHitl(id, dec)}
              onSetAirGap={(en) => localApi?.setAirGapped(en)}
              onSetKillSwitch={(p) => localApi?.setKillSwitch(p)}
            />
          ) : null}

          {activeView === 'graph' ? (
            <TopologyView
              fleet={fleet}
              coreStatus={coreStatus}
              devices={devices}
              onSelectAgent={setSelectedAgent}
            />
          ) : null}

          {activeView === 'integrity' ? (
            <IntegrityEvidenceView
              mode={mode}
              coreStatus={coreStatus}
              decisionTrace={decisionTrace}
              onRefreshCore={loadAll}
              onExportLocalAudit={localApi ? () => localApi.exportAuditBundle() : null}
              onInspectDid={setSelectedAgent}
            />
          ) : null}

          {activeView === 'policies' && !isLocal ? (
            <PoliciesView
              opaPolicies={opaPolicies}
              onRefresh={() => loadAll({ refreshCore: false })}
              onUpdatePolicy={cloudApi ? (id, rego, dep) => cloudApi.updateOpaPolicy(id, rego, dep) : null}
            />
          ) : null}

          {activeView === 'mesh' && !isLocal ? (
            <MeshView
              meshStatus={meshStatus}
              meshQueue={meshQueue}
              onRefresh={() => loadAll({ refreshCore: false })}
              onPromote={cloudApi ? (p) => cloudApi.promoteMeshRule(p) : null}
              onRetract={cloudApi ? (p) => cloudApi.retractMeshRule(p) : null}
            />
          ) : null}

          {activeView === 'billing' && !isLocal ? (
            <BillingCommissioningView
              billing={billing}
              quality={quality}
              commissioning={commissioning}
              onRefresh={() => loadAll({ refreshCore: false })}
              onOpenPortal={cloudApi ? async () => {
                const res = await cloudApi.billingPortal()
                if (res?.url) window.open(res.url, '_blank', 'noopener,noreferrer')
              } : null}
            />
          ) : null}

          {activeView === 'settings' ? (
            <SettingsView
              mode={mode}
              connection={connection}
              localData={localData}
              localActions={ctx.localActions}
              tenantSettings={tenantSettings}
              integrations={integrations}
              onRefresh={() => loadAll({ refreshCore: false })}
              onEnrollLocal={localApi ? (tok) => localApi.enrollCloudTenant(tok) : null}
              onSyncCloud={localApi ? () => localApi.syncCloudGateway() : null}
              onResolveXns={localApi ? (h) => localApi.resolveXns(h) : (cloudApi ? (h) => cloudApi.resolveXns(h) : null)}
            />
          ) : null}
        </main>
      </div>

      <SubjectInspectorDrawer
        agent={selectedAgent}
        onClose={() => setSelectedAgent(null)}
        fetchOracleAgent={fetchOracleAgent}
        fetchCortexMemories={fetchCortexMemories}
        localActions={ctx.localActions}
        isCloud={!ctx.isLocalDetected}
        onQuarantine={localApi ? async (did) => { await localApi.quarantineAgent(did); await loadAll() } : null}
        onReleaseQuarantine={localApi ? async (did) => { await localApi.releaseAgentQuarantine(did); await loadAll() } : null}
        onSetEgress={localApi ? async (did, profile) => { await localApi.setAgentEgressProfile(did, profile); await loadAll() } : null}
      />

      <CommandPalette
        open={cmdOpen}
        onClose={() => setCmdOpen(false)}
        views={flatViews}
        agents={fleet}
        onNavigate={setActiveView}
        onSelectAgent={setSelectedAgent}
      />
    </div>
  )
}
