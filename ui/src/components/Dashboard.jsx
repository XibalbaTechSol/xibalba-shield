import { DeviceBridgePill } from "./DeviceBridgePill"
import { useCallback, useEffect, useMemo, useState } from 'react'
import {
  Activity,
  Gauge,
  HardDrive,
  Layers,
  LogOut,
  Menu,
  PanelLeftClose,
  PanelLeftOpen,
  Sliders,
  TriangleAlert,
  X,
  Workflow,
  FileSearch,
  ShieldAlert,
  CreditCard,
  Radar,
  Share2,
  Wifi,
  Users,
  Code,
  Search,
  Bug
} from 'lucide-react'
import { ShieldApi } from '../api'
import { createLocalApi } from '../localApi'
import { resolveUiContext, setContextOverride, LOCAL_VIEW_IDS } from '../context'
import { LocalPanels } from './LocalPanels'
import { Brand } from './Brand'
import { Overview } from './Overview'
import { ResourceView } from './ResourceView'
import { readSession, writeSession } from '../storage'
import { consumeBillingReturn } from '../billing'

function sharedScopeFromUrl() {
  try {
    const params = new URLSearchParams(window.location.search)
    return { agentId: params.get('agent_id') || '', storeId: params.get('store_id') || '' }
  } catch {
    return { agentId: '', storeId: '' }
  }
}

function writeSharedScope(agentId, storeId = '') {
  try {
    const url = new URL(window.location.href)
    if (agentId) url.searchParams.set('agent_id', agentId); else url.searchParams.delete('agent_id')
    if (storeId) url.searchParams.set('store_id', storeId); else url.searchParams.delete('store_id')
    window.history.replaceState({}, '', `${url.pathname}${url.search}${url.hash}`)
  } catch {}
}


export const PAGE_HEADER_CONFIG = {
  overview: {
    title: 'Command Center',
    kicker: 'FLEET OPERATIONS · REAL-TIME TELEMETRY',
    subtitle: 'Live agent telemetry, threat metrics, and control barrier status',
    badge: 'ACTIVE TELEMETRY',
  },
  scanning: {
    title: 'Continuous Scanning & Audits',
    kicker: 'SECURITY AUDIT & COMPLIANCE · SAST & SECRETS',
    subtitle: 'Zero-trust inspection of MCP schemas, shadow AI, and containment boundaries',
    badge: 'VULNERABILITY SHIELD',
  },
  graph: {
    title: 'AI Knowledge Graph',
    kicker: 'TOPOLOGICAL SECURITY FABRIC · ATTACK SURFACES',
    subtitle: 'Interactive map correlating agents, host boundaries, MCP tools, and data flows',
    badge: 'TOPOLOGY MAP',
  },
  network: {
    title: 'Network Sentinel & Ports',
    kicker: 'NETWORK OPERATIONS · EGRESS MONITORING',
    subtitle: 'Active TCP listeners, agent network egress, and flow-blocking enforcement',
    badge: 'SENTINEL ACTIVE',
  },
  policies: {
    title: 'OPA / Rego Studio',
    kicker: 'POLICY AS CODE · BARRIER ENFORCEMENT',
    subtitle: 'Real-time Open Policy Agent rules, Rego evaluation, and barrier guardrails',
    badge: 'OPA REGO ENGINE',
  },
  response: {
    title: 'Response & Forensics',
    kicker: 'INCIDENT RESPONSE & DEFENSE · CONTAINMENT',
    subtitle: 'Incident triage, agent isolation/quarantine, and automated remediation',
    badge: 'DEFENSE RESPONSE',
  },
  mesh: {
    title: 'Immunity Mesh',
    kicker: 'HERD IMMUNITY · CORROBORATED BEHAVIOR',
    subtitle: 'Tenant-scoped antibodies, promotion queue, and signed immunity bundles',
    badge: 'MESH CONTROL',
  },
  agents: {
    title: 'Agent Fleet & Roster',
    kicker: 'IDENTITY & ACCESS · FLEET ROSTER',
    subtitle: 'Cryptographic DIDs, agent inventory, shadow AI discovery, and runtime posture',
    badge: 'FLEET INVENTORY',
  },
  settings: {
    title: 'System & Audit SIEM',
    kicker: 'SYSTEM GOVERNANCE · AUDIT & SIEM',
    subtitle: 'Audit logs, SIEM export, cryptographic key rings, and platform configuration',
    badge: 'SYSTEM AUDIT',
  },
  evidence: {
    title: 'Audit Packet Export',
    kicker: 'COMPLIANCE & PROVENANCE · EVIDENCE PACK',
    subtitle: 'Cryptographically signed compliance audit package and forensic verification',
    badge: 'EVIDENCE PACK',
  },
  billing: {
    title: 'Billing & Subscriptions',
    kicker: 'ACCOUNT GOVERNANCE · LICENSING & SEATS',
    subtitle: 'Plan tiers, per-device seat quotas, and gate enforcement entitlements',
    badge: 'SUBSCRIPTION',
  },
  commissioning: {
    title: 'Device Commissioning',
    kicker: 'EDGE HARDWARE · DEVICE ATTESTATION',
    subtitle: 'Hardware posture attestation, key generation, and edge enrollment',
    badge: 'DEVICE ENROLL',
  },
}

export const PAGE_SUBTABS = {
  overview: {
    placeholder: 'Search events, devices, or decisions…',
    tabs: [
      { id: 'telemetry', label: 'Live Telemetry' },
      { id: 'fleet', label: 'Fleet Overview' },
      { id: 'decisions', label: 'Decisions Log' },
      { id: 'audit', label: 'Audit Trail' },
    ],
  },
  agents: {
    placeholder: 'Search agents by name, DID, or role…',
    tabs: [
      { id: 'roster', label: 'Active Agent Roster' },
      { id: 'vault', label: 'Protected Paths & Secret Vault' },
      { id: 'erc8004', label: 'ERC-8004 Tokens' },
    ],
  },
  network: {
    placeholder: 'Search ports, IPs, processes, or rules…',
    tabs: [
      { id: 'flows', label: 'Agent Network Flows' },
      { id: 'ports', label: 'Kernel Socket Sentinel' },
      { id: 'egress', label: 'Egress Profiles' },
      { id: 'blocklist', label: 'nftables Blocklist' },
    ],
  },
  scanning: {
    placeholder: 'Search findings by title, target, or CWE…',
    tabs: [
      { id: 'findings', label: 'Vulnerability Findings' },
      { id: 'scanners', label: 'Active Scanners' },
      { id: 'compliance', label: 'Compliance Posture' },
    ],
  },
  response: {
    placeholder: 'Search suspended processes, tasks, or PIDs…',
    tabs: [
      { id: 'frozen', label: 'Frozen Kernel Processes' },
      { id: 'hitl', label: 'HITL Approval Queue' },
      { id: 'killswitch', label: 'Emergency Kill Switches' },
    ],
  },
  graph: {
    placeholder: 'Search nodes by DID or host…',
    tabs: [
      { id: 'ALL', label: 'All Entities' },
      { id: 'agent', label: 'Agents' },
      { id: 'host', label: 'Hosts' },
    ],
  },
  policies: {
    placeholder: 'Search policy templates, rules, or packages…',
    tabs: [
      { id: 'editor', label: 'Rego Policy Studio' },
      { id: 'bundles', label: 'Device Bundles' },
      { id: 'history', label: 'Policy History & Rollback' },
    ],
  },
  settings: {
    placeholder: 'Search settings, parameters, or endpoints…',
    tabs: [
      { id: 'appearance', label: 'Appearance & Themes' },
      { id: 'inference', label: 'AI & Autonomous Defense' },
      { id: 'telemetry', label: 'OpenTelemetry & Logs' },
      { id: 'api', label: 'API & Connectivity' },
      { id: 'billing', label: 'Subscription & Quotas' },
    ],
  },
  evidence: {
    placeholder: 'Search receipts, hashes, or evidence records…',
    tabs: [
      { id: 'ledger', label: 'Immutable Evidence Ledger' },
      { id: 'receipts', label: 'Cryptographic Receipts' },
      { id: 'siem', label: 'SIEM & Webhook Export' },
    ],
  },
  billing: {
    placeholder: 'Search usage, quotas, or invoices…',
    tabs: [
      { id: 'plan', label: 'Subscription Plan' },
      { id: 'usage', label: 'Token & Ingestion Usage' },
      { id: 'invoices', label: 'Invoices & Receipts' },
    ],
  },
  commissioning: {
    placeholder: 'Search device IDs, enrollment tokens…',
    tabs: [
      { id: 'pairing', label: 'Device Commissioning' },
      { id: 'tokens', label: 'Enrollment Tokens' },
      { id: 'logs', label: 'Provisioning Logs' },
    ],
  },
  mesh: {
    placeholder: 'Search behavior classes, sources, or descriptor hashes…',
    tabs: [
      { id: 'feed', label: 'Immunity Feed' },
      { id: 'queue', label: 'Promotion Queue' },
      { id: 'bundles', label: 'Bundle Versions' },
    ],
  },
}

const NAV_GROUPS = [
  {
    section: 'OPERATIONS & FLEET',
    items: [
      ['overview', Gauge, 'Command Center'],
      ['agents', Users, 'Agent Fleet & Roster'],
      ['network', Wifi, 'Network & Sentinel'],
    ],
  },
  {
    section: 'SECURITY & DEFENSE',
    items: [
      ['scanning', Radar, 'Continuous Scanning'],
      ['response', ShieldAlert, 'Response & Forensics'],
      ['mesh', Bug, 'Immunity Mesh'],
      ['graph', Share2, 'AI Knowledge Graph'],
    ],
  },
  {
    section: 'GOVERNANCE & SYSTEM',
    items: [
      ['policies', Code, 'OPA / Rego Studio'],
      ['settings', Layers, 'System & Audit SIEM'],
    ],
  },
]

const NAV = NAV_GROUPS.flatMap((g) => g.items.map(([id, Icon, label]) => [id, Icon, label, g.section]))
const VIEW_LABELS = Object.fromEntries(NAV.map(([id, , label]) => [id, label]))

export function Dashboard({ connection, logout, onUnauthorized }) {
  const [uiContext, setUiContext] = useState(() => resolveUiContext())
  const localApi = useMemo(() => createLocalApi(), [])
  const applyContextOverride = (mode) => {
    setContextOverride(mode)
    setUiContext(resolveUiContext())
  }
  const [realOnly, setRealOnly] = useState(() => readSession('shield-real-only') !== 'false')
  const [menu, setMenu] = useState(false)
  const [navCollapsed, setNavCollapsed] = useState(false)
  const [profileMenu, setProfileMenu] = useState(false)
  const [billingReturn] = useState(() => consumeBillingReturn())
  const [view, setView] = useState(() => {
    try {
      if (billingReturn?.checkout || billingReturn?.billingRoute) return 'billing'
      if (window.location.pathname.replace(/\/+$/, '') === '/billing') return 'billing'
      const search = window.location.search || ''
      if (search.includes('checkout=')) return 'billing'
      const hash = (window.location.hash || '').replace(/^#\/?/, '').toLowerCase()
      if (hash && (NAV.some(([id]) => id === hash) || ['network', 'policies', 'response', 'agents', 'settings', 'scanning', 'graph', 'evidence', 'billing', 'commissioning'].includes(hash))) {
        return hash
      }
    } catch {}
    return 'overview'
  })
  const visibleNavGroups = uiContext.isLocalEffective
    ? NAV_GROUPS
      .map((g) => ({ ...g, items: g.items.filter(([id]) => LOCAL_VIEW_IDS.includes(id)) }))
      .filter((g) => g.items.length > 0)
    : NAV_GROUPS

  useEffect(() => {
    if (uiContext.isLocalEffective && !LOCAL_VIEW_IDS.includes(view)) setView('overview')
  }, [uiContext.isLocalEffective, view])

  const [timeRange, setTimeRange] = useState('24h')
  const [selectedAgentId, setSelectedAgentId] = useState(() => {
    const shared = sharedScopeFromUrl()
    return shared.agentId || readSession('shield-selected-agent') || 'shield.local'
  })
  const [data, setData] = useState({
    summary: null,
    agents: [],
    devices: [],
    outcomes: [],
    exporter: [],
    integrations: [],
    quality: [],
    events: [],
    cortexOutbox: null,
    hermes: null,
    hermesDeliveries: [],
    resources: null,
    billing: null,
    billingUsage: null,
  })
  const [subTabs, setSubTabs] = useState({
    overview: 'telemetry',
    agents: 'roster',
    network: 'flows',
    scanning: 'findings',
    response: 'frozen',
    graph: 'ALL',
    policies: 'editor',
    settings: 'appearance',
    evidence: 'ledger',
    billing: 'plan',
    commissioning: 'pairing',
  })
  const [searchQuery, setSearchQuery] = useState('')
  const [status, setStatus] = useState({
    state: 'connecting',
    message: 'Connecting to control plane',
  })
  const [refreshing, setRefreshing] = useState(false);



  const api = useMemo(
    () => new ShieldApi(connection.baseUrl, connection.tenant, connection.token),
    [connection]
  )

  const refresh = useCallback(async () => {
    // Served by the loopback cockpit: there is no /api/shield control plane
    // on this origin. LocalPanels poll /local/* themselves.
    if (resolveUiContext().isLocalDetected) {
      setStatus({ state: 'live', message: 'Local cockpit live' })
      setRefreshing(false)
      return
    }
    setRefreshing(true)
    const results = await Promise.allSettled([
      api.dashboard(),
      api.devices(),
      api.agents(),
      api.enforcementOutcomes(),
      api.exporterStatus(),
      api.integrations(),
      api.detectionQuality(),
      api.testEvents(),
      api.cortexOutbox(),
      api.hermesStatus(),
      api.hermesDeliveries(),
      api.runtimeResources(),
      api.billingStatus(),
      api.billingUsage().catch(() => null),
    ])
    const [summary, devices, agents, outcomes, exporter, integrations, quality, events, cortexOutbox, hermes, hermesDeliveries, resources, billing, billingUsage] = results
    const live = summary.status === 'fulfilled'
    const summaryDevices = summary.status === 'fulfilled' ? (summary.value.devices || []) : []
    const visibleDevices = (devices.status === 'fulfilled' ? devices.value.devices : summaryDevices)
      .filter((device) => !device.synthetic)
    const visibleDeviceIds = new Set(visibleDevices.map((device) => device.device_id || device.id))
    const visibleExporter = exporter.status === 'fulfilled'
      ? exporter.value.exporter_status.filter((row) => !realOnly || visibleDeviceIds.has(row.device_id))
      : []
    const visibleSummary = summary.status === 'fulfilled'
      ? {
          ...summary.value,
          devices: visibleDevices,
          device_count: visibleDevices.length,
          latest_decisions: (summary.value.latest_decisions || []).filter((row) => {
            const decision = row.decision || {}
            return visibleDeviceIds.has(decision.device_id || decision.event_ref?.device_id)
          }),
          exporter_status: visibleExporter,
        }
      : null

    setData((current) => ({
      summary: live ? visibleSummary : (realOnly ? null : current.summary),
      agents: agents.status === 'fulfilled' ? (agents.value.agents || []) : current.agents,
      devices: visibleDevices,
      outcomes: outcomes.status === 'fulfilled' ? outcomes.value.enforcement_outcomes.filter((row) => !row.outcome?.synthetic) : [],
      exporter: exporter.status === 'fulfilled' ? visibleExporter : current.exporter,
      integrations: integrations.status === 'fulfilled' ? integrations.value.integrations : current.integrations,
      quality: quality.status === 'fulfilled' ? quality.value.detection_quality : current.quality,
      events: events.status === 'fulfilled' ? events.value.test_events : current.events,
      cortexOutbox: cortexOutbox.status === 'fulfilled' ? cortexOutbox.value.outbox : current.cortexOutbox,
      hermes: hermes.status === 'fulfilled' ? hermes.value.hermes : current.hermes,
      hermesDeliveries: hermesDeliveries.status === 'fulfilled' ? hermesDeliveries.value.deliveries : current.hermesDeliveries,
      resources: resources.status === 'fulfilled' ? resources.value.resources : current.resources,
      billing: billing.status === 'fulfilled' ? billing.value : current.billing,
      billingUsage: billingUsage.status === 'fulfilled' ? billingUsage.value : current.billingUsage,
    }))

    if (agents.status === 'fulfilled') {
      const available = agents.value.agents || []
      const shared = sharedScopeFromUrl()
      const current = available.some((agent) => agent.agent_id === selectedAgentId)
        ? selectedAgentId
        : (shared.agentId && available.some((agent) => agent.agent_id === shared.agentId) ? shared.agentId : available[0]?.agent_id || '')
      if (current) {
        setSelectedAgentId(current)
        writeSession('shield-selected-agent', current)
      }
    }

    const failure = summary.reason?.message || 'Authentication failed'
    if (!live && /401|unauthorized|invalid admin token|admin token required|authentication required/i.test(failure)) {
      // App decides, after asking the server, whether this tab is really signed out. It never
      // revokes the shared session cookie because one poll was refused.
      onUnauthorized?.()
    }

    setStatus(
      live
        ? { state: 'live', message: 'Control plane live' }
        : { state: 'error', message: failure }
    )
    setRefreshing(false)
  }, [api, onUnauthorized, realOnly, selectedAgentId])


  useEffect(() => {
    // oxlint-disable-next-line react/set-state-in-effect
    refresh()
  }, [refresh])

  useEffect(() => {
    const interval = window.setInterval(() => refresh(), 5000)
    return () => window.clearInterval(interval)
  }, [refresh])

  useEffect(() => {
    const handleMode = (event) => {
      const enabled = Boolean(event.detail)
      setRealOnly(Boolean(enabled))
      if (enabled) setData((current) => ({ ...current, devices: [], outcomes: [], events: [], exporter: [], integrations: [], quality: [] }))
    }
    window.addEventListener('shield-telemetry-mode', handleMode)
    return () => window.removeEventListener('shield-telemetry-mode', handleMode)
  }, [])

  const protectedCount =
    data.summary?.device_count ?? data.devices.filter((d) => d.status !== 'attention').length

  const currentSubTabConfig = PAGE_SUBTABS[view] || { tabs: [], placeholder: 'Search…' }
  const currentSubTabs = useMemo(() => {
    const tabs = currentSubTabConfig.tabs || []
    return tabs.map((tab) => {
      let count
      // Counts only from reported data; unknown stays undefined (no badge),
      // never an invented fleet size.
      if (view === 'agents' && tab.id === 'roster') count = data.agents?.length || undefined
      return { ...tab, count }
    })
  }, [view, currentSubTabConfig, data])

  const activeSubTab = subTabs[view] || currentSubTabs[0]?.id || ''

  const handleSubTabChange = (nextTabId) => {
    setSubTabs((prev) => ({ ...prev, [view]: nextTabId }))
  }

  const openView = (id) => {
    // a new page starts at its top, as in Cortex; the previous page's scroll position is not its
    if (id !== view) {
      window.scrollTo({ top: 0 })
      setSearchQuery('')
    }
    try {
      window.location.hash = `#${id}`
    } catch {}
    setView(id)
    setMenu(false)
  }

  useEffect(() => {
    const handleHashChange = () => {
      try {
        const hash = (window.location.hash || '').replace(/^#\/?/, '').toLowerCase()
        if (hash && (NAV.some(([id]) => id === hash) || ['network', 'policies', 'response', 'agents', 'settings', 'scanning', 'graph', 'evidence', 'billing', 'commissioning'].includes(hash))) {
          setView(hash)
        }
      } catch {}
    }
    window.addEventListener('hashchange', handleHashChange)
    return () => window.removeEventListener('hashchange', handleHashChange)
  }, [])

  useEffect(() => {
    const page = PAGE_HEADER_CONFIG[view] || { title: VIEW_LABELS[view] || 'Console' }
    document.title = `${page.title} | Xibalba Shield Control Plane`
  }, [view])

  return (
    <main className="console theme-command-center">
      <aside className={`side${menu ? ' open' : ''}${navCollapsed ? ' collapsed' : ''}`} aria-label="Console navigation">
        <header>
          <Brand asLink={true} href="https://xibalba-shield.onrender.com" />
          <button
            type="button"
            className="nav-collapse-btn"
            aria-label={navCollapsed ? 'Expand navigation' : 'Collapse navigation'}
            title={navCollapsed ? 'Expand navigation' : 'Collapse navigation'}
            onClick={() => setNavCollapsed((collapsed) => !collapsed)}
          >
            {navCollapsed ? <PanelLeftOpen aria-hidden="true" /> : <PanelLeftClose aria-hidden="true" />}
          </button>
          <button
            type="button"
            className="menu-close-btn"
            aria-label="Close navigation"
            onClick={() => setMenu(false)}
          >
            <X aria-hidden="true" />
          </button>
        </header>

        <nav>
          {visibleNavGroups.map(({ section, items }) => (
            <div key={section} className="nav-group">
              <small>{section}</small>
              {items.map(([id, Icon, label]) => (
                <button
                  key={id}
                  type="button"
                  className={view === id ? 'active' : ''}
                  onClick={() => openView(id)}
                >
                  <Icon aria-hidden="true" />
                  <span>{label}</span>
                  {id === 'network' && data.devices.length > 0 && <i>{data.devices.length}</i>}
                </button>
              ))}
            </div>
          ))}
        </nav>
        <div className="bottom-profile" style={{ marginTop: 'auto', padding: '1rem 0.75rem 0' }}>
          {profileMenu && <div className="profile-menu" role="menu">
            <div className="context-control" role="group" aria-label="UI context">
              <span>Context</span>
              <div className="context-segments">
                {[['auto', 'Auto'], ['cloud', 'Cloud'], ['local', 'This device']].map(([mode, label]) => (
                  <button
                    key={mode}
                    type="button"
                    aria-pressed={uiContext.override === mode}
                    className={uiContext.override === mode ? 'active' : ''}
                    onClick={() => applyContextOverride(mode)}
                  >
                    {label}
                  </button>
                ))}
              </div>
              <small>{uiContext.override === 'auto' ? `Auto: ${uiContext.isLocalDetected ? 'this device' : 'cloud'}` : `Manual: ${uiContext.isLocalEffective ? 'this device' : 'cloud'} view`}</small>
            </div>
            <button type="button" role="menuitem" onClick={() => { setProfileMenu(false); openView('settings') }}>Settings</button>
            {!uiContext.isLocalEffective && (
              <button type="button" role="menuitem" onClick={() => { setProfileMenu(false); openView('billing') }}>
                Billing & Plans{data.billing?.plan?.plan_id ? ` (${String(data.billing.plan.plan_id).toUpperCase()})` : ''}
              </button>
            )}
            {!uiContext.isLocalDetected && <button type="button" role="menuitem" onClick={() => logout()}>Log out</button>}
          </div>}
          {!uiContext.isLocalDetected && (
          <nav aria-label="Account navigation" className="account-nav">
            <button
              type="button"
              className="logout-nav-item"
              onClick={() => logout()}
            >
              <LogOut aria-hidden="true" />
              <span>Log out</span>
            </button>
          </nav>
          )}
          <button
            type="button"
            className="profile-btn"
            aria-label="Open operator profile settings"
            aria-expanded={profileMenu}
            onClick={() => setProfileMenu((open) => !open)}
          >
            <span className="profile-avatar" aria-hidden="true">{(connection.account?.display_name || 'Operator profile').trim().slice(0, 1).toUpperCase()}</span>
            <span className="profile-name">{connection.account?.display_name || 'Operator profile'}</span>
          </button>
        </div>
      </aside>

      <section className="main">
        <header className="top">
          <button
            aria-label="Toggle navigation menu"
            className="hamb"
            type="button"
            onClick={() => setMenu(true)}
          >
            <Menu aria-hidden="true" />
          </button>
          <div className="command-brand">
            <Brand asLink={true} href="https://xibalba-shield.onrender.com" />
          </div>

          <div className="header-identity" aria-label={`Current Shield workspace: ${(PAGE_HEADER_CONFIG[view] || {}).title || 'Console'}`}>
            <div className="header-identity-kicker-row">
              <span className="header-identity-kicker">
                {(PAGE_HEADER_CONFIG[view] || {}).kicker || 'SHIELD CONTROL PLANE'}
                {data.billing?.plan?.plan_id ? ` · ${String(data.billing.plan.plan_id).toUpperCase()}` : ''}
              </span>
              <span className="header-page-badge">
                {(PAGE_HEADER_CONFIG[view] || {}).badge || 'OPERATIONS'}
              </span>
            </div>
            <strong className="header-page-title" title={(PAGE_HEADER_CONFIG[view] || {}).title || VIEW_LABELS[view] || 'Console'}>
              {(PAGE_HEADER_CONFIG[view] || {}).title || VIEW_LABELS[view] || 'Console'}
            </strong>
            <small className="header-page-subtitle" title={`${uiContext.isLocalEffective ? `Local device${uiContext.deviceId ? ` ${uiContext.deviceId}` : ''}` : connection.tenant || 'Authenticated tenant'} · ${(PAGE_HEADER_CONFIG[view] || {}).subtitle || ''}`}>
              <span className="header-tenant-name">{uiContext.isLocalEffective ? `Local device${uiContext.deviceId ? ` ${uiContext.deviceId}` : ''}` : connection.tenant || 'Authenticated tenant'}</span>
              <span className="header-subtitle-sep"> · </span>
              <span className="header-subtitle-text">{(PAGE_HEADER_CONFIG[view] || {}).subtitle || 'Live control plane telemetry'}</span>
            </small>
          </div>
          <div className="tools">
            <div
              className={uiContext.isLocalEffective ? 'plane-badge local' : 'plane-badge cloud'}
              title={uiContext.isLocalEffective
                ? 'Local Cockpit: this device only, break-glass controls gated by the loopback bearer'
                : 'Cloud Control Plane: Multi-Tenant Fleet Governance, Global OPA Rules, Central SIEM'}
            >
              <span className="plane-dot" />
              <span>{uiContext.isLocalEffective ? 'LOCAL COCKPIT' : 'CLOUD CONTROL'}{uiContext.override !== 'auto' ? ' · MANUAL' : ''}</span>
            </div>
            {!uiContext.isLocalDetected && <DeviceBridgePill devices={data.devices} />}
            <button
              aria-label="Refresh data"
              title="Refresh"
              type="button"
              onClick={refresh}
              disabled={refreshing}
            >
              <Activity className={refreshing ? 'spinning' : ''} aria-hidden="true" />
            </button>
            <span
              className={`connection ${status.state}`}
              title={status.message}
              role="status"
              aria-live="polite"
            >
              <i aria-hidden="true" />
              {status.state === 'live'
                ? (uiContext.isLocalDetected ? 'Local cockpit live' : 'Control plane live')
                : status.state === 'connecting'
                ? 'Connecting'
                : 'Disconnected'}
            </span>
            <a
              href="https://xibalba-shield.onrender.com"
              target="_blank"
              rel="noopener noreferrer"
              className="render-link-btn"
              title="Open Shield on Render (Production)"
            >
              Shield on Render ↗
            </a>

          </div>

        </header>

        {!uiContext.isLocalEffective && (
        <div className="sub-header-bar" role="toolbar" aria-label="Page Sub-navigation and Search">
          <div className="sub-header-tabs" role="tablist" aria-label={`${(PAGE_HEADER_CONFIG[view] || {}).title || 'Page'} Sub-navigation`}>
            {currentSubTabs.map((tab) => (
              <button
                key={tab.id}
                type="button"
                role="tab"
                id={`subnav-tab-${view}-${tab.id}`}
                aria-selected={activeSubTab === tab.id}
                className={`sub-header-tab ${activeSubTab === tab.id ? 'active' : ''}`}
                onClick={() => handleSubTabChange(tab.id)}
              >
                <span>{tab.label}</span>
                {tab.count !== undefined && <span className="sub-header-tab-count">{tab.count}</span>}
              </button>
            ))}
          </div>

          <div className="sub-header-tools">
            <div className="sub-header-search">
              <Search className="sub-header-search-icon" aria-hidden="true" />
              <input
                type="search"
                placeholder={currentSubTabConfig.placeholder || 'Search…'}
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                aria-label={`Search in ${(PAGE_HEADER_CONFIG[view] || {}).title || 'current view'}`}
              />
              {searchQuery && (
                <button
                  type="button"
                  className="sub-header-search-clear"
                  onClick={() => setSearchQuery('')}
                  aria-label="Clear search query"
                  title="Clear search"
                >
                  ×
                </button>
              )}
            </div>
          </div>
        </div>
        )}

        {status.state === 'error' && (
          <div className="api-alert" role="alert">
            <TriangleAlert aria-hidden="true" />
            <span>
              <b>Control plane unavailable</b>: {status.message}. {realOnly ? 'Authenticated telemetry mode is enabled; synthetic fallback data is hidden.' : 'Preview mode: unavailable telemetry is shown as empty/unknown unless demo mode is explicitly enabled.'}
            </span>
            <button type="button" onClick={refresh}>Retry</button>
          </div>
        )}

        <div className={`content ${view}-page`}>
          {uiContext.isLocalEffective ? (
            <LocalPanels
              section={LOCAL_VIEW_IDS.includes(view) ? view : 'overview'}
              api={localApi}
              canAct={uiContext.localActions}
              cloudUrl={uiContext.cloudUrl}
            />
          ) : view === 'overview' ? (
            <Overview
              data={data}
              protectedCount={protectedCount}
              openView={openView}
              timeRange={timeRange}
              preview={status.state !== 'live'}
              api={api}
              connection={connection}
              refresh={refresh}
              activeSubTab={activeSubTab}
              onSubTabChange={handleSubTabChange}
              searchQuery={searchQuery}
              onSearchQueryChange={setSearchQuery}
            />
          ) : (
              <ResourceView
                view={view}
                data={data}
                api={api}
                refresh={refresh}
                connection={connection}
                logout={logout}
                timeRange={timeRange}
                billingReturn={billingReturn}
                activeSubTab={activeSubTab}
                onSubTabChange={handleSubTabChange}
                searchQuery={searchQuery}
                onSearchQueryChange={setSearchQuery}
              />
          )}
        </div>
      </section>
    </main>
  )
}
