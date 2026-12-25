// Local cockpit adapter for the unified UI.
//
// Same /local/* endpoints and overview shape as device-app/src/bridge.js,
// served by shield/local_api.py. The bearer token is only ever injected by
// the loopback server into the page it serves (__SHIELD_LOCAL_API__); this
// module never reads it from storage or the URL.

export function createLocalApi() {
  let cfg = null
  try { cfg = window.__SHIELD_LOCAL_API__ || null } catch { cfg = null }
  if (!cfg) return null
  const baseUrl = String(cfg.baseUrl || '').replace(/\/+$/, '')
  const headers = {
    'Content-Type': 'application/json',
    Authorization: `Bearer ${cfg.token || ''}`,
  }
  const req = async (path, opts = {}) => {
    const res = await fetch(`${baseUrl}${path}`, {
      ...opts,
      headers: { ...headers, ...(opts.headers || {}) },
    })
    const data = await res.json().catch(() => ({}))
    if (!res.ok) throw new Error(data?.error || `HTTP ${res.status}`)
    return data
  }

  return {
    transport: 'loopback',
    // Fan-out mirrors device-app's overview(); allSettled so one missing
    // surface degrades to its empty state instead of blanking the page.
    overview: async () => {
      const keys = ['status', 'frozen', 'hitl', 'malicious', 'agentNet', 'agents', 'vault', 'posture', 'ports', 'activity', 'resources', 'cortexStatus', 'cortexScopes']
      const paths = ['/local/status', '/local/frozen', '/local/hitl/pending', '/local/malicious-tasks', '/local/agent-network', '/local/agents', '/local/vault', '/local/posture', '/local/ports', '/local/activity-series', '/local/resources', '/local/cortex/status', '/local/cortex/scopes']
      const results = await Promise.allSettled(paths.map((p) => req(p)))
      const value = (i, fallback) => (results[i].status === 'fulfilled' ? results[i].value : fallback)
      const errors = {}
      results.forEach((r, i) => { if (r.status === 'rejected') errors[keys[i]] = r.reason?.message || 'unavailable' })
      const status = value(0, {})
      return {
        errors,
        status,
        device_info: {
          device_id: status.device_id || '',
          agent_did: status.device_did || '',
          backend_url: status.cloud_console_url || '',
          tenant_id: status.tenant_id || null,
        },
        protection: {
          mode: status.enforcement_mode || '',
          device_quarantined: Boolean(status.device_quarantined),
        },
        kill_switches: status.kill_switches || {},
        a2a: status.a2a || {},
        frozen: value(1, { frozen: [] }).frozen || [],
        hitl_pending: value(2, { pending: [] }).pending || [],
        malicious_tasks: value(3, { tasks: [] }).tasks || [],
        agentNetwork: value(4, { flows: [], blocked_destinations: [] }),
        agents: value(5, { agents: [] }).agents || [],
        vault: value(6, {}),
        posture: value(7, {}),
        ports: value(8, { ports: [], listening_count: 0, exposed_count: 0 }),
        activitySeries: value(9, { buckets: [], totals: {} }),
        resources: value(10, {}),
        cortexStatus: value(11, {}),
        cortexScopes: value(12, { scopes: [] }).scopes || [],
      }
    },
    resumeFrozen: (pid) => req(`/local/frozen/${encodeURIComponent(pid)}/resume`, { method: 'POST', body: '{}' }),
    decideHitl: (requestId, decision, approver = 'local-operator') =>
      req(`/local/hitl/${encodeURIComponent(requestId)}/decide`, { method: 'POST', body: JSON.stringify({ decision, approver }) }),
    setKillSwitch: (payload) => req('/local/kill-switch', { method: 'POST', body: JSON.stringify(payload) }),
    setAirGapped: (enabled) => req('/local/air-gap', { method: 'POST', body: JSON.stringify({ enabled }) }),
    setProtectionMode: (mode, reason = 'operator_console') =>
      req('/local/protection-mode', { method: 'POST', body: JSON.stringify({ mode, reason }) }),
    quarantineAgent: (agentId, reason = 'operator_break_glass') =>
      req('/local/quarantine/agent', { method: 'POST', body: JSON.stringify({ agent_id: agentId, reason }) }),
    releaseAgentQuarantine: (agentId) =>
      req('/local/quarantine/release', { method: 'POST', body: JSON.stringify({ agent_id: agentId }) }),
    blockFlow: (dstIp, dstPort, agentId = '', reason = 'operator_blocked_flow') =>
      req('/local/agent-network/block', { method: 'POST', body: JSON.stringify({ dst_ip: dstIp, dst_port: dstPort, agent_id: agentId, reason }) }),
    blockPort: (port, protocol = 'tcp') =>
      req('/local/ports/block', { method: 'POST', body: JSON.stringify({ port: Number(port), proto: String(protocol || 'tcp').toLowerCase() }) }),
    integrityCoreStatus: ({ refresh = false } = {}) =>
      req(`/local/integrity-core/status${refresh ? '?refresh=1' : ''}`),
    integrityCoreAgent: (did, { refresh = false } = {}) =>
      req(`/local/integrity-core/agent/${encodeURIComponent(did)}${refresh ? '?refresh=1' : ''}`),
    resolveXns: (handle) => req(`/local/xns/resolve/${encodeURIComponent(String(handle || '').replace(/^@/, ''))}`),
    checkXnsAvailable: (handle) => req(`/local/xns/available/${encodeURIComponent(String(handle || '').replace(/^@/, ''))}`),
    claimXns: (agentId, handle) => req('/local/xns/claim', { method: 'POST', body: JSON.stringify({ agent_id: agentId, handle: String(handle || '').replace(/^@/, '') }) }),
    setAgentEgressProfile: (agentId, egressProfile) =>
      req('/local/agents/egress-profile', { method: 'POST', body: JSON.stringify({ agent_id: agentId, egress_profile: egressProfile }) }),
    toggleVaultPath: (path, locked) =>
      req('/local/vault/toggle', { method: 'POST', body: JSON.stringify({ path, locked }) }),
    exportAuditBundle: () => req('/local/audit-export'),
    enrollCloudTenant: (enrollmentToken) =>
      req('/local/enroll', { method: 'POST', body: JSON.stringify({ enrollment_token: enrollmentToken }) }),
    syncCloudGateway: () => req('/local/cloud/sync', { method: 'POST', body: '{}' }),
  }
}
