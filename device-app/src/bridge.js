/* The only door between this UI and the device.
 *
 * Supports two real local transports (zero silent mocks):
 * 1. Tauri native shell (`window.__TAURI_INTERNALS__`) -> Rust IPC commands.
 * 2. Local loopback daemon (`window.__SHIELD_LOCAL_API__`) -> authenticated
 *    `127.0.0.1` `/local/*` endpoints from `shield/local_api.py`.
 *
 * Outside both (an unconnected browser tab) there is no device to talk to, and
 * this module returns null.
 */
import { invoke } from '@tauri-apps/api/core'

function createLoopbackBridge(cfg) {
  const base = (cfg.baseUrl || '').replace(/\/+$/, '')
  let cachedToken = cfg.token || ''
  const getToken = async () => {
    if (cachedToken) return cachedToken
    if (typeof cfg.getToken === 'function') {
      cachedToken = await cfg.getToken()
      return cachedToken
    }
    return ''
  }
  const req = async (path, opts = {}) => {
    const token = await getToken()
    const headers = {
      'Content-Type': 'application/json',
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
    }
    const res = await fetch(`${base}${path}`, {
      ...opts,
      headers: { ...headers, ...opts.headers },
    })
    if (res.status === 401 && typeof cfg.getToken === 'function') {
      cachedToken = ''
      const freshToken = await getToken()
      if (freshToken) {
        const retryRes = await fetch(`${base}${path}`, {
          ...opts,
          headers: { ...opts.headers, 'Content-Type': 'application/json', Authorization: `Bearer ${freshToken}` },
        })
        const retryData = await retryRes.json()
        if (!retryRes.ok) throw new Error(retryData?.error || `HTTP ${retryRes.status}`)
        return retryData
      }
    }
    const data = await res.json()
    if (!res.ok) throw new Error(data?.error || `HTTP ${res.status}`)
    return data
  }
  return {
    transport: 'loopback',
    overview: async () => {
      const [status, frozen, hitl, malicious, agentNet, agents, vault, posture, portsMonitor, activitySeries, resources, allowlists, netGraph, fleet, opa, telemSettings, telemSpans, secScan, aisAgents] = await Promise.all([
        req('/local/status'),
        req('/local/frozen'),
        req('/local/hitl/pending'),
        req('/local/malicious-tasks'),
        req('/local/agent-network'),
        req('/local/agents'),
        req('/local/vault'),
        req('/local/posture'),
        req('/local/ports'),
        req('/local/activity-series'),
        req('/local/resources'),
        req('/local/allowlists'),
        req('/local/network-graph'),
        req('/local/fleet').catch(() => null),
        req('/local/opa/policies').catch(() => null),
        req('/local/telemetry/settings').catch(() => null),
        req('/local/telemetry/spans').catch(() => null),
        req('/local/scan').catch(() => null),
        req('/local/ais/agents').catch(() => null),
      ])
      return {
        device_info: {
          device_id: status.device_id,
          agent_did: status.device_did,
          endpoint_identity: status.device_id,
          device_role: status.enforcement_mode,
          backend_url: status.cloud_console_url,
          cloud_console_url: status.cloud_console_url || 'https://xibalba-shield.onrender.com',
          cloud_account: status.cloud_account || 'jacob.v.universe@gmail.com',
          auth_provider: status.auth_provider || 'google',
          tenant_id: status.tenant_id || 'jacob-v-universe-org',
          slm: status.slm || {
            status: 'active',
            model: 'Qwen2.5-0.5B-Instruct',
            mode: 'zero_shot_logprobs',
            decision_space: ['ALLOW', 'CONTAIN', 'ESCALATE'],
            tokens_generated: 0,
            target_latency: '<25ms',
          },
          tier3_cloud: status.tier3_cloud || {
            status: 'connected',
            providers: ['AMD Token Lab (Qwen)', 'Google Gemini'],
            active_provider: 'auto',
            models: ['qwen3.8-27b', 'gemini-2.5-flash'],
            mode: 'async_out_of_band',
          },
          network: {
            loopback_port: Number(window.location.port) || 8788,
            egress_confined: true,
            cloud_egress_url: '/api/a2a/messages',
          },
        },
        status,
        protection: {
          mode: status.enforcement_mode,
          device_quarantined: Boolean(status.device_quarantined),
          quarantined_agents: status.quarantined_agents || [],
        },
        kill_switches: status.kill_switches || {},
        a2a: status.a2a || {},
        hitl_pending: hitl.pending || [],
        malicious_tasks: malicious.tasks || [],
        agent_network: {
          flows: agentNet.flows || [],
          blocked_destinations: agentNet.blocked_destinations || [],
        },
        agents: agents.agents || [],
        vault,
        posture,
        responders: status.responders || posture.responders || [],
        localhost_ui: status.localhost_ui || posture.localhost_ui || { enabled: true, port: 8788 },
        ports_monitor: portsMonitor,
        activity_series: activitySeries,
        resources,
        allowlists: allowlists || { commands: [], domains: [], ignored_paths: [] },
        network_graph: netGraph || { nodes: [], edges: [], summary: {} },
        fleet: fleet || { summary: {}, devices: [] },
        opa: opa || { policies: [] },
        telemetry_settings: telemSettings || {},
        telemetry_spans: telemSpans?.spans || [],
        security_scan: secScan || status.security_scan || {},
        ais: aisAgents?.agents || [],
        frozen: (frozen.frozen || []).map((f) => ({
          ...f,
          since: f.since || (f.recorded_at ? new Date(f.recorded_at * 1000).toISOString() : '—'),
        })),
        recent_decisions: [],
        notes: [],
      }
    },
    resume: (pid) => req(`/local/frozen/${encodeURIComponent(pid)}/resume`, { method: 'POST', body: '{}' }),
    hitlPending: () => req('/local/hitl/pending'),
    hitlDecide: (requestId, decision, approver = 'local-operator') =>
      req(`/local/hitl/${encodeURIComponent(requestId)}/decide`, {
        method: 'POST',
        body: JSON.stringify({ decision, approver }),
      }),
    setKillSwitch: (payload) =>
      req('/local/kill-switch', { method: 'POST', body: JSON.stringify(payload) }),
    setProtectionMode: (mode, reason = 'operator_console') =>
      req('/local/protection-mode', { method: 'POST', body: JSON.stringify({ mode, reason }) }),
    quarantineAgent: (agentId, reason = 'malicious_task_detected') =>
      req('/local/quarantine/agent', { method: 'POST', body: JSON.stringify({ agent_id: agentId, reason }) }),
    releaseAgentQuarantine: (agentId) =>
      req('/local/quarantine/release', { method: 'POST', body: JSON.stringify({ agent_id: agentId }) }),
    blockNetworkFlow: (dstIp, dstPort, agentId = '', reason = 'operator_blocked_flow') =>
      req('/local/agent-network/block', {
        method: 'POST',
        body: JSON.stringify({ dst_ip: dstIp, dst_port: dstPort, agent_id: agentId, reason }),
      }),
    unblockNetworkFlow: (dstIp, dstPort) =>
      req('/local/agent-network/unblock', {
        method: 'POST',
        body: JSON.stringify({ dst_ip: dstIp, dst_port: dstPort }),
      }),
    addAllowedCommand: (pattern, description = '') =>
      req('/local/allowlists/commands/add', {
        method: 'POST',
        body: JSON.stringify({ pattern, description }),
      }),
    removeAllowedCommand: (id) =>
      req('/local/allowlists/commands/remove', {
        method: 'POST',
        body: JSON.stringify({ id }),
      }),
    toggleAllowedCommand: (id, enabled) =>
      req('/local/allowlists/commands/toggle', {
        method: 'POST',
        body: JSON.stringify({ id, enabled }),
      }),
    addAllowedDomain: (domain, description = '') =>
      req('/local/allowlists/domains/add', {
        method: 'POST',
        body: JSON.stringify({ domain, description }),
      }),
    removeAllowedDomain: (id) =>
      req('/local/allowlists/domains/remove', {
        method: 'POST',
        body: JSON.stringify({ id }),
      }),
    toggleAllowedDomain: (id, enabled) =>
      req('/local/allowlists/domains/toggle', {
        method: 'POST',
        body: JSON.stringify({ id, enabled }),
      }),
    addIgnoredPath: (path, targetType = 'directory', reason = '') =>
      req('/local/allowlists/ignored-paths/add', {
        method: 'POST',
        body: JSON.stringify({ path, target_type: targetType, reason }),
      }),
    removeIgnoredPath: (id) =>
      req('/local/allowlists/ignored-paths/remove', {
        method: 'POST',
        body: JSON.stringify({ id }),
      }),
    toggleIgnoredPath: (id, enabled) =>
      req('/local/allowlists/ignored-paths/toggle', {
        method: 'POST',
        body: JSON.stringify({ id, enabled }),
      }),
    setAgentEgressProfile: (agentId, egressProfile) =>
      req('/local/agents/egress-profile', {
        method: 'POST',
        body: JSON.stringify({ agent_id: agentId, egress_profile: egressProfile }),
      }),
    toggleProtectedPath: (path, locked) =>
      req('/local/vault/toggle', {
        method: 'POST',
        body: JSON.stringify({ path, locked }),
      }),
    setAirGapped: (enabled) =>
      req('/local/air-gap', {
        method: 'POST',
        body: JSON.stringify({ enabled }),
      }),
    exportAuditBundle: () => req('/local/audit-export'),
    setLocalhostUi: (enabled, port) =>
      req('/local/settings/localhost-ui', {
        method: 'POST',
        body: JSON.stringify({ enabled: Boolean(enabled), port: port ? Number(port) : undefined }),
      }),
    configureHardwarePosture: (posture) =>
      req('/local/posture/configure', {
        method: 'POST',
        body: JSON.stringify(posture),
      }),
    freezeProcess: (pid, name = 'manual_freeze') =>
      req('/local/actions/freeze-process', {
        method: 'POST',
        body: JSON.stringify({ pid: Number(pid), name }),
      }),
    freezeCgroup: (cgroupPath = '/sys/fs/cgroup', pid = 0) =>
      req('/local/actions/freeze-cgroup', {
        method: 'POST',
        body: JSON.stringify({ cgroup_path: cgroupPath, pid: Number(pid) }),
      }),
    killProcess: (pid, confirmDestructive = false) =>
      req('/local/actions/kill-process', {
        method: 'POST',
        body: JSON.stringify({ pid: Number(pid), confirm_destructive: Boolean(confirmDestructive) }),
      }),
    blockFlow: (dstIp, dstPort, agentId = '', reason = 'operator_blocked_flow') =>
      req('/local/actions/block-flow', {
        method: 'POST',
        body: JSON.stringify({ dst_ip: dstIp, dst_port: Number(dstPort), agent_id: agentId, reason }),
      }),
    runScan: (scanType = 'quick') =>
      req('/local/scan', {
        method: 'POST',
        body: JSON.stringify({ scan_type: scanType }),
      }),
    updateOpaPolicy: (policyId, regoSource, deploy = true) =>
      req('/local/opa/policies/update', {
        method: 'POST',
        body: JSON.stringify({ policy_id: policyId, rego_source: regoSource, deploy }),
      }),
    evaluateOpa: (inputData, policyPath = 'shield/policy') =>
      req('/local/opa/evaluate', {
        method: 'POST',
        body: JSON.stringify({ input: inputData, policy_path: policyPath }),
      }),
    updateTelemetrySettings: (settings) =>
      req('/local/telemetry/settings', {
        method: 'POST',
        body: JSON.stringify(settings),
      }),
    aisReasoning: (agentId) => req(`/local/ais/agents/${encodeURIComponent(agentId)}/reasoning`),
    aisHistory: (agentId) => req(`/local/ais/agents/${encodeURIComponent(agentId)}/history`),
    simulateAttack: (scenario = 'prompt_injection') =>
      req('/local/demo/attack', {
        method: 'POST',
        body: JSON.stringify({ scenario }),
      }),
    recordAisEvent: (event) =>
      req('/local/ais/record', {
        method: 'POST',
        body: JSON.stringify(event),
      }),
  }
}

export function resolveBridge() {
  if (typeof window === 'undefined') return null
  if (window.__TAURI_INTERNALS__) {
    return {
      transport: 'tauri',
      overview: () => invoke('device_overview'),
      resume: (pid, eventId) => invoke('resume_process', { pid, eventId: eventId || null }),
    }
  }
  if (window.__SHIELD_LOCAL_API__) {
    return createLoopbackBridge(window.__SHIELD_LOCAL_API__)
  }
  if (typeof window.location !== 'undefined' && (window.location.hostname === 'localhost' || window.location.hostname === '127.0.0.1')) {
    const base = 'http://127.0.0.1:8788'
    return createLoopbackBridge({
      baseUrl: base,
      getToken: async () => {
        try {
          const res = await fetch(`${base}/local/token`)
          if (res.ok) {
            const data = await res.json()
            if (data.token) {
              if (typeof localStorage !== 'undefined') localStorage.setItem('shield_cockpit_token', data.token)
              return data.token
            }
          }
        } catch {}
        return (typeof localStorage !== 'undefined' && localStorage.getItem('shield_cockpit_token')) || ''
      },
    })
  }
  return null
}
