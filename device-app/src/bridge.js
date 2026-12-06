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
  const headers = {
    'Content-Type': 'application/json',
    Authorization: `Bearer ${cfg.token || ''}`,
  }
  const req = async (path, opts = {}) => {
    const res = await fetch(`${base}${path}`, {
      ...opts,
      headers: { ...headers, ...(opts.headers || {}) },
    })
    const data = await res.json()
    if (!res.ok) throw new Error(data?.error || `HTTP ${res.status}`)
    return data
  }
  return {
    transport: 'loopback',
    overview: async () => {
      const [status, frozen] = await Promise.all([req('/local/status'), req('/local/frozen')])
      return {
        device_info: {
          device_id: status.device_id,
          agent_did: status.device_did,
          endpoint_identity: status.device_id,
          device_role: status.enforcement_mode,
          backend_url: status.cloud_console_url,
        },
        status,
        frozen: frozen.frozen || [],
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
  return null
}
