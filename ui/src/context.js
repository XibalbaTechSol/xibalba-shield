// Unified UI context: the same React bundle is served by the cloud backend
// (Render, tenant-scoped) and by the loopback cockpit on 127.0.0.1:8788
// (single-device, per-boot bearer). Context decides which views/capabilities
// the shell shows; it never grants authorization — the local server still
// requires its bearer token for every /local/* action.
//
// Detected mode comes from who served the page (server bootstrap), not from
// the hostname alone: Vite dev on a loopback port talks to the cloud-shaped
// backend and must not be misread as the cockpit. The manual override is a
// dev-convenience view preference, stored per-origin; it cannot elevate
// capabilities (see `localActions`, keyed to the detected server).
import { readSession, writeSession, removeSession } from './storage'

export const CONTEXT_STORAGE_KEY = 'shield-ui-context'
export const CONTEXT_MODES = ['auto', 'cloud', 'local']

// Views kept in local (cockpit subset) mode. Cloud-only surfaces (billing,
// mesh, commissioning, OPA fleet deploy, scanning, evidence ledger) are
// hidden here; local-only features are merged into these views' panels.
export const LOCAL_VIEW_IDS = ['overview', 'agents', 'network', 'response', 'graph', 'settings']

export function isLoopbackHostname(hostname) {
  return ['localhost', '127.0.0.1', '[::1]', '::1'].includes(hostname) || hostname.startsWith('127.')
}

export function readBootstrap() {
  try {
    return {
      context: window.__SHIELD_UI_CONTEXT__ || {},
      localApi: window.__SHIELD_LOCAL_API__ || null,
    }
  } catch {
    return { context: {}, localApi: null }
  }
}

export function detectContextMode(bootstrap, loc) {
  const { context, localApi } = bootstrap || readBootstrap()
  if (context.mode === 'local' || localApi) return 'local'
  if (context.mode === 'cloud') return 'cloud'
  try {
    const { hostname, port } = loc || window.location
    if (isLoopbackHostname(hostname) && String(port) === '8788') return 'local'
  } catch { /* fall through to cloud */ }
  return 'cloud'
}

export function getContextOverride() {
  const value = readSession(CONTEXT_STORAGE_KEY, 'auto')
  return CONTEXT_MODES.includes(value) ? value : 'auto'
}

export function setContextOverride(value) {
  const mode = CONTEXT_MODES.includes(value) ? value : 'auto'
  if (mode === 'auto') removeSession(CONTEXT_STORAGE_KEY)
  else writeSession(CONTEXT_STORAGE_KEY, mode)
  return mode
}

export function resolveUiContext() {
  const bootstrap = readBootstrap()
  const detectedMode = detectContextMode(bootstrap)
  const override = getContextOverride()
  const effectiveMode = override === 'auto' ? detectedMode : override
  const localActions = detectedMode === 'local'
    && Boolean(bootstrap.localApi?.token || bootstrap.context?.features?.localActions)
  return {
    detectedMode,
    effectiveMode,
    override,
    isLocalDetected: detectedMode === 'local',
    isLocalEffective: effectiveMode === 'local',
    localActions,
    deviceId: bootstrap.context.deviceId || bootstrap.context.device_id || '',
    cloudUrl: bootstrap.context.cloudUrl || bootstrap.context.cloud_url || '',
  }
}
