// Canonical xibalba-ontology v0.7.0 module for Xibalba Shield UI.
// Mirrors xibalba_ontology/namespaces.py, integrity-core.ttl, scope.ttl,
// memory.ttl, and telemetry.ttl. Never mints new xb: terms or invents status.

export const ONTOLOGY_VERSION = '0.7.0'

export const SUBJECT_DID_RE = /^did:integrity:agent:[a-z2-7]{26}$/
export const LEGACY_KEY_DID_RE = /^did:integrity:[0-9a-f]{64}$/

export const DID_CLASSES = {
  SubjectId: {
    id: 'SubjectId',
    label: 'SubjectId',
    detail: 'Durable logical-agent DID (survives key rotation)',
    tone: 'ok',
    rotatable: true,
  },
  LegacyKeyId: {
    id: 'LegacyKeyId',
    label: 'LegacyKeyId',
    detail: 'Key-derived DID (non-rotatable)',
    tone: 'warn',
    rotatable: false,
  },
  Unknown: {
    id: 'Unknown',
    label: 'Unclassified DID',
    detail: 'Does not match v0.7 SubjectId or LegacyKeyId pattern',
    tone: 'muted',
    rotatable: null,
  },
}

export function classifyDid(did, explicitClass = null) {
  const raw = String(explicitClass || '').trim()
  if (raw === 'SubjectId' || raw === 'DidClassSubject') return DID_CLASSES.SubjectId
  if (raw === 'LegacyKeyId' || raw === 'DidClassKey') return DID_CLASSES.LegacyKeyId
  const value = String(did || '').trim()
  if (SUBJECT_DID_RE.test(value)) return DID_CLASSES.SubjectId
  if (LEGACY_KEY_DID_RE.test(value)) return DID_CLASSES.LegacyKeyId
  return DID_CLASSES.Unknown
}

export const BINDING_STATES = {
  BindingVerified: { id: 'BindingVerified', label: 'BindingVerified', short: 'Verified', tone: 'ok' },
  BindingPending: { id: 'BindingPending', label: 'BindingPending', short: 'Pending', tone: 'warn' },
  BindingRevoked: { id: 'BindingRevoked', label: 'BindingRevoked', short: 'Revoked', tone: 'err' },
}

export function normalizeBindingState(raw) {
  const key = String(raw || '').trim().toLowerCase().split(/[#/:]/).pop()
  if (key === 'verified' || key === 'bindingverified') return BINDING_STATES.BindingVerified
  if (key === 'revoked' || key === 'bindingrevoked' || key === 'transfer_conflict' || key === 'transferconflict') {
    return BINDING_STATES.BindingRevoked
  }
  return BINDING_STATES.BindingPending
}

export function formatPassportKey(cred) {
  if (!cred) return ''
  const state = normalizeBindingState(cred.binding_state || cred.binding_status)
  return `#${cred.token_id} · c${cred.chain_id} · ${state.short}`
}

export const LIVENESS_STATES = {
  LivenessActive: { id: 'LivenessActive', label: 'active', canonical: 'LivenessActive', tone: 'ok' },
  LivenessEnforcing: { id: 'LivenessEnforcing', label: 'enforcing', canonical: 'LivenessEnforcing', tone: 'ok' },
  LivenessIdle: { id: 'LivenessIdle', label: 'idle', canonical: 'LivenessIdle', tone: 'accent' },
  LivenessQuarantined: { id: 'LivenessQuarantined', label: 'quarantined', canonical: 'LivenessQuarantined', tone: 'err' },
  LivenessUnknown: { id: 'LivenessUnknown', label: 'unknown (not observed)', canonical: 'LivenessUnknown', tone: 'muted' },
}

// Absence of an observed liveness signal MUST render as Unknown, never Active.
export function normalizeLiveness(raw) {
  const key = String(raw || '').trim().toLowerCase().split(/[#/:]/).pop()
  if (key === 'active' || key === 'livenessactive') return LIVENESS_STATES.LivenessActive
  if (key === 'enforcing' || key === 'livenessenforcing') return LIVENESS_STATES.LivenessEnforcing
  if (key === 'idle' || key === 'livenessidle') return LIVENESS_STATES.LivenessIdle
  if (key === 'quarantined' || key === 'livenessquarantined') return LIVENESS_STATES.LivenessQuarantined
  return LIVENESS_STATES.LivenessUnknown
}

export const REGISTRATION_STATES = {
  RegistrationStateRegistered: {
    id: 'RegistrationStateRegistered',
    label: 'registered',
    tone: 'ok',
  },
  RegistrationStatePendingVerification: {
    id: 'RegistrationStatePendingVerification',
    label: 'pending verification',
    tone: 'warn',
  },
  RegistrationStateExpired: {
    id: 'RegistrationStateExpired',
    label: 'expired',
    tone: 'err',
  },
  Unregistered: {
    id: 'Unregistered',
    label: 'not registered',
    tone: 'muted',
  },
}

export function normalizeRegistrationState(raw, oracleRegistered = null) {
  const key = String(raw || '').trim().toLowerCase().split(/[#/:]/).pop()
  if (key === 'registered' || key === 'registrationstateregistered' || key === 'verified') {
    return REGISTRATION_STATES.RegistrationStateRegistered
  }
  if (
    key === 'pending'
    || key === 'pending_verification'
    || key === 'pendingverification'
    || key === 'registrationstatependingverification'
  ) {
    return REGISTRATION_STATES.RegistrationStatePendingVerification
  }
  if (key === 'expired' || key === 'registrationstateexpired') {
    return REGISTRATION_STATES.RegistrationStateExpired
  }
  if (oracleRegistered === true) return REGISTRATION_STATES.RegistrationStateRegistered
  return REGISTRATION_STATES.Unregistered
}

export const DEPLOYMENT_SCOPES = {
  DedicatedLocal: { id: 'DedicatedLocal', label: 'DedicatedLocal', short: 'Local', tone: 'accent' },
  SharedCloud: { id: 'SharedCloud', label: 'SharedCloud', short: 'Cloud', tone: 'ok' },
  TenantSoftware: { id: 'TenantSoftware', label: 'TenantSoftware', short: 'Tenant', tone: 'muted' },
}

export function normalizeDeploymentScope(raw) {
  const key = String(raw || '').trim().toLowerCase().split(/[#/:]/).pop()
  if (key === 'dedicatedlocal' || key === 'dedicated_local' || key === 'local') return DEPLOYMENT_SCOPES.DedicatedLocal
  if (key === 'sharedcloud' || key === 'shared_cloud' || key === 'cloud') return DEPLOYMENT_SCOPES.SharedCloud
  if (key === 'tenantsoftware' || key === 'tenant_software') return DEPLOYMENT_SCOPES.TenantSoftware
  return { id: raw || 'Unknown', label: raw || 'not reported', short: raw || 'Unknown', tone: 'muted' }
}

export const HARNESS_LABELS = {
  antigravity: 'Antigravity',
  antigravityharness: 'Antigravity',
  'claude-code': 'Claude Code',
  claudecode: 'Claude Code',
  claudecodeharness: 'Claude Code',
  codex: 'Codex',
  codexharness: 'Codex',
  hermes: 'Hermes',
  hermesharness: 'Hermes',
  daemon: 'Daemon',
  daemonharness: 'Daemon',
  custom: 'Custom',
  customharness: 'Custom',
}

export function formatHarness(raw) {
  if (!raw) return 'not reported'
  const key = String(raw).trim().toLowerCase().split(/[#/:]/).pop()
  return HARNESS_LABELS[key] || String(raw)
}

export const ROLE_LABELS = {
  orchestrator: 'Orchestrator',
  orchestratorrole: 'Orchestrator',
  'engineering harness': 'Engineering Harness',
  engineering_harness: 'Engineering Harness',
  engineeringharnessrole: 'Engineering Harness',
  'endpoint enforcer': 'Endpoint Enforcer',
  endpoint_enforcer: 'Endpoint Enforcer',
  endpointenforcerrole: 'Endpoint Enforcer',
  'cloud reasoner': 'Cloud Reasoner',
  cloud_reasoner: 'Cloud Reasoner',
  cloudreasonerrole: 'Cloud Reasoner',
  'domain agent': 'Domain Agent',
  domain_agent: 'Domain Agent',
  domainagentrole: 'Domain Agent',
  'quant agent': 'Quant Agent',
  quant_agent: 'Quant Agent',
  quantagentrole: 'Quant Agent',
}

export function formatRole(raw) {
  if (!raw) return 'not reported'
  const key = String(raw).trim().toLowerCase().split(/[#/:]/).pop()
  return ROLE_LABELS[key] || String(raw)
}

export const CONTROL_ZONES = {
  GreenZone: { id: 'GreenZone', label: 'GreenZone', ceiling: 'Execute', rank: 2, tone: 'ok' },
  YellowZone: { id: 'YellowZone', label: 'YellowZone', ceiling: 'Draft', rank: 1, tone: 'warn' },
  RedZone: { id: 'RedZone', label: 'RedZone', ceiling: 'Read', rank: 0, tone: 'err' },
  Unknown: { id: 'Unknown', label: 'Unscored', ceiling: '—', rank: -1, tone: 'muted' },
}

export function controlZoneSpec(raw) {
  const key = String(raw || '').trim().toLowerCase().split(/[#/:]/).pop()
  if (key === 'green' || key === 'greenzone') return CONTROL_ZONES.GreenZone
  if (key === 'yellow' || key === 'yellowzone') return CONTROL_ZONES.YellowZone
  if (key === 'red' || key === 'redzone') return CONTROL_ZONES.RedZone
  return CONTROL_ZONES.Unknown
}

export const ANCHOR_STATES = {
  AnchorStateAnchored: { id: 'AnchorStateAnchored', label: 'anchored', tone: 'ok' },
  AnchorStatePending: { id: 'AnchorStatePending', label: 'pending', tone: 'warn' },
  AnchorStateFailed: { id: 'AnchorStateFailed', label: 'failed', tone: 'err' },
}

export function normalizeAnchorState(raw) {
  const key = String(raw || '').trim().toLowerCase().split(/[#/:]/).pop()
  if (key === 'anchored' || key === 'anchorstateanchored') return ANCHOR_STATES.AnchorStateAnchored
  if (key === 'failed' || key === 'anchorstatefailed') return ANCHOR_STATES.AnchorStateFailed
  return ANCHOR_STATES.AnchorStatePending
}

export const UPSTREAM_STATES = {
  online: { label: 'Online', tone: 'ok' },
  degraded: { label: 'Degraded', tone: 'warn' },
  rate_limited: { label: 'Rate-limited (429)', tone: 'warn' },
  suspended: { label: 'Suspended (503)', tone: 'err' },
  auth_required: { label: 'Auth required', tone: 'warn' },
  offline: { label: 'Offline', tone: 'err' },
  not_found: { label: 'Not found', tone: 'muted' },
  unknown: { label: 'Checking', tone: 'muted' },
}

export function upstreamStateMeta(state) {
  return UPSTREAM_STATES[String(state || 'unknown').toLowerCase()] || UPSTREAM_STATES.unknown
}

export function hasIdentityConflict(agent) {
  if (!agent) return false
  if (agent.identity_conflict === true) return true
  return Array.isArray(agent.hosts) && agent.hosts.length > 1
}

export function splitRealAndSynthetic(agents = []) {
  const real = []
  const synthetic = []
  for (const agent of agents) {
    if (agent?.synthetic) synthetic.push(agent)
    else real.push(agent)
  }
  return { real, synthetic }
}

export function shortId(value, head = 12, tail = 6) {
  const text = String(value || '').trim()
  if (!text) return '—'
  if (text.length <= head + tail + 3) return text
  return `${text.slice(0, head)}…${text.slice(-tail)}`
}

export function formatTimeAgo(iso) {
  if (!iso) return 'not observed'
  const ts = Date.parse(iso)
  if (!Number.isFinite(ts)) return String(iso)
  const diffSec = Math.max(0, Math.floor((Date.now() - ts) / 1000))
  if (diffSec < 60) return `${diffSec}s ago`
  if (diffSec < 3600) return `${Math.floor(diffSec / 60)}m ago`
  if (diffSec < 86400) return `${Math.floor(diffSec / 3600)}h ago`
  return `${Math.floor(diffSec / 86400)}d ago`
}

export function allErc8004Credentials(agent) {
  if (!agent) return []
  const list = Array.isArray(agent.erc8004_identities) ? agent.erc8004_identities.filter(Boolean) : []
  if (list.length > 0) return list
  return agent.erc8004 ? [agent.erc8004] : []
}
