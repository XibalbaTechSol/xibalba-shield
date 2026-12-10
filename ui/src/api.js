export class ShieldApi {
  constructor(baseUrl, tenantId, adminToken) {
    this.baseUrl = String(baseUrl || window.location.origin).replace(/\/+$/, '')
    this.tenantId = String(tenantId || '').trim()
    this.adminToken = String(adminToken || '').trim()
    this.devProxy = this.adminToken === '__shield_local_proxy__'
  }

  async request(endpoint, { method = 'GET', body, tenant = true, token } = {}) {
    const url = new URL(`${this.baseUrl}${endpoint}`)
    if (tenant && this.tenantId) url.searchParams.set('tenant_id', this.tenantId)
    const headers = { Accept: 'application/json' }
    if (body !== undefined) headers['Content-Type'] = 'application/json'
    if (this.devProxy && !token) headers['X-Shield-Dev-Auth'] = '1'
    else if (token || this.adminToken) headers.Authorization = `Bearer ${token || this.adminToken}`
    // The operator session is an HttpOnly cookie this code cannot read, so it has to ride along
    // on every request. `adminToken` remains only for machine-minted tokens passed in explicitly.
    const response = await fetch(url, { method, headers, credentials: 'include', body: body === undefined ? undefined : JSON.stringify(body) })
    const payload = await response.json().catch(() => ({}))
    if (!response.ok) throw new Error(payload.error || payload.message || `${response.status} ${response.statusText}`)
    return payload
  }

  auth(path, input) { return this.request(`/api/shield/auth/${path}`, { method: 'POST', body: input, tenant: false }) }
  switchTenant(email, targetTenantId) { return this.request('/api/shield/auth/switch-tenant', { method: 'POST', body: { email, current_tenant_id: this.tenantId, target_tenant_id: targetTenantId }, tenant: false }) }
  sessions() { return this.request('/api/shield/auth/sessions') }
  authEvents(email = '') { return this.request(`/api/shield/auth/events${email ? `?email=${encodeURIComponent(email)}` : ''}`) }
  testEvents(agentId = '') { return this.request(`/api/shield/test-events${agentId ? `?agent_id=${encodeURIComponent(agentId)}` : ''}`) }
  changePassword(email, currentPassword, newPassword) { return this.request('/api/shield/auth/password', { method: 'POST', body: { tenant_id: this.tenantId, email, current_password: currentPassword, new_password: newPassword }, tenant: false }) }
  dashboard() { return this.request('/api/shield/dashboard-summary') }
  devices() { return this.request('/api/shield/devices') }
  agents() { return this.request('/api/shield/agents') }
  agentBindings(deviceId) { return this.request(`/api/shield/devices/${encodeURIComponent(deviceId)}/agent-bindings`) }
  cortexOutbox() { return this.request('/api/shield/cortex-outbox') }
  hermesStatus() { return this.request('/api/shield/hermes-status') }
  hermesDeliveries() { return this.request('/api/shield/hermes-deliveries') }
  runtimeResources() { return this.request('/api/shield/runtime-resources') }
  cortexMemories(deviceId, agentId, limit = 20) { return this.request(`/api/shield/cortex-memories?device_id=${encodeURIComponent(deviceId)}&agent_id=${encodeURIComponent(agentId)}&limit=${limit}`) }
  registerAgent(deviceId, agentId, oracleUrl = '') { return this.request('/api/shield/agents/register', { method: 'POST', body: { tenant_id: this.tenantId, device_id: deviceId, agent_id: agentId, oracle_url: oracleUrl }, tenant: false }) }
  agentBindingAction(deviceId, agentId, action) { return this.request(`/api/shield/devices/${encodeURIComponent(deviceId)}/agent-bindings/${encodeURIComponent(agentId)}/${action}`, { method: 'POST', body: { tenant_id: this.tenantId }, tenant: false }) }
  device(id) { return this.request(`/api/shield/devices/${encodeURIComponent(id)}`) }
  exporterStatus() { return this.request('/api/shield/exporter-status') }
  exporterRemediation(deviceId, action = 'retry', reason = '') { return this.request('/api/shield/exporter-remediation', { method: 'POST', body: { tenant_id: this.tenantId, device_id: deviceId, action, reason }, tenant: false }) }
  integrations() { return this.request('/api/shield/integrations') }
  settings() { return this.request('/api/shield/settings') }
  networkConfig() { return this.request('/api/shield/network/config') }
  saveNetworkConfig(config) { return this.request('/api/shield/network/config', { method: 'POST', body: { tenant_id: this.tenantId, config }, tenant: false }) }
  networkConfigChangeRequests() { return this.request('/api/shield/network/config/change-requests') }
  decideNetworkConfigChange(requestId, action, actorId = 'tenant-admin') { return this.request(`/api/shield/network/config/change-requests/${encodeURIComponent(requestId)}`, { method: 'POST', body: { tenant_id: this.tenantId, action, approver_id: actorId, actor_id: actorId }, tenant: false }) }
  saveSettings(settings) { return this.request('/api/shield/settings', { method: 'POST', body: { tenant_id: this.tenantId, settings }, tenant: false }) }
  settingsChangeRequests() { return this.request('/api/shield/settings/change-requests') }
  createSettingsChangeRequest(category, settings, requestedBy = 'tenant-admin') {
    return this.request('/api/shield/settings/change-requests', { method: 'POST', body: { tenant_id: this.tenantId, category, settings, requested_by: requestedBy }, tenant: false })
  }
  decideSettingsChangeRequest(requestId, action, actorId = 'tenant-admin') {
    return this.request(`/api/shield/settings/change-requests/${encodeURIComponent(requestId)}`, { method: 'POST', body: { tenant_id: this.tenantId, action, approver_id: actorId, actor_id: actorId }, tenant: false })
  }
  testAlert(recipient, smtpHost = '', smtpPort = '') {
    return this.request('/api/shield/test-alert', { method: 'POST', body: { tenant_id: this.tenantId, recipient, smtp_host: smtpHost, smtp_port: smtpPort }, tenant: false })
  }
  detectionQuality() { return this.request('/api/shield/detection-quality') }
  detectionQualityReport(bccMiddlewareUrl, oracleUrl = '') { return this.request('/api/shield/detection-quality/report', { method: 'POST', body: { tenant_id: this.tenantId, bcc_middleware_url: bccMiddlewareUrl, oracle_url: oracleUrl }, tenant: false }) }
  opaPolicies() { return this.request('/api/shield/opa/policies') }
  updateOpaPolicy(policyId, rego, deploy = true) {
    return this.request('/api/shield/opa/policies/update', {
      method: 'POST',
      body: { tenant_id: this.tenantId, policy_id: policyId, rego, deploy },
      tenant: false,
    })
  }
  evaluateOpa(evalInput, policy = 'smb') {
    return this.request('/api/shield/opa/evaluate', {
      method: 'POST',
      body: { tenant_id: this.tenantId, policy, input: evalInput },
      tenant: false,
    })
  }
  commissioningMetrics(deviceId = '') { return this.request(`/api/shield/commissioning-metrics${deviceId ? `?device_id=${encodeURIComponent(deviceId)}` : ''}`) }
  enforcementOutcomes(deviceId = '') { return this.request(`/api/shield/enforcement-outcomes${deviceId ? `?device_id=${encodeURIComponent(deviceId)}` : ''}`) }
  deployPolicy(deviceId, policy) { return this.request(`/api/shield/policies/${encodeURIComponent(this.tenantId)}/${encodeURIComponent(deviceId)}`, { method: 'POST', body: policy, tenant: false }) }
  policyHistory(deviceId) { return this.request(`/api/shield/policy-history?device_id=${encodeURIComponent(deviceId)}`) }
  rollbackPolicy(deviceId, historyId) { return this.request('/api/shield/policy-history/rollback', { method: 'POST', body: { tenant_id: this.tenantId, device_id: deviceId, history_id: historyId }, tenant: false }) }
  enrollDevice(deviceId, deviceRole = 'workstation') { return this.request('/api/shield/enroll', { method: 'POST', body: { tenant_id: this.tenantId, device_id: deviceId, device_role: deviceRole }, tenant: false }) }
  createIntegration(integrationId, kind, config) { return this.request('/api/shield/integrations', { method: 'POST', body: { tenant_id: this.tenantId, integration_id: integrationId, kind, config }, tenant: false }) }
  testIntegration(integrationId) { return this.request('/api/shield/integrations/test', { method: 'POST', body: { tenant_id: this.tenantId, integration_id: integrationId }, tenant: false }) }
  transactionSimulation(deviceId, intent, deviceToken) { return this.request('/api/shield/transaction-simulations', { method: 'POST', body: { ...intent, tenant_id: this.tenantId, device_id: deviceId }, tenant: false, token: deviceToken }) }
  createApproval(body) { return this.request('/api/shield/transaction-approvals', { method: 'POST', body: { ...body, tenant_id: this.tenantId }, tenant: false }) }
  consumeApproval(body) { return this.request('/api/shield/transaction-approvals/consume', { method: 'POST', body: { ...body, tenant_id: this.tenantId }, tenant: false }) }
  verifyApproval(deviceId, intentHash, deviceToken) { return this.request('/api/shield/transaction-approvals/verify', { method: 'POST', body: { tenant_id: this.tenantId, device_id: deviceId, intent_hash: intentHash }, tenant: false, token: deviceToken }) }
  responseIntents(status = '', limit = 50, offset = 0) {
    const q = new URLSearchParams()
    if (status) q.set('status', status)
    if (limit) q.set('limit', limit)
    if (offset) q.set('offset', offset)
    const qs = q.toString() ? `?${q.toString()}` : ''
    return this.request(`/api/shield/response-intents${qs}`)
  }
  submitResponseIntent(intent) {
    return this.request('/api/shield/response-intents', { method: 'POST', body: { ...intent, tenant_id: this.tenantId }, tenant: false })
  }
  approveResponse(intentHash, approverId, verdict, reason) {
    return this.request('/api/shield/response-approvals', {
      method: 'POST',
      body: { tenant_id: this.tenantId, intent_hash: intentHash, approver_id: approverId, verdict, reason },
      tenant: false,
    })
  }
  consumeResponseApproval(intentHash, execute = true) {
    return this.request('/api/shield/response-approvals/consume', {
      method: 'POST',
      body: { tenant_id: this.tenantId, intent_hash: intentHash, execute },
      tenant: false,
    })
  }
  responseLedger(limit = 50, offset = 0, status = '') {
    const q = new URLSearchParams()
    if (status) q.set('status', status)
    if (limit) q.set('limit', limit)
    if (offset) q.set('offset', offset)
    const qs = q.toString() ? `?${q.toString()}` : ''
    return this.request(`/api/shield/response-ledger${qs}`)
  }
  responseChain(intentHash) {
    return this.request(`/api/shield/response-ledger/${encodeURIComponent(intentHash)}`)
  }
  edrConnectors() {
    return this.request('/api/shield/edr/connectors')
  }
  testEdrConnector(vendor, config = {}) {
    return this.request('/api/shield/edr/connectors/test', {
      method: 'POST',
      body: { tenant_id: this.tenantId, vendor, ...config },
      tenant: false,
    })
  }
  billingStatus() {
    return this.request('/api/shield/billing')
  }
  billingUsage() {
    return this.request('/api/shield/billing/usage')
  }
  billingCheckout(planId) {
    return this.request('/api/shield/billing/checkout', {
      method: 'POST',
      body: { tenant_id: this.tenantId, plan_id: planId },
      tenant: false,
    })
  }
  billingPortal() {
    return this.request('/api/shield/billing/portal', {
      method: 'POST',
      body: { tenant_id: this.tenantId },
      tenant: false,
    })
  }
  billingSync() {
    return this.request('/api/shield/billing/sync', {
      method: 'POST',
      body: { tenant_id: this.tenantId },
      tenant: false,
    })
  }

  agent0Search(query = '', { chainId = 84532, capability = '', confinedOnly = false } = {}) {
    const q = new URLSearchParams()
    if (query) q.set('q', query)
    if (chainId) q.set('chain_id', chainId)
    if (capability) q.set('capability', capability)
    if (confinedOnly) q.set('confined_only', 'true')
    const qs = q.toString() ? `?${q.toString()}` : ''
    return this.request(`/api/shield/agent0/search${qs}`)
  }

  agent0Passport(tokenId = 10774, chainId = 84532) {
    return this.request(`/api/shield/agent0/passport?token_id=${encodeURIComponent(tokenId)}&chain_id=${encodeURIComponent(chainId)}`)
  }

  agent0Talk({ message, contextId = null, newConversation = false, agentDid = '', tokenId = 10774, chainId = 84532 } = {}) {
    return this.request('/api/shield/agent0/talk', {
      method: 'POST',
      body: {
        tenant_id: this.tenantId,
        message,
        context_id: contextId,
        newConversation,
        agent_did: agentDid,
        token_id: tokenId,
        chain_id: chainId,
      },
      tenant: false,
    })
  }

  fleet() {
    return this.request('/api/shield/fleet')
  }

  networkGraph() {
    return this.request('/api/shield/network-graph')
  }

  telemetrySettings() {
    return this.request('/api/shield/telemetry/settings')
  }

  updateTelemetrySettings(settings) {
    return this.request('/api/shield/telemetry/settings', {
      method: 'POST',
      body: { ...settings, tenant_id: this.tenantId },
      tenant: false,
    })
  }

  telemetrySpans() {
    return this.request('/api/shield/telemetry/spans')
  }

  securityScan() {
    return this.request('/api/shield/scan')
  }

  runSecurityScan(scanType = 'quick') {
    return this.request('/api/shield/scan', {
      method: 'POST',
      body: { scan_type: scanType, tenant_id: this.tenantId },
      tenant: false,
    })
  }

  aisAgents() {
    return this.request('/api/shield/ais/agents')
  }

  aisReasoning(agentId) {
    return this.request(`/api/shield/ais/agents/${encodeURIComponent(agentId)}/reasoning`)
  }

  aisHistory(agentId) {
    return this.request(`/api/shield/ais/agents/${encodeURIComponent(agentId)}/history`)
  }

  recordAisEvent(payload) {
    return this.request('/api/shield/ais/record', {
      method: 'POST',
      body: { ...payload, tenant_id: this.tenantId },
      tenant: false,
    })
  }
}


