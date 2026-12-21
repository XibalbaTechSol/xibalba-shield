import type { Page } from '@playwright/test'

/* The Shield control-plane fixture, extracted from runtime-health.spec.ts so the
 * design-system audit renders the same populated console: event cards, badges,
 * tables, the responder interface and the Hermes form. A thin `{}` stub leaves
 * most of those surfaces unrendered, which would let a conformance sweep pass
 * over surfaces it never actually looked at. */

export async function stubShieldApi(page: Page, theme?: 'command-center' | 'light') {
  // The event stream shows the last 24 hours by default, so decision times must be relative to now. (Fixed 2026-09-08 dates
  // made this test fail from the day after they were written.) The exporter's last_event_at below stays a fixed string: the
  // posture panel prints it verbatim and does not window it.
  const decisionTime = (secondsAgo: number) => new Date(Date.now() - secondsAgo * 1000).toISOString()
  await page.addInitScript(() => {
    sessionStorage.setItem('shield-session', '1')
    sessionStorage.setItem('shield-real-only', 'true')
    sessionStorage.setItem('shield-connection', JSON.stringify({
      baseUrl: window.location.origin,
      tenant: 'tenant-a',
      token: 'test-token',
    }))
  })
  if (theme) await page.addInitScript((t) => sessionStorage.setItem('shield-console-theme', t), theme)

  await page.route('**/api/shield/**', async (route) => {
    const path = new URL(route.request().url()).pathname
    if (path === '/api/shield/settings' && route.request().method() === 'POST') {
      const body = route.request().postDataJSON() as { settings?: { hermesMaxBatch?: number } }
      if ((body.settings?.hermesMaxBatch || 0) > 10) {
        await route.fulfill({ status: 422, contentType: 'application/json', body: JSON.stringify({ error: 'hermesMaxBatch must be between 1 and 10' }) })
        return
      }
      await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ settings: body.settings || {} }) })
      return
    }
    if (path === '/api/shield/billing/checkout' && route.request().method() === 'POST') {
      await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ url: 'https://checkout.stripe.com/c/pay/cs_test_mock' }) })
      return
    }
    if (path === '/api/shield/billing/portal' && route.request().method() === 'POST') {
      await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ url: 'https://billing.stripe.com/p/session/mock' }) })
      return
    }
    if (path === '/api/shield/billing/sync' && route.request().method() === 'POST') {
      await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ synced: true, quantity: 1, changed: false }) })
      return
    }
    const responses: Record<string, unknown> = {
      '/api/shield/dashboard-summary': {
        decisions_by_action: {},
        device_count: 1,
        devices: [
          { device_id: 'synthetic', synthetic: 1 },
          { device_id: 'live-device', synthetic: 0 },
        ],
        latest_decisions: [{
          received_at: decisionTime(60),
          decision: {
            device_id: 'live-device',
            decision: { action: 'deny', severity: 'medium', reason: 'Live process decision' },
            event_ref: { class: 'process_activity', event_id: 'evt-live-1' },
          },
        }, {
          received_at: decisionTime(61),
          decision: {
            device_id: 'live-device',
            decision: { action: 'contained', severity: 'medium', reason: 'Contained shadow workload' },
            event_ref: { class: 'process_activity', event_id: 'evt-live-2' },
          },
        }, {
          received_at: decisionTime(62),
          decision: {
            device_id: 'live-device',
            decision: { action: 'escalate', severity: 'high', reason: 'Sensitive write requires review' },
            event_ref: { class: 'process_activity', event_id: 'evt-live-3' },
          },
        }, {
          received_at: decisionTime(63),
          decision: {
            device_id: 'live-device',
            decision: { action: 'allowed', severity: 'low', reason: 'Authenticated execution' },
            event_ref: { class: 'process_activity', event_id: 'evt-live-4' },
          },
        }, {
          received_at: decisionTime(64),
          decision: {
            device_id: 'live-device',
            decision: { action: 'log_only', severity: 'low', reason: 'Routine observation' },
            event_ref: { class: 'process_activity', event_id: 'evt-live-5' },
          },
        }],
        exporter_status: [],
      },
      '/api/shield/devices': {
        devices: [
          { device_id: 'synthetic', synthetic: 1 },
          { device_id: 'live-device', synthetic: 0, status: 'protected' },
        ],
      },
      '/api/shield/enforcement-outcomes': { enforcement_outcomes: [] },
      '/api/shield/mesh/status': {
        ok: true,
        tenant_id: 'tenant-a',
        antibodies: 6,
        reporters: 4,
        promotions: 1,
        retracted: 0,
        bundles: 1,
        latest_bundle: {
          bundle_id: 'bnd-0001',
          version: 1,
          bundle_hash: 'sha256:mesh-bundle-1',
          signer_key_id: 'mesh-root-1',
          created_at: '2026-12-20T10:00:00Z',
          expires_at: '2027-01-19T10:00:00Z',
        },
        active_promotions: [
          { rule_id: 'mesh-r-0001', descriptor_hash: 'a'.repeat(64), approved_by: 'operator@example', created_at: '2026-12-20T10:00:00Z' },
        ],
      },
      '/api/shield/mesh/queue': {
        ok: true,
        candidates: [{
          tenant_id: 'tenant-a',
          descriptor_hash: 'b'.repeat(64),
          reporter_count: 3,
          weighted_reporters: 3,
          sources: ['tier1'],
          antibody_ids: ['c'.repeat(64)],
          label: 'malicious',
          behavior_class: 'reverse_shell',
          eligible: true,
          reason: 'quorum met with strong evidence',
        }],
      },
      '/api/shield/mesh/promote': {
        ok: true,
        rule: {
          rule_id: 'mesh-r-0002',
          match: { behavior_class: 'reverse_shell' },
          action: 'escalate',
          severity: 'medium',
          confidence: 0.7,
          provenance: { antibody_ids: ['c'.repeat(64)], reporter_count: 3, tenants: 1, sources: ['tier1'] },
        },
        bundle: { bundle_id: 'bnd-0002', version: 2 },
      },
      '/api/shield/mesh/retract': { ok: true, bundle: { bundle_id: 'bnd-0003', version: 3 } },
      '/api/shield/exporter-status': {
        exporter_status: [
          { device_id: 'synthetic', status: { sensors: { attached: false } } },
          { device_id: 'live-device', status: {
            policy: { healthy: true, active_policy_hash: 'sha256:test' },
            opa: { healthy: true },
            sensors: {
              attached: true,
              attach_mode: 'privileged-helper',
              last_event_at: '2026-09-08T19:44:16Z',
              lost_events: 0,
            },
            exporter: { export_failures: 0, spool_pending: 0 },
            /* Deliberately disagrees with the literals the Posture panels used to print
               ("DID readback pending", and a table claiming freeze_cgroup needed "2 missing
               proofs · runtime probe · device identity"). freeze_cgroup is ready here and
               kill_process is short exactly one named proof, so an assertion on those strings
               can only pass if the panel reads this payload. Revert the panel to literals and
               the runtime-health spec fails. */
            did_preflight: { did_loaded: true, oracle_configured: true, oracle_reachable: false, bcc_middleware_reachable: false },
            responders: {
              capabilities: { freeze_process: true, freeze_cgroup: true, kill_process: false, block_flow: false },
              readiness: {
                ready: { freeze_cgroup: true, kill_process: false, block_flow: false },
                missing: { kill_process: ['operator_approval'], block_flow: ['kernel_probe_verified', 'policy_signature_verified'] },
              },
            },
          } },
        ],
      },
      '/api/shield/integrations': { integrations: [] },
      '/api/shield/detection-quality': { detection_quality: [] },
      '/api/shield/test-events': { test_events: [] },
      '/api/shield/cortex-outbox': { outbox: { pending: 0, dead_letter: 0 } },
      '/api/shield/hermes-status': { hermes: { health: 'healthy', healthy: true, transport: 'local-spool', pending: 2, acknowledged_total: 11, dead_letters: 0, agent_id: 'did:integrity:test' } },
      '/api/shield/settings': { settings: { hermesEnabled: true, hermesAnalysisOnly: true, hermesRedactionMode: 'strict', hermesEventScope: 'all', hermesMaxBatch: 10, hermesSpoolMaxBytes: 16777216 } },
      '/api/shield/billing': {
        tenant_id: 'tenant-a',
        billing_configured: true,
        plan: {
          tenant_id: 'tenant-a',
          plan_id: 'free',
          status: 'active',
          period_start: '2026-11-01T00:00:00Z',
          period_end: '2026-12-01T00:00:00Z',
          trial_end: null,
          created_at: '2026-11-01T00:00:00Z',
          updated_at: '2026-11-01T00:00:00Z',
        },
        plans: {
          free: {
            id: 'free',
            name: 'Free',
            per_device_monthly_cents: 0,
            included_decisions_per_device: 5000,
            overage_cents_per_1k: null,
            max_devices: 2,
            zone_enforce: false,
          },
          pro: {
            id: 'pro',
            name: 'Pro',
            per_device_monthly_cents: 1200,
            included_decisions_per_device: 25000,
            overage_cents_per_1k: 40,
            max_devices: null,
            zone_enforce: true,
          },
          team: {
            id: 'team',
            name: 'Team',
            per_device_monthly_cents: 2000,
            included_decisions_per_device: 100000,
            overage_cents_per_1k: 25,
            max_devices: null,
            zone_enforce: true,
          },
        },
        has_billing_account: true,
        trial_available: true,
        seats: 1,
        billed_seats: 1,
      },
      '/api/shield/billing/usage': {
        tenant_id: 'tenant-a',
        plan_id: 'free',
        status: 'active',
        as_of: '2026-11-14T01:00:00Z',
        period: {
          start: '2026-11-01T00:00:00Z',
          end: '2026-12-01T00:00:00Z',
          basis: 'calendar_month',
        },
        in_trial: false,
        seats: 1,
        included_per_device: 5000,
        included: 5000,
        totals: {
          billable: 1200,
          excluded_mask: 45,
          excluded_fault: 0,
        },
        remaining: 3800,
        overage_decisions: 0,
        overage_accrued_cents: 0,
        overage_cents_per_1k: null,
        devices: [
          {
            device_id: 'device-test-01',
            billable: 1200,
            excluded_mask: 45,
            excluded_fault: 0,
            reports: 3,
          },
        ],
        gaps: [],
      },
    }
    await route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(responses[path] || {}) })
  })
}
