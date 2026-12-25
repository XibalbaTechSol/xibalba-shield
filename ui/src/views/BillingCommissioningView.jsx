import { RefreshCw } from 'lucide-react'
import { EmptyState, KpiCard, Pill } from '../components/v07/OntologyPrimitives'

export function BillingCommissioningView({ billing, quality, commissioning, onRefresh, onOpenPortal }) {
  const latestQ = Array.isArray(quality?.reports)
    ? quality.reports[0]?.quality?.aggregate
    : Array.isArray(quality)
      ? quality[0]?.quality?.aggregate
      : null

  return (
    <div>
      <div className="view-head">
        <div>
          <h2>Commissioning &amp; Billing</h2>
          <p>Detection quality scorecard, commissioning evidence, plan entitlements, and seat usage.</p>
        </div>
        <div className="view-actions">
          {onOpenPortal ? (
            <button type="button" className="btn btn-primary btn-sm" onClick={onOpenPortal}>
              Manage Billing Portal
            </button>
          ) : null}
          <button type="button" className="btn btn-sm" onClick={onRefresh}>
            <RefreshCw size={12} /> Refresh
          </button>
        </div>
      </div>

      <div className="kpi-grid">
        <KpiCard label="Detection Rate (ADR)" value={latestQ?.shield_adr != null ? `${(latestQ.shield_adr * 100).toFixed(1)}%` : '—'} />
        <KpiCard label="Precision" value={latestQ?.precision != null ? `${(latestQ.precision * 100).toFixed(1)}%` : '—'} />
        <KpiCard label="False Positive Rate" value={latestQ?.blocking_false_positive_rate != null ? `${(latestQ.blocking_false_positive_rate * 100).toFixed(1)}%` : '—'} />
        <KpiCard label="Mean Time to Contain" value={latestQ?.mean_time_to_contain_sec != null ? `${Number(latestQ.mean_time_to_contain_sec).toFixed(2)}s` : '—'} />
      </div>

      <div className="grid-2">
        <section className="panel" style={{ marginBottom: 0 }}>
          <div className="panel-head">
            <h3>Plan &amp; Entitlements</h3>
            <Pill tone="accent">{billing?.plan?.name || billing?.plan_id || 'unknown'}</Pill>
          </div>
          {billing ? (
            <pre className="pre-json">{JSON.stringify(billing, null, 2)}</pre>
          ) : (
            <EmptyState title="Billing state unavailable" description="Control plane did not return plan details for this tenant." />
          )}
        </section>
        <section className="panel" style={{ marginBottom: 0 }}>
          <div className="panel-head"><h3>Commissioning Metrics</h3></div>
          {commissioning ? (
            <pre className="pre-json">{JSON.stringify(commissioning, null, 2)}</pre>
          ) : (
            <EmptyState title="No commissioning metrics" description="Run commissioning checks on enrolled devices to populate metrics." />
          )}
        </section>
      </div>
    </div>
  )
}
