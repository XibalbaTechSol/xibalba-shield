import { ArrowRight, ShieldCheck } from 'lucide-react'
import { Pill } from './v07/OntologyPrimitives'

export function Landing({ next }) {
  return (
    <div className="auth-page">
      <header className="auth-nav">
        <div className="row-inline" style={{ gap: 10 }}>
          <div className="rail-mark">S</div>
          <div>
            <div className="rail-title">Xibalba Shield</div>
            <div className="rail-sub">ONTOLOGY v0.7.0</div>
          </div>
        </div>
        <div className="row-inline">
          <button type="button" className="btn" onClick={() => next('login')}>Sign In</button>
          <button type="button" className="btn btn-primary" onClick={() => next('signup')}>
            Open Console <ArrowRight size={13} />
          </button>
        </div>
      </header>

      <main className="landing-hero">
        <div className="row-inline">
          <Pill tone="accent"><ShieldCheck size={12} /> Unified Cloud &amp; Local Cockpit</Pill>
          <Pill tone="muted">xibalba-ontology v0.7.0</Pill>
        </div>
        <h1>Agent-first endpoint defense.<br />One canonical fleet boundary.</h1>
        <p>
          Xibalba Shield pairs deterministic local containment with a tenant-scoped cloud control plane,
          projecting durable subjects, cryptographic DID classes, ERC-8004 passport credentials, and
          live Render Integrity Core telemetry through one unified operator interface.
        </p>
        <div className="row-inline" style={{ marginBottom: 40 }}>
          <button type="button" className="btn btn-primary" onClick={() => next('login')}>
            Sign In to Cloud Console <ArrowRight size={14} />
          </button>
          <button type="button" className="btn" onClick={() => next('signup')}>
            Create Account
          </button>
        </div>

        <div className="grid-3">
          <div className="panel" style={{ marginBottom: 0 }}>
            <div className="kpi-label">Canonical Identity</div>
            <h3 style={{ margin: '8px 0 6px', fontSize: 15 }}>Subject vs Credential</h3>
            <p className="small muted" style={{ margin: 0 }}>
              Clearly separates durable <span className="mono">SubjectId</span> agents from non-rotatable <span className="mono">LegacyKeyId</span> pointers and ERC-8004 passport credentials.
            </p>
          </div>
          <div className="panel" style={{ marginBottom: 0 }}>
            <div className="kpi-label">Unified Surface</div>
            <h3 style={{ margin: '8px 0 6px', fontSize: 15 }}>Cloud + Local Cockpit</h3>
            <p className="small muted" style={{ margin: 0 }}>
              One React bundle serves both the tenant control plane and the loopback <span className="mono">127.0.0.1:8788</span> break-glass cockpit.
            </p>
          </div>
          <div className="panel" style={{ marginBottom: 0 }}>
            <div className="kpi-label">Honest Telemetry</div>
            <h3 style={{ margin: '8px 0 6px', fontSize: 15 }}>Live Integrity Core</h3>
            <p className="small muted" style={{ margin: 0 }}>
              Direct backend proxies to Render Oracle and BCC Middleware with explicit 429/503 classification and zero fabricated statuses.
            </p>
          </div>
        </div>
      </main>
    </div>
  )
}
