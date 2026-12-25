import { useEffect, useState } from 'react'
import { ArrowLeft, LockKeyhole, ShieldCheck } from 'lucide-react'
import { readSession, removeSession } from '../storage'

const providerHref = (provider) =>
  `/api/shield/auth/oauth/${provider}/authorize?redirect_to=${encodeURIComponent(window.location.origin + '/')}`

export function SignIn({ back, connect, initialMode = 'login' }) {
  const [error, setError] = useState(() => readSession('shield-auth-notice'))
  const [providers, setProviders] = useState({ google: true, github: true })
  const [connectingLocal, setConnectingLocal] = useState(false)
  const isLoopback = ['127.0.0.1', 'localhost', '::1'].includes(window.location.hostname)

  useEffect(() => {
    removeSession('shield-auth-notice')
    fetch('/api/shield/auth/providers')
      .then((res) => (res.ok ? res.json() : {}))
      .then((data) => {
        if (data && typeof data.google === 'boolean') {
          setProviders({ google: Boolean(data.google), github: Boolean(data.github) })
        }
      })
      .catch(() => {})
  }, [])

  const connectLocalProxy = async () => {
    if (!connect) return
    setConnectingLocal(true)
    setError('')
    try {
      const res = await fetch('/__shield_dev/session', { method: 'POST' })
      const data = await res.json().catch(() => ({}))
      if (!res.ok || !data?.dev_proxy) {
        throw new Error(data?.error || 'Local control-plane proxy session unavailable.')
      }
      connect({
        tenant: data.tenant_id || 'tenant-a',
        token: '__shield_local_proxy__',
        baseUrl: window.location.origin,
        account: { display_name: 'Local Operator' },
      })
    } catch (err) {
      setError(err?.message || 'Unable to connect to local Shield proxy.')
    } finally {
      setConnectingLocal(false)
    }
  }

  return (
    <div className="auth-page">
      <header className="auth-nav">
        <button type="button" className="btn-quiet" onClick={back}>
          <ArrowLeft size={14} /> Back to Shield
        </button>
        <div className="row-inline" style={{ gap: 8 }}>
          <ShieldCheck size={15} style={{ color: 'var(--accent)' }} />
          <span className="small mono muted">AUTH0 PKCE · HTTPONLY COOKIE</span>
        </div>
      </header>
      <main className="auth-card-wrap">
        <div className="auth-card">
          <div className="row-inline" style={{ gap: 10 }}>
            <div className="rail-mark"><LockKeyhole size={14} /></div>
            <div>
              <h2 style={{ margin: 0, fontSize: 17 }}>
                {initialMode === 'signup' ? 'Create Shield Account' : 'Sign in to Shield'}
              </h2>
              <div className="small muted">Tenant-scoped access via Auth0 SSO.</div>
            </div>
          </div>

          {error ? <div className="banner banner-warn" style={{ marginBottom: 0 }}>{error}</div> : null}

          <div className="stack">
            {providers.google ? (
              <a href={providerHref('google')} className="btn" id="google-sso-login-btn" style={{ justifyContent: 'center', padding: '9px 12px' }}>
                Continue with Google
              </a>
            ) : null}
            {providers.github ? (
              <a href={providerHref('github')} className="btn" id="github-sso-login-btn" style={{ justifyContent: 'center', padding: '9px 12px' }}>
                Continue with GitHub
              </a>
            ) : null}
            <a href={providerHref('auth0')} className="btn btn-primary" style={{ justifyContent: 'center', padding: '9px 12px' }}>
              Continue with Email (Auth0)
            </a>
            {isLoopback && connect ? (
              <button
                type="button"
                className="btn"
                id="local-proxy-connect-btn"
                disabled={connectingLocal}
                onClick={connectLocalProxy}
                style={{ justifyContent: 'center', padding: '9px 12px' }}
              >
                {connectingLocal ? 'Connecting to local control plane…' : 'Connect via Local Control Plane (:8435)'}
              </button>
            ) : null}
          </div>

          <div className="tiny faint">
            Local cockpit sessions on <span className="mono">127.0.0.1:8788</span> bypass SSO and use the per-boot bearer token injected by the host daemon.
          </div>
        </div>
      </main>
    </div>
  )
}
