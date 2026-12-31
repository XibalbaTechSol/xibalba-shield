import { useEffect, useState } from 'react'
import { ArrowLeft, LockKeyhole, ShieldCheck } from 'lucide-react'
import { readSession, removeSession } from '../storage'

const providerHref = (provider) => {
  const redirect = encodeURIComponent(window.location.origin + '/')
  if (provider === 'auth0') {
    return `/api/shield/auth/auth0/authorize?redirect_to=${redirect}`
  }
  return `/api/shield/auth/oauth/${provider}/authorize?redirect_to=${redirect}`
}

export function SignIn({ back, connect, initialMode = 'login' }) {
  const [error, setError] = useState(() => readSession('shield-auth-notice'))
  const [providers, setProviders] = useState({ google: true, github: true, auth0: true })
  const [providerStatus, setProviderStatus] = useState('checking')
  const [connectingLocal, setConnectingLocal] = useState(false)
  const isLoopback = ['127.0.0.1', 'localhost', '::1'].includes(window.location.hostname)

  useEffect(() => {
    removeSession('shield-auth-notice')
    try {
      const params = new URLSearchParams(window.location.search)
      const authErr = params.get('auth0_error') || params.get('error')
      if (authErr) {
        setError(`Auth0 sign-in error: ${params.get('error_description') || authErr}`)
        window.history.replaceState(null, '', window.location.pathname + window.location.hash)
      }
    } catch { /* ignore URL parse issues */ }
    fetch('/api/shield/auth/providers')
      .then((res) => (res.ok ? res.json() : null))
      .then((data) => {
        if (data && typeof data === 'object') {
          setProviders({
            google: data.google !== false,
            github: data.github !== false,
            auth0: data.auth0 !== false,
          })
          setProviderStatus(data.auth0 === false ? 'unconfigured' : 'ready')
        } else {
          setProviderStatus('unavailable')
        }
      })
      .catch(() => setProviderStatus('unavailable'))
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
            Auth0 broker: <span className="mono">{providerStatus}</span> · Local cockpit sessions on <span className="mono">127.0.0.1:8788</span> bypass SSO and use the per-boot bearer token injected by the host daemon.
          </div>
        </div>
      </main>
    </div>
  )
}
