import { useEffect, useState } from 'react'
import { ArrowLeft, LockKeyhole, ShieldCheck } from 'lucide-react'
import { readSession, removeSession } from '../storage'

const providerHref = (provider) =>
  `/api/shield/auth/oauth/${provider}/authorize?redirect_to=${encodeURIComponent(window.location.origin + '/')}`

export function SignIn({ back, initialMode = 'login' }) {
  const [error] = useState(() => readSession('shield-auth-notice'))
  const [providers, setProviders] = useState({ google: true, github: true })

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
          </div>

          <div className="tiny faint">
            Local cockpit sessions on <span className="mono">127.0.0.1:8788</span> bypass SSO and use the per-boot bearer token injected by the host daemon.
          </div>
        </div>
      </main>
    </div>
  )
}
