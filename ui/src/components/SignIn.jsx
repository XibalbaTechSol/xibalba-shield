import { useEffect, useState } from 'react'
import { LockKeyhole, ShieldCheck } from 'lucide-react'
import { Brand } from './Brand'
import { readSession, removeSession } from '../storage'

// Identity is Auth0-only (shared xibalba-auth0 implementation): Google and
// GitHub social connections plus Auth0's hosted email/password database
// connection. There is no local password form and no token-in-URL handling;
// the backend authorize endpoints run the PKCE code flow and set the
// HttpOnly session cookie on callback.
const providerHref = (provider) =>
  `/api/shield/auth/oauth/${provider}/authorize?redirect_to=${encodeURIComponent(window.location.origin + '/')}`

export function SignIn({ back }) {
  const [error, setError] = useState(() => readSession('shield-auth-notice'))
  const [providers, setProviders] = useState({ google: true, github: true })

  useEffect(() => {
    removeSession('shield-auth-notice')
    fetch('/api/shield/auth/providers')
      .then((res) => (res.ok ? res.json() : {}))
      .then((data) => {
        if (data && typeof data.google === 'boolean') {
          setProviders({
            google: Boolean(data.google),
            github: Boolean(data.github),
          })
        }
      })
      .catch(() => {})
  }, [])

  return (
    <main className="auth">
      <button className="auth-back" onClick={back} type="button">
        ← Back to Shield
      </button>
      <section className="auth-story">
        <Brand />
        <div className="auth-story-body">
          <p className="eyebrow">SECURE OPERATOR ACCESS</p>
          <h1>Your fleet.<br />One trusted boundary.</h1>
          <p>Sign in to view your protected devices, decisions, and evidence.</p>
        </div>
        <aside>
          <ShieldCheck aria-hidden="true" />
          <span>
            <b>Local-first authentication</b>
            <small>Your session is held in a secure cookie the browser cannot read.</small>
          </span>
        </aside>
      </section>

      <section className="auth-form">
        <div>
          <span className="lock">
            <LockKeyhole aria-hidden="true" />
          </span>

          <h2>Welcome back</h2>
          <p className="sub">Sign in with Auth0 to continue.</p>

          {(providers.google || providers.github) && (
            <div className="auth-sso-grid">
              {providers.google && (
                <a
                  href={providerHref('google')}
                  className="google-sso-btn"
                  id="google-sso-login-btn"
                >
                  <svg width="16" height="16" viewBox="0 0 24 24" aria-hidden="true">
                    <path fill="#4285F4" d="M22.56 12.25c0-.78-.07-1.53-.2-2.25H12v4.26h5.92c-.26 1.37-1.04 2.53-2.21 3.31v2.77h3.57c2.08-1.92 3.28-4.74 3.28-8.09z" />
                    <path fill="#34A853" d="M12 23c2.97 0 5.46-.98 7.28-2.66l-3.57-2.77c-.98.66-2.23 1.06-3.71 1.06-2.86 0-5.29-1.93-6.16-4.53H2.18v2.84C3.99 20.53 7.7 23 12 23z" />
                    <path fill="#FBBC05" d="M5.84 14.09c-.22-.66-.35-1.36-.35-2.09s.13-1.43.35-2.09V7.06H2.18C1.43 8.55 1 10.22 1 12s.43 3.45 1.18 4.94l2.85-2.22.81-.63z" />
                    <path fill="#EA4335" d="M12 5.38c1.62 0 3.06.56 4.21 1.64l3.15-3.15C17.45 2.09 14.97 1 12 1 7.7 1 3.99 3.47 2.18 7.06l3.66 2.84c.87-2.6 3.3-4.52 6.16-4.52z" />
                  </svg>
                  <span>Google</span>
                </a>
              )}
              {providers.github && (
                <a
                  href={providerHref('github')}
                  className="google-sso-btn github-sso-btn"
                  id="github-sso-login-btn"
                >
                  <svg width="16" height="16" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true">
                    <path d="M12 .5C5.65.5.5 5.65.5 12c0 5.09 3.29 9.4 7.86 10.92.58.11.79-.25.79-.56 0-.28-.01-1.02-.02-2-3.2.7-3.88-1.54-3.88-1.54-.52-1.33-1.28-1.69-1.28-1.69-1.05-.72.08-.7.08-.7 1.16.08 1.77 1.19 1.77 1.19 1.03 1.77 2.7 1.26 3.36.96.1-.75.4-1.26.73-1.55-2.55-.29-5.24-1.28-5.24-5.68 0-1.25.45-2.28 1.18-3.08-.12-.29-.51-1.46.11-3.04 0 0 .97-.31 3.17 1.18a11.05 11.05 0 0 1 5.78 0c2.2-1.49 3.17-1.18 3.17-1.18.62 1.58.23 2.75.11 3.04.74.8 1.18 1.83 1.18 3.08 0 4.41-2.69 5.38-5.25 5.67.41.36.78 1.06.78 2.14 0 1.55-.01 2.8-.01 3.18 0 .31.21.68.8.56A11.51 11.51 0 0 0 23.5 12C23.5 5.65 18.35.5 12 .5Z" />
                  </svg>
                  <span>GitHub</span>
                </a>
              )}
            </div>
          )}

          <div className="auth-divider">
            <span>or continue with email</span>
          </div>

          <a
            className="primary submit"
            href={`/api/shield/auth/auth0/authorize?redirect_to=${encodeURIComponent(window.location.origin + '/')}`}
          >
            <span>Continue with Email</span>
          </a>

          {error && (
            <div className="auth-error" role="alert">
              {error}
            </div>
          )}

          <small className="session-note">
            <LockKeyhole size={13} aria-hidden="true" /> HttpOnly session cookie
          </small>
        </div>
      </section>
    </main>
  )
}
