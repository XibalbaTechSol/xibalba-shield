import { useEffect, useState } from 'react'
import { ArrowLeft, ShieldCheck } from 'lucide-react'
import { readSession } from '../storage'

export function DevicePair({ code: initialCode = '', onDone, onSignInRequired }) {
  const [code, setCode] = useState(() => {
    if (initialCode) return initialCode
    try {
      const hash = window.location.hash || ''
      if (hash.includes('code=')) {
        return hash.split('code=')[1].split('&')[0]
      }
      const params = new URLSearchParams(window.location.search)
      return params.get('code') || ''
    } catch {
      return ''
    }
  })

  const [pairInfo, setPairInfo] = useState(null)
  const [loading, setLoading] = useState(Boolean(code))
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [approved, setApproved] = useState(false)
  const [signedIn, setSignedIn] = useState(Boolean(readSession('shield-session')))

  useEffect(() => {
    fetch('/api/shield/auth/me', { credentials: 'include' })
      .then((res) => setSignedIn(res.ok))
      .catch(() => setSignedIn(false))
  }, [])

  useEffect(() => {
    if (!code) {
      setLoading(false)
      return
    }
    setLoading(true)
    setError('')
    fetch(`/api/shield/device/pair/${encodeURIComponent(code)}`, { credentials: 'include' })
      .then((res) => {
        if (!res.ok) throw new Error('Pairing request not found or expired')
        return res.json()
      })
      .then((data) => {
        setPairInfo(data)
        if (data.status === 'approved') setApproved(true)
        else if (data.status === 'expired') {
          setError('This pairing request has expired. Please run shield install or shield pair again.')
        }
      })
      .catch((err) => setError(err instanceof Error ? err.message : String(err)))
      .finally(() => setLoading(false))
  }, [code])

  const handleApprove = async () => {
    if (!code) return
    setBusy(true)
    setError('')
    try {
      const response = await fetch(`/api/shield/device/pair/${encodeURIComponent(code)}/approve`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        credentials: 'include',
        body: JSON.stringify({}),
      })
      const payload = await response.json().catch(() => ({}))
      if (!response.ok) throw new Error(payload.error || 'Failed to authorize device')
      setApproved(true)
      if (payload.callback_url) {
        try {
          const callbackTarget = new URL(payload.callback_url)
          const loopback = ['127.0.0.1', 'localhost', '[::1]', '::1'].includes(callbackTarget.hostname)
          if (callbackTarget.protocol === 'http:' && loopback && !callbackTarget.username && !callbackTarget.password) {
            fetch(callbackTarget.toString(), { mode: 'no-cors' }).catch(() => {})
          }
        } catch {
          /* ignore malformed callback */
        }
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err))
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="auth-page">
      <header className="auth-nav">
        <button type="button" className="btn-quiet" onClick={onDone}>
          <ArrowLeft size={14} /> Back
        </button>
        <div className="row-inline" style={{ gap: 8 }}>
          <ShieldCheck size={15} style={{ color: 'var(--accent)' }} />
          <span className="small mono muted">RFC 8628 DEVICE PAIRING</span>
        </div>
      </header>
      <main className="auth-card-wrap">
        <div className="auth-card">
          <h2 style={{ margin: 0, fontSize: 17 }}>Authorize Endpoint Device</h2>
          <p className="small muted" style={{ margin: 0 }}>
            Bind a local Shield endpoint daemon to your tenant account.
          </p>
          <label className="field">
            <span>Pairing Code</span>
            <input
              type="text"
              className="mono"
              value={code}
              onChange={(e) => setCode(e.target.value)}
              placeholder="Enter device code…"
            />
          </label>
          {loading ? <div className="small muted">Looking up pairing request…</div> : null}
          {error ? <div className="banner banner-err" style={{ marginBottom: 0 }}>{error}</div> : null}
          {pairInfo ? (
            <div className="panel-inset small stack" style={{ gap: 4 }}>
              <div>Device: <span className="mono">{pairInfo.device_id || pairInfo.hostname || code}</span></div>
              <div>Status: <span className="mono">{pairInfo.status || 'pending'}</span></div>
            </div>
          ) : null}
          {!signedIn ? (
            <button type="button" className="btn btn-primary" onClick={onSignInRequired}>
              Sign In to Approve Device
            </button>
          ) : approved ? (
            <div className="banner banner-ok" style={{ marginBottom: 0 }}>
              Device approved. You can return to the terminal.
            </div>
          ) : (
            <button type="button" className="btn btn-primary" disabled={busy || !code} onClick={handleApprove}>
              {busy ? 'Authorizing…' : 'Approve Device'}
            </button>
          )}
        </div>
      </main>
    </div>
  )
}
