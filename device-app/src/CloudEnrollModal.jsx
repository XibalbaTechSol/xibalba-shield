import React, { useState } from 'react'
import { Key, Shield, CheckCircle2, AlertCircle, X, ClipboardPaste, ArrowRight, RefreshCw } from 'lucide-react'

export function CloudEnrollModal({ isOpen, onClose, bridge, onEnrolled }) {
  const [tokenInput, setTokenInput] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [result, setResult] = useState(null)

  if (!isOpen) return null

  const handlePaste = async () => {
    try {
      const text = await navigator.clipboard?.readText()
      if (text) setTokenInput(text.trim())
    } catch {
      // clipboard permission denied
    }
  }

  const handleSubmit = async (e) => {
    e?.preventDefault()
    if (!tokenInput.trim()) {
      setError('Please provide an enrollment token')
      return
    }
    setBusy(true)
    setError('')
    try {
      if (!bridge?.enrollCloudTenant) {
        throw new Error('Device bridge does not support cloud enrollment')
      }
      const res = await bridge.enrollCloudTenant(tokenInput.trim())
      if (res?.error) {
        throw new Error(res.error)
      }
      setResult(res)
      if (onEnrolled) onEnrolled(res)
    } catch (err) {
      setError(typeof err === 'string' ? err : err?.message || 'Enrollment failed')
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="modal-backdrop">
      <div className="modal-frame" style={{ maxWidth: 540 }}>
        <div className="modal-header">
          <div className="flex items-center gap-2">
            <Key size={18} className="text-cyan" />
            <h3>ENROLL COCKPIT INTO CLOUD TENANT</h3>
          </div>
          <button type="button" className="icon-btn" onClick={onClose} aria-label="Close modal">
            <X size={16} />
          </button>
        </div>

        <div className="modal-body">
          {result ? (
            <div className="enroll-success-box">
              <div className="flex items-center gap-2 text-emerald">
                <CheckCircle2 size={20} />
                <strong className="mono">{result.enrolled ? (result.source === 'demo' ? 'DEMO ENROLLMENT (SIMULATED)' : 'ENROLLMENT ESTABLISHED') : 'ENROLLMENT PENDING VERIFICATION'}</strong>
              </div>
              <p className="modal-sub">
                {result.enrolled
                  ? <>Edge Cockpit bound to tenant <strong>{result.tenant_id || 'unknown'}</strong>{result.source === 'demo' ? ' (demo simulation; no gateway was contacted)' : ''}.</>
                  : <>Enrollment claims for tenant <strong>{result.tenant_id || 'unknown'}</strong> were recorded locally only. No cloud gateway was contacted and no binding is verified yet.</>}
              </p>
              <div className="meta-card mono" style={{ marginTop: 12 }}>
                <div><span className="text-muted">Tenant ID:</span> <strong>{result.tenant_id}</strong></div>
                <div><span className="text-muted">Status:</span> <code>{result.status || 'unknown'} (source: {result.source || 'unknown'})</code></div>
                <div><span className="text-muted">Gateway:</span> <code>{result.gateway_url || 'not reported'}</code></div>
              </div>
              <div className="modal-actions" style={{ marginTop: 16 }}>
                <button
                  type="button"
                  className="primary"
                  onClick={() => {
                    setResult(null)
                    onClose()
                  }}
                >
                  Done
                </button>
              </div>
            </div>
          ) : (
            <form onSubmit={handleSubmit}>
              <p className="modal-sub">
                Paste the one-time cryptographic enrollment token generated in the <strong>Xibalba Shield Cloud Console</strong> (under <em>Settings → Enroll Workstation</em>) to pair this edge workstation.
              </p>

              {error && (
                <div className="alert-banner error" style={{ margin: '12px 0' }}>
                  <AlertCircle size={14} />
                  <span>{error}</span>
                </div>
              )}

              <div className="form-group" style={{ marginTop: 12 }}>
                <div className="flex justify-between items-center" style={{ marginBottom: 6 }}>
                  <label htmlFor="enrollment-token-input" className="eyebrow" style={{ margin: 0 }}>
                    ENROLLMENT TOKEN (BASE64)
                  </label>
                  <button
                    type="button"
                    className="text-btn mono"
                    onClick={handlePaste}
                    style={{ fontSize: 10, display: 'inline-flex', alignItems: 'center', gap: 4 }}
                  >
                    <ClipboardPaste size={12} />
                    <span>PASTE FROM CLIPBOARD</span>
                  </button>
                </div>
                <textarea
                  id="enrollment-token-input"
                  className="mono text-input"
                  rows={4}
                  placeholder="eyJ0ZW5hbnRfaWQiOiAidGVuYW50LWEiLCAiZ2F0ZXdheV91cmwiOiAuLi59..."
                  value={tokenInput}
                  onChange={(e) => setTokenInput(e.target.value)}
                  disabled={busy}
                  style={{ width: '100%', fontSize: 11, resize: 'vertical' }}
                />
              </div>

              <div className="info-box mono" style={{ fontSize: 11, marginTop: 12, padding: 10, background: '#090e17', border: '1px solid #1e293b' }}>
                <div style={{ color: '#38bdf8', fontWeight: 'bold', marginBottom: 4 }}>
                  Zero-Trust Registration Handshake:
                </div>
                <div>• Device dials out to Cloud Gateway; zero inbound ports needed.</div>
                <div>• Local kernel enforcer, SIGSTOP, and vault pair with cloud tenant.</div>
              </div>

              <div className="modal-actions" style={{ marginTop: 16 }}>
                <button type="button" className="secondary" onClick={onClose} disabled={busy}>
                  Cancel
                </button>
                <button type="submit" className="primary" disabled={busy || !tokenInput.trim()}>
                  {busy ? <RefreshCw size={13} className="spin" /> : <ArrowRight size={13} />}
                  <span>{busy ? 'Verifying...' : 'Verify & Bind Edge Cockpit'}</span>
                </button>
              </div>
            </form>
          )}
        </div>
      </div>
    </div>
  )
}
