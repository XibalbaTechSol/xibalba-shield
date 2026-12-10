import { useEffect, useState } from 'react'
import { Activity, Brain, ShieldCheck, RefreshCw, ChevronDown, ChevronRight, Sliders } from 'lucide-react'

export function TelemetryView({ api }) {
  const [settings, setSettings] = useState(null)
  const [spans, setSpans] = useState([])
  const [loading, setLoading] = useState(true)
  const [saving, setSaving] = useState(false)
  const [expandedSpan, setExpandedSpan] = useState(null)
  const [error, setError] = useState(null)

  const fetchData = async () => {
    try {
      setLoading(true)
      const [settingsRes, spansRes] = await Promise.all([
        api.telemetrySettings(),
        api.telemetrySpans(),
      ])
      setSettings(settingsRes.settings || settingsRes)
      setSpans(spansRes.spans || [])
      setError(null)
    } catch (err) {
      setError(err?.message || String(err))
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    fetchData()
  }, [api])

  const handleToggle = async (key) => {
    if (!settings) return
    const nextVal = !settings[key]
    const updated = { ...settings, [key]: nextVal }
    setSettings(updated)
    try {
      setSaving(true)
      await api.updateTelemetrySettings({ [key]: nextVal })
    } catch (err) {
      setError(err?.message || String(err))
    } finally {
      setSaving(false)
    }
  }

  if (loading && !settings) {
    return (
      <div style={{ padding: '2rem', textAlign: 'center', color: '#94a3b8' }}>
        <RefreshCw size={24} className="spin" style={{ marginBottom: '0.5rem' }} />
        <p>Loading telemetry and OTel spans…</p>
      </div>
    )
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        <div>
          <h2 style={{ margin: 0, fontSize: '1.25rem', display: 'flex', alignItems: 'center', gap: '0.5rem', color: '#f8fafc' }}>
            <Activity size={20} color="#38bdf8" />
            Integrity Protocol Consumer &amp; OpenTelemetry Traces
          </h2>
          <p style={{ margin: '0.25rem 0 0 0', fontSize: '0.85rem', color: '#94a3b8' }}>
            Emission of verifiable agent traces, spans, and Chain-of-Thought (COT) reasoning tokens to the Integrity Oracle.
          </p>
        </div>
        <button
          type="button"
          onClick={fetchData}
          style={{ display: 'flex', alignItems: 'center', gap: '0.35rem', padding: '0.4rem 0.75rem', background: '#1e293b', border: '1px solid #334155', color: '#f8fafc', fontSize: '0.8rem', cursor: 'pointer' }}
        >
          <RefreshCw size={14} className={loading ? 'spin' : ''} />
          Refresh Traces
        </button>
      </div>

      {error && (
        <div style={{ padding: '0.75rem', background: 'rgba(239, 68, 68, 0.1)', border: '1px solid #ef4444', color: '#f87171', fontSize: '0.85rem' }}>
          {error}
        </div>
      )}

      {/* Telemetry Configuration Toggles */}
      <div style={{ background: '#0a0f18', border: '1px solid #1e293b', padding: '1rem' }}>
        <div style={{ fontSize: '0.8rem', fontWeight: 600, color: '#f8fafc', marginBottom: '0.75rem', textTransform: 'uppercase', letterSpacing: '0.05em' }}>
          Telemetry Invariants &amp; Emission Gates
        </div>
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(260px, 1fr))', gap: '0.75rem' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '0.75rem', background: '#050c14', border: '1px solid #1e293b' }}>
            <div>
              <div style={{ fontSize: '0.85rem', fontWeight: 600, color: '#e2e8f0' }}>Integrity Protocol Consumer</div>
              <div style={{ fontSize: '0.75rem', color: '#64748b' }}>Emit signed execution receipts to Oracle</div>
            </div>
            <input
              type="checkbox"
              checked={Boolean(settings?.integrity_telemetry_enabled)}
              onChange={() => handleToggle('integrity_telemetry_enabled')}
              disabled={saving}
              style={{ width: '18px', height: '18px', cursor: 'pointer' }}
            />
          </div>

          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '0.75rem', background: '#050c14', border: '1px solid #1e293b' }}>
            <div>
              <div style={{ fontSize: '0.85rem', fontWeight: 600, color: '#e2e8f0' }}>OpenTelemetry Agent Spans</div>
              <div style={{ fontSize: '0.75rem', color: '#64748b' }}>Capture OTel distributed traces for agents</div>
            </div>
            <input
              type="checkbox"
              checked={Boolean(settings?.otel_agent_traces_enabled)}
              onChange={() => handleToggle('otel_agent_traces_enabled')}
              disabled={saving}
              style={{ width: '18px', height: '18px', cursor: 'pointer' }}
            />
          </div>

          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '0.75rem', background: '#050c14', border: '1px solid #1e293b' }}>
            <div>
              <div style={{ fontSize: '0.85rem', fontWeight: 600, color: '#e2e8f0' }}>Emit COT Reasoning Tokens</div>
              <div style={{ fontSize: '0.75rem', color: '#64748b' }}>Chain-of-thought verification telemetry</div>
            </div>
            <input
              type="checkbox"
              checked={Boolean(settings?.emit_cot_reasoning)}
              onChange={() => handleToggle('emit_cot_reasoning')}
              disabled={saving}
              style={{ width: '18px', height: '18px', cursor: 'pointer' }}
            />
          </div>
        </div>
      </div>

      {/* Live OTel Spans & Chain-of-Thought Explorer */}
      <div style={{ background: '#0a0f18', border: '1px solid #1e293b', padding: '1rem' }}>
        <div style={{ fontSize: '0.8rem', fontWeight: 600, color: '#f8fafc', marginBottom: '0.75rem', textTransform: 'uppercase', letterSpacing: '0.05em' }}>
          Live Trace Spans &amp; Chain-of-Thought Reasoning ({spans.length})
        </div>

        {spans.length === 0 ? (
          <div style={{ padding: '1.5rem', textAlign: 'center', color: '#64748b', fontSize: '0.85rem' }}>
            No agent trace spans captured yet. Telemetry will stream as agents execute actions.
          </div>
        ) : (
          <div style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem' }}>
            {spans.map((s) => {
              const isExpanded = expandedSpan === s.span_id
              return (
                <div key={s.span_id} style={{ background: '#050c14', border: '1px solid #1e293b' }}>
                  <div
                    style={{
                      display: 'flex',
                      justifyContent: 'space-between',
                      alignItems: 'center',
                      padding: '0.6rem 0.85rem',
                      cursor: 'pointer',
                      borderBottom: isExpanded ? '1px solid #1e293b' : 'none',
                    }}
                    onClick={() => setExpandedSpan(isExpanded ? null : s.span_id)}
                  >
                    <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                      {isExpanded ? <ChevronDown size={14} color="#38bdf8" /> : <ChevronRight size={14} color="#64748b" />}
                      <span style={{ fontFamily: 'monospace', fontSize: '0.8rem', fontWeight: 600, color: '#38bdf8' }}>
                        {s.operation}
                      </span>
                      <span style={{ fontSize: '0.7rem', padding: '0.1rem 0.35rem', background: '#1e293b', color: '#94a3b8', fontFamily: 'monospace' }}>
                        {s.agent_id}
                      </span>
                    </div>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '1rem', fontSize: '0.75rem', fontFamily: 'monospace' }}>
                      <span style={{ color: s.status === 'ok' ? '#34d399' : '#f87171' }}>{s.status?.toUpperCase()}</span>
                      <span style={{ color: '#64748b' }}>{s.duration_ms} ms</span>
                      <span style={{ color: '#64748b' }}>{s.timestamp}</span>
                    </div>
                  </div>

                  {isExpanded && (
                    <div style={{ padding: '0.85rem', background: '#020610', fontSize: '0.8rem' }}>
                      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))', gap: '0.5rem', marginBottom: '0.75rem', fontFamily: 'monospace', fontSize: '0.75rem', color: '#94a3b8' }}>
                        <div>Trace ID: <code>{s.trace_id}</code></div>
                        <div>Span ID: <code>{s.span_id}</code></div>
                        <div>Parent: <code>{s.parent_span_id || 'root'}</code></div>
                      </div>

                      {s.cot_reasoning && (
                        <div style={{ background: '#0a0f18', border: '1px solid #2d3748', padding: '0.75rem' }}>
                          <div style={{ display: 'flex', alignItems: 'center', gap: '0.35rem', fontSize: '0.75rem', fontWeight: 600, color: '#a78bfa', marginBottom: '0.4rem', textTransform: 'uppercase' }}>
                            <Brain size={14} /> Chain-of-Thought (COT) Reasoning Tokens
                          </div>
                          <div style={{ display: 'flex', flexDirection: 'column', gap: '0.35rem', fontSize: '0.8rem', color: '#cbd5e1' }}>
                            <div><strong>Intent:</strong> {s.cot_reasoning.intent}</div>
                            <div><strong>Threat Assessment:</strong> {s.cot_reasoning.threat_assessment}</div>
                            <div><strong>Verification Checks:</strong> {Array.isArray(s.cot_reasoning.verification_checks) ? s.cot_reasoning.verification_checks.join(', ') : s.cot_reasoning.verification_checks}</div>
                            <div><strong>Verdict:</strong> <span style={{ color: s.cot_reasoning.verdict === 'ALLOW' ? '#34d399' : '#f87171', fontWeight: 600 }}>{s.cot_reasoning.verdict}</span></div>
                          </div>
                        </div>
                      )}
                    </div>
                  )}
                </div>
              )
            })}
          </div>
        )}
      </div>
    </div>
  )
}
