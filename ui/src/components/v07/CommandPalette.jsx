import { useEffect, useMemo, useState } from 'react'
import { Search, Shield, ArrowRight } from 'lucide-react'
import { shortId } from '../../ontology/v07'

export function CommandPalette({ open, onClose, views = [], agents = [], onNavigate, onSelectAgent }) {
  const [query, setQuery] = useState('')
  const [cursor, setCursor] = useState(0)

  useEffect(() => {
    if (open) {
      setQuery('')
      setCursor(0)
    }
  }, [open])

  const items = useMemo(() => {
    const q = query.trim().toLowerCase()
    const viewItems = views
      .filter((v) => !q || v.label.toLowerCase().includes(q) || v.id.toLowerCase().includes(q))
      .map((v) => ({ type: 'view', id: `view:${v.id}`, label: v.label, meta: 'View', payload: v.id }))
    const agentItems = agents
      .filter((a) => {
        if (!q) return true
        const hay = `${a.display_name || ''} ${a.name || ''} ${a.handle || ''} ${a.did || ''} ${a.agent_id || ''}`.toLowerCase()
        return hay.includes(q)
      })
      .slice(0, 12)
      .map((a) => ({
        type: 'agent',
        id: `agent:${a.did || a.agent_id}`,
        label: a.display_name || a.name || a.handle || shortId(a.did || a.agent_id),
        meta: a.handle ? `@${a.handle}` : shortId(a.did || a.agent_id, 12, 6),
        payload: a,
      }))
    return [...viewItems, ...agentItems]
  }, [query, views, agents])

  useEffect(() => {
    if (!open) return undefined
    const onKey = (e) => {
      if (e.key === 'Escape') {
        e.preventDefault()
        onClose()
      } else if (e.key === 'ArrowDown') {
        e.preventDefault()
        setCursor((c) => Math.min(items.length - 1, c + 1))
      } else if (e.key === 'ArrowUp') {
        e.preventDefault()
        setCursor((c) => Math.max(0, c - 1))
      } else if (e.key === 'Enter' && items[cursor]) {
        e.preventDefault()
        const picked = items[cursor]
        if (picked.type === 'view') onNavigate(picked.payload)
        else onSelectAgent(picked.payload)
        onClose()
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [open, items, cursor, onClose, onNavigate, onSelectAgent])

  if (!open) return null

  return (
    <div className="cmd-overlay" onClick={onClose} role="presentation">
      <div className="cmd-box" role="dialog" aria-modal="true" aria-label="Command Palette" onClick={(e) => e.stopPropagation()}>
        <div className="row-inline" style={{ paddingLeft: 14, borderBottom: '1px solid var(--border)' }}>
          <Search size={15} style={{ color: 'var(--text-faint)' }} />
          <input
            autoFocus
            type="text"
            className="cmd-input"
            style={{ borderBottom: 'none' }}
            placeholder="Jump to view or agent (name, @handle, DID)…"
            value={query}
            onChange={(e) => { setQuery(e.target.value); setCursor(0) }}
          />
        </div>
        <div className="cmd-list">
          {items.length === 0 ? (
            <div className="small muted" style={{ padding: '16px 12px', textAlign: 'center' }}>
              No matching views or agents.
            </div>
          ) : (
            items.map((item, idx) => (
              <button
                key={item.id}
                type="button"
                className={`cmd-item ${idx === cursor ? 'selected' : ''}`}
                onMouseEnter={() => setCursor(idx)}
                onClick={() => {
                  if (item.type === 'view') onNavigate(item.payload)
                  else onSelectAgent(item.payload)
                  onClose()
                }}
              >
                <span className="row-inline" style={{ gap: 8 }}>
                  {item.type === 'agent' ? <Shield size={14} style={{ color: 'var(--accent)' }} /> : <ArrowRight size={14} style={{ color: 'var(--text-faint)' }} />}
                  <span>{item.label}</span>
                </span>
                <span className="mono tiny faint">{item.meta}</span>
              </button>
            ))
          )}
        </div>
      </div>
    </div>
  )
}
