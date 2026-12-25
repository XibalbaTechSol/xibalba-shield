import { useMemo, useRef, useState } from 'react'
import { Search, RotateCcw, Zap, ExternalLink } from 'lucide-react'

// This device's topology graph, ported from device-app/src/KnowledgeGraph.jsx:
// agents actually discovered/registered on THIS host via /local/agents,
// rendered around the host node. Data arrives via props from LocalPanels'
// polled overview; quarantine is delegated to the parent's local adapter.
function buildLocalGraph(agents, deviceLabel) {
  const nodes = [{
    id: 'host:this-device', type: 'host',
    label: deviceLabel || 'This device', sub: 'Local endpoint',
    x: 480, y: 430, status: 'guarded', threat: 'unknown',
  }]
  const edges = []
  ;(agents || []).forEach((a, i) => {
    const agentId = a.agent_id || a.id || a.did || ''
    if (!agentId) return
    const perRow = 4
    const x = 140 + (i % perRow) * 230
    const y = 170 + Math.floor(i / perRow) * 150
    const shadow = a.status === 'shadow_unregistered'
    const quarantined = a.status === 'quarantined'
    const passport = a.erc8004 || (Array.isArray(a.erc8004_identities) ? a.erc8004_identities[0] : null)
    nodes.push({
      id: `agent:${agentId}`,
      type: 'agent',
      label: a.handle || a.name || agentId,
      sub: agentId,
      runtime: a.runtime || '',
      egress: a.egress_profile || '',
      didClass: a.did_class || (String(agentId).startsWith('did:integrity:agent:') ? 'SubjectId' : 'LegacyKeyId'),
      token: passport ? `#${passport.token_id} (c${passport.chain_id}) · ${String(passport.binding_state || '').replace('Binding', '')}` : null,
      x, y,
      status: shadow ? 'critical' : quarantined ? 'contained' : (a.oracle_verified ? 'protected' : 'guarded'),
      threat: shadow ? 'high' : quarantined ? 'medium' : 'unknown',
    })
    edges.push({ source: `agent:${agentId}`, target: 'host:this-device', label: 'runs_on' })
  })
  return { nodes, edges }
}

export function LocalTopologyGraph({ agents, deviceId, cloudUrl, canAct, onQuarantine }) {
  const { nodes, edges } = useMemo(() => buildLocalGraph(agents, deviceId), [agents, deviceId])
  const [selectedId, setSelectedId] = useState(null)
  const selectedNode = nodes.find((n) => n.id === selectedId) || null
  const [blastRadiusMode, setBlastRadiusMode] = useState(false)
  const [filterType, setFilterType] = useState('ALL')
  const [searchQuery, setSearchQuery] = useState('')
  const [zoomLevel, setZoomLevel] = useState(1)
  const [panOffset, setPanOffset] = useState({ x: 0, y: 0 })
  const [isDraggingCanvas, setIsDraggingCanvas] = useState(false)
  const [dragStart, setDragStart] = useState({ x: 0, y: 0 })
  const [actionError, setActionError] = useState('')
  const svgRef = useRef(null)

  const connectedNodeIds = useMemo(() => {
    if (!selectedNode) return new Set()
    const set = new Set([selectedNode.id])
    edges.forEach((edge) => {
      if (edge.source === selectedNode.id) set.add(edge.target)
      if (edge.target === selectedNode.id) set.add(edge.source)
    })
    if (blastRadiusMode) {
      edges.forEach((edge) => {
        if (set.has(edge.source)) set.add(edge.target)
        if (set.has(edge.target)) set.add(edge.source)
      })
    }
    return set
  }, [selectedNode, blastRadiusMode, edges])

  const filteredNodes = useMemo(() => nodes.filter((n) => {
    if (filterType !== 'ALL' && n.type !== filterType) return false
    if (searchQuery.trim()) {
      const q = searchQuery.toLowerCase()
      return n.label.toLowerCase().includes(q) || n.sub.toLowerCase().includes(q) || n.type.toLowerCase().includes(q)
    }
    return true
  }), [nodes, filterType, searchQuery])

  const filteredNodeIds = useMemo(() => new Set(filteredNodes.map((n) => n.id)), [filteredNodes])
  const visibleEdges = useMemo(
    () => edges.filter((e) => filteredNodeIds.has(e.source) && filteredNodeIds.has(e.target)),
    [edges, filteredNodeIds],
  )

  const getNodeColor = (type, threat) => {
    if (threat === 'critical' || threat === 'high') return '#ef4444'
    if (type === 'agent') return '#38bdf8'
    if (type === 'host') return '#a855f7'
    return '#94a3b8'
  }

  const handleMouseDown = (e) => {
    if (e.target.tagName === 'svg' || e.target.classList.contains('kg-canvas-bg')) {
      setIsDraggingCanvas(true)
      setDragStart({ x: e.clientX - panOffset.x, y: e.clientY - panOffset.y })
    }
  }
  const handleMouseMove = (e) => {
    if (isDraggingCanvas) {
      setPanOffset({ x: e.clientX - dragStart.x, y: e.clientY - dragStart.y })
    }
  }
  const resetView = () => {
    setZoomLevel(1); setPanOffset({ x: 0, y: 0 }); setSelectedId(null)
    setBlastRadiusMode(false); setSearchQuery(''); setFilterType('ALL')
  }

  return (
    <div className="kg-view-container">
      {actionError && <p role="alert">{actionError}</p>}
      {nodes.length <= 1 && <p role="note" className="local-note">No agents have been discovered on this device yet.</p>}
      <div className="kg-toolbar">
        <div className="kg-search-wrap">
          <Search size={14} className="kg-search-icon" />
          <input
            type="search"
            placeholder="Search agents or hosts..."
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            className="kg-search-input"
            aria-label="Search topology nodes"
          />
        </div>
        <div className="kg-filter-group" role="radiogroup" aria-label="Filter entity type">
          {[['ALL', 'All'], ['agent', 'Agents'], ['host', 'Hosts']].map(([id, label]) => (
            <button key={id} type="button" className={`kg-filter-btn ${filterType === id ? 'active' : ''}`} onClick={() => setFilterType(id)}>
              {label}
            </button>
          ))}
        </div>
        <div className="kg-actions">
          <button
            type="button"
            className={`local-btn kg-blast-btn ${blastRadiusMode ? 'active' : ''}`}
            onClick={() => setBlastRadiusMode((v) => !v)}
            title="Toggle multi-hop blast radius analysis"
          >
            <Zap size={13} /> {blastRadiusMode ? 'Blast Radius: ON' : 'Blast Radius'}
          </button>
          <div className="kg-zoom-group">
            <button type="button" className="kg-zoom-btn" onClick={() => setZoomLevel((z) => Math.max(0.6, z - 0.15))}>-</button>
            <span className="kg-zoom-label">{Math.round(zoomLevel * 100)}%</span>
            <button type="button" className="kg-zoom-btn" onClick={() => setZoomLevel((z) => Math.min(1.8, z + 0.15))}>+</button>
          </div>
          <button type="button" className="local-btn kg-reset-btn" onClick={resetView} title="Reset canvas">
            <RotateCcw size={13} />
          </button>
          <a
            href={`${(cloudUrl || 'https://xibalba-shield.onrender.com').replace(/\/+$/, '')}/#graph`}
            target="_blank" rel="noopener noreferrer"
            className="local-btn"
            style={{ textDecoration: 'none', display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 11 }}
          >
            <ExternalLink size={13} /> Macro Graph
          </a>
        </div>
      </div>

      <div className="kg-canvas-wrapper">
        <svg
          ref={svgRef}
          className="kg-svg-canvas"
          viewBox="0 0 960 600"
          onMouseDown={handleMouseDown}
          onMouseMove={handleMouseMove}
          onMouseUp={() => setIsDraggingCanvas(false)}
          role="img"
          aria-label="Topological Knowledge Graph"
        >
          <defs>
            <pattern id="kgPattern" width="40" height="40" patternUnits="userSpaceOnUse">
              <path d="M 40 0 L 0 0 0 40" fill="none" stroke="rgba(255, 255, 255, 0.04)" strokeWidth="1" />
            </pattern>
            <marker id="kgArrow" viewBox="0 0 10 10" refX="18" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
              <path d="M 0 0 L 10 5 L 0 10 z" fill="#64748b" />
            </marker>
            <marker id="kgArrowActive" viewBox="0 0 10 10" refX="18" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
              <path d="M 0 0 L 10 5 L 0 10 z" fill="#38bdf8" />
            </marker>
          </defs>
          <rect width="100%" height="100%" fill="url(#kgPattern)" className="kg-canvas-bg" />
          <g transform={`translate(${panOffset.x}, ${panOffset.y}) scale(${zoomLevel})`}>
            {visibleEdges.map((edge, idx) => {
              const src = nodes.find((n) => n.id === edge.source)
              const dst = nodes.find((n) => n.id === edge.target)
              if (!src || !dst) return null
              const highlighted = selectedNode && (edge.source === selectedNode.id || edge.target === selectedNode.id
                || (blastRadiusMode && connectedNodeIds.has(edge.source) && connectedNodeIds.has(edge.target)))
              return (
                <g key={`kg-edge-${edge.source}-${edge.target}-${idx}`}>
                  <line
                    x1={src.x} y1={src.y} x2={dst.x} y2={dst.y}
                    stroke={highlighted ? '#38bdf8' : '#334155'}
                    strokeWidth={highlighted ? 2.5 : 1.5}
                    opacity={selectedNode ? (highlighted ? 1 : 0.12) : 0.65}
                    markerEnd={highlighted ? 'url(#kgArrowActive)' : 'url(#kgArrow)'}
                  />
                  {highlighted && (
                    <text x={(src.x + dst.x) / 2} y={(src.y + dst.y) / 2 - 4} fill="#94a3b8" fontSize="9" textAnchor="middle">{edge.label}</text>
                  )}
                </g>
              )
            })}
            {filteredNodes.map((node) => {
              const isSelected = selectedNode?.id === node.id
              const isConnected = selectedNode && connectedNodeIds.has(node.id)
              const isDimmed = selectedNode && !isConnected
              const nodeColor = getNodeColor(node.type, node.threat)
              const radius = isSelected ? 24 : 18
              return (
                <g
                  key={node.id}
                  transform={`translate(${node.x}, ${node.y})`}
                  onClick={() => setSelectedId(node.id)}
                  opacity={isDimmed ? 0.2 : 1}
                  style={{ cursor: 'pointer' }}
                >
                  {isSelected && <circle r={radius + 8} fill="none" stroke="#38bdf8" strokeWidth="2" strokeDasharray="4 2" />}
                  {blastRadiusMode && isConnected && !isSelected && (
                    <circle r={radius + 6} fill="none" stroke={node.threat === 'critical' ? '#ef4444' : '#10b981'} strokeWidth="1.5" opacity="0.8" />
                  )}
                  <circle r={radius} fill="#0c121d" stroke={nodeColor} strokeWidth={isSelected ? 3 : 2} />
                  <circle r={radius - 6} fill={nodeColor} opacity="0.25" />
                  <text y={radius + 16} textAnchor="middle" fill={isSelected ? '#ffffff' : '#e2e8f0'} fontSize="11" fontWeight={isSelected ? 'bold' : '500'} fontFamily="monospace">
                    {node.label}
                  </text>
                  <text y={radius + 28} textAnchor="middle" fill="#64748b" fontSize="9" fontFamily="monospace">
                    {node.type.toUpperCase()}
                  </text>
                </g>
              )
            })}
          </g>
        </svg>

        <div className="kg-legend">
          <div className="kg-legend-title">Entity Key</div>
          <div className="kg-legend-items">
            <span className="kg-legend-item"><i style={{ background: '#38bdf8' }} /> Agent</span>
            <span className="kg-legend-item"><i style={{ background: '#a855f7' }} /> Host</span>
            <span className="kg-legend-item"><i style={{ background: '#ef4444' }} /> Unregistered / High Threat</span>
          </div>
        </div>

        {selectedNode && (
          <aside className="kg-drawer" aria-label="Entity Inspector">
            <div className="kg-drawer-header">
              <div>
                <span className="kg-badge">{selectedNode.type.toUpperCase()}</span>
                <h3>{selectedNode.label}</h3>
              </div>
              <button type="button" className="kg-close-btn" onClick={() => setSelectedId(null)}>×</button>
            </div>
            <div className="kg-drawer-body">
              <div className="kg-meta-row"><small>IDENTIFIER / DID</small><div>{selectedNode.sub}</div></div>
              <div className="kg-meta-row">
                <small>STATUS</small>
                <span className="status-pill">{selectedNode.status.toUpperCase()}</span>
              </div>
              {selectedNode.runtime && <div className="kg-meta-row"><small>RUNTIME</small><span>{selectedNode.runtime}</span></div>}
              {selectedNode.egress && <div className="kg-meta-row"><small>EGRESS PROFILE</small><span>{selectedNode.egress}</span></div>}
              {selectedNode.didClass && (
                <div className="kg-meta-row"><small>DID CLASS (v0.7)</small><span className="local-badge">{selectedNode.didClass}</span></div>
              )}
              {selectedNode.token && (
                <div className="kg-meta-row"><small>ERC-8004 PASSPORT</small><span className="local-badge">{selectedNode.token}</span></div>
              )}
              <div className="kg-meta-row"><small>CONNECTED NEIGHBORS</small><strong>{connectedNodeIds.size - 1} Entities</strong></div>
              <div className="kg-connections-section">
                <h4>Direct Connections ({connectedNodeIds.size - 1})</h4>
                <div className="kg-connections-list">
                  {edges
                    .filter((e) => e.source === selectedNode.id || e.target === selectedNode.id)
                    .map((edge, i) => {
                      const peerId = edge.source === selectedNode.id ? edge.target : edge.source
                      const peer = nodes.find((n) => n.id === peerId)
                      if (!peer) return null
                      return (
                        <div key={i} className="kg-connection-item" onClick={() => setSelectedId(peer.id)}>
                          <span className="relationship-label">{edge.label}</span>
                          <strong>{peer.label}</strong>
                          <small>({peer.type})</small>
                        </div>
                      )
                    })}
                </div>
              </div>
              <div className="kg-drawer-actions">
                {selectedNode.type === 'agent' && onQuarantine && (
                  selectedNode.status === 'contained' ? (
                    <span className="local-note">Quarantined on this device.</span>
                  ) : (
                    <button
                      type="button"
                      className="local-btn danger"
                      disabled={!canAct}
                      title={canAct ? 'Quarantine this agent on this device' : 'Requires the 127.0.0.1:8788 cockpit origin'}
                      onClick={async () => {
                        try { await onQuarantine(selectedNode.sub) }
                        catch (err) { setActionError(String(err?.message || err)) }
                      }}
                    >
                      Quarantine Agent
                    </button>
                  )
                )}
                <button type="button" className="local-btn" onClick={() => setBlastRadiusMode(true)}>Trace Blast Radius</button>
              </div>
            </div>
          </aside>
        )}
      </div>
    </div>
  )
}
