import { useState, useMemo, useRef, useEffect } from 'react'
import {
  Network,
  Share2,
  Bot,
  HardDrive,
  Terminal,
  Sliders,
  Globe,
  AlertOctagon,
  Search,
  Filter,
  Maximize2,
  Minimize2,
  RotateCcw,
  ShieldCheck,
  ShieldAlert,
  ExternalLink,
  Lock,
  Layers,
  Zap,
} from 'lucide-react'
import { ShieldApi } from '../api';



// The graph is projected from this account's fleet (/api/shield/agents):
// agent nodes from the projection, host nodes from enrolled devices /
// snapshot hosts, runs_on edges from those bindings, and an
// escalates_to_shared_cloud edge from each dedicated local enforcer to the
// one shared cloud agent. Tools, policies, network destinations, and
// incidents are not projected here because the fleet projection does not
// report them -- they are absent, not simulated.
function buildFleetGraph(agents) {
  const ordered = [...agents].sort((x, y) => {
    const rank = (a) => (a.deployment_scope === 'SharedCloud' ? 0 : 1);
    return rank(x) - rank(y) || String(x.handle || x.agent_id).localeCompare(String(y.handle || y.agent_id));
  });
  const hostIndex = new Map();
  const nodes = [];
  const edges = [];
  const place = (i, perRow, y) => [140 + (i % perRow) * 230, y + Math.floor(i / perRow) * 150];

  const shared = ordered.find((a) => a.deployment_scope === 'SharedCloud');
  ordered.forEach((a, i) => {
    const [x, y] = place(i, 4, 170);
    const registered = a.registration_status === 'registered' || a.membership_state === 'Registered';
    const passport = a.erc8004 || (Array.isArray(a.erc8004_identities) ? a.erc8004_identities[0] : null);
    nodes.push({
      id: `agent:${a.agent_id}`,
      type: 'agent',
      label: a.handle || a.display_name || a.name || a.agent_id,
      sub: a.agent_id,
      didClass: a.did_class || (String(a.agent_id).startsWith('did:integrity:agent:') ? 'SubjectId' : 'LegacyKeyId'),
      token: passport ? `#${passport.token_id} (c${passport.chain_id}) · ${String(passport.binding_state || '').replace('Binding', '')}` : null,
      x, y,
      status: registered ? 'protected' : 'guarded',
      threat: 'unknown',
      scope: a.deployment_scope || 'TenantSoftware',
    });
  });

  const ensureHost = (key, label, sub) => {
    if (!hostIndex.has(key)) {
      const i = hostIndex.size;
      const [x, y] = place(i, 4, 430);
      hostIndex.set(key, `host:${key}`);
      nodes.push({ id: `host:${key}`, type: 'host', label, sub, x, y, status: 'guarded', threat: 'unknown' });
    }
    return hostIndex.get(key);
  };

  ordered.forEach((a) => {
    const agentNode = `agent:${a.agent_id}`;
    (a.devices || []).forEach((d) => {
      edges.push({ source: agentNode, target: ensureHost(d.device_id, d.device_id, 'Enrolled device'), label: 'runs_on' });
    });
    (a.hosts || []).forEach((h) => {
      edges.push({ source: agentNode, target: ensureHost(h.host, h.host_name || h.host, 'Fleet host'), label: 'runs_on' });
    });
    if (a.deployment_scope === 'DedicatedLocal' && shared && shared.agent_id !== a.agent_id) {
      edges.push({ source: agentNode, target: `agent:${shared.agent_id}`, label: 'escalates_to_shared_cloud' });
    }
  });
  return { nodes, edges };
}

export function KnowledgeGraphView({
  currentProfile: _currentProfile,
  onRefresh: _onRefresh,
  activeSubTab: controlledTab,
  onSubTabChange,
  searchQuery: controlledSearch,
  onSearchQueryChange,
} = {}) {
  const [nodes, setNodes] = useState([])
  const [edges, setEdges] = useState([])
  const [loadError, setLoadError] = useState('')
  const api = useMemo(() => {
    try { return new ShieldApi(currentProfile?.baseUrl, currentProfile?.tenant, currentProfile?.token); }
    catch { return null; }
  }, [currentProfile]);
  useEffect(() => {
    if (!api) { setLoadError('No Shield connection configured for this view.'); return; }
    let cancelled = false;
    setLoadError('');
    api.agents()
      .then((res) => {
        if (cancelled) return;
        const { nodes: n, edges: e } = buildFleetGraph(Array.isArray(res?.agents) ? res.agents : []);
        setNodes(n);
        setEdges(e);
      })
      .catch((err) => { if (!cancelled) setLoadError(String(err?.message || err)); });
    return () => { cancelled = true; };
  }, [api]);
  const [selectedNode, setSelectedNode] = useState(null)
  const [blastRadiusMode, setBlastRadiusMode] = useState(false)
  const [internalFilter, setInternalFilter] = useState('ALL')
  const [internalSearch, setInternalSearch] = useState('')
  const [zoomLevel, setZoomLevel] = useState(1)
  const [panOffset, setPanOffset] = useState({ x: 0, y: 0 })
  const [isDraggingCanvas, setIsDraggingCanvas] = useState(false)
  const [dragStart, setDragStart] = useState({ x: 0, y: 0 })
  const svgRef = useRef(null)

  const filterType = controlledTab ?? internalFilter
  const setFilterType = onSubTabChange ?? setInternalFilter
  const searchQuery = controlledSearch ?? internalSearch
  const setSearchQuery = onSearchQueryChange ?? setInternalSearch

  // Calculate connected neighborhood when blastRadiusMode or a node is selected
  const connectedNodeIds = useMemo(() => {
    if (!selectedNode) return new Set()
    const set = new Set([selectedNode.id])
    // 1-hop connections
    edges.forEach((edge) => {
      if (edge.source === selectedNode.id) set.add(edge.target)
      if (edge.target === selectedNode.id) set.add(edge.source)
    })
    // If in blast radius mode, extend to 2-hop
    if (blastRadiusMode) {
      edges.forEach((edge) => {
        if (set.has(edge.source)) set.add(edge.target)
        if (set.has(edge.target)) set.add(edge.source)
      })
    }
    return set
  }, [selectedNode, blastRadiusMode, edges])

  const filteredNodes = useMemo(() => {
    return nodes.filter((n) => {
      if (filterType !== 'ALL' && n.type !== filterType) return false
      if (searchQuery.trim()) {
        const q = searchQuery.toLowerCase()
        return (
          n.label.toLowerCase().includes(q) ||
          n.sub.toLowerCase().includes(q) ||
          n.type.toLowerCase().includes(q)
        )
      }
      return true
    })
  }, [nodes, filterType, searchQuery])

  const filteredNodeIds = useMemo(
    () => new Set(filteredNodes.map((n) => n.id)),
    [filteredNodes]
  )

  const visibleEdges = useMemo(() => {
    return edges.filter(
      (e) => filteredNodeIds.has(e.source) && filteredNodeIds.has(e.target)
    )
  }, [edges, filteredNodeIds])

  const getNodeColor = (type, threat) => {
    if (threat === 'critical' || threat === 'high') return '#ef4444'
    if (type === 'agent') return '#38bdf8'
    if (type === 'host') return '#72c0e5'
    if (type === 'tool') return '#d7aa6c'
    if (type === 'policy') return '#b5d2ed'
    if (type === 'network') return '#0284c7'
    if (type === 'threat') return '#d88383'
    return '#94a3b8'
  }

  const getNodeIcon = (type) => {
    if (type === 'agent') return <Bot size={14} />
    if (type === 'host') return <HardDrive size={14} />
    if (type === 'tool') return <Terminal size={14} />
    if (type === 'policy') return <Sliders size={14} />
    if (type === 'network') return <Globe size={14} />
    if (type === 'threat') return <AlertOctagon size={14} />
    return <Layers size={14} />
  }

  // Canvas Pan Handlers
  const handleMouseDown = (e) => {
    if (e.target.tagName === 'svg' || e.target.classList.contains('graph-canvas-bg')) {
      setIsDraggingCanvas(true)
      setDragStart({ x: e.clientX - panOffset.x, y: e.clientY - panOffset.y })
    }
  }

  const handleMouseMove = (e) => {
    if (isDraggingCanvas) {
      setPanOffset({
        x: e.clientX - dragStart.x,
        y: e.clientY - dragStart.y,
      })
    }
  }

  const handleMouseUp = () => {
    setIsDraggingCanvas(false)
  }

  const resetView = () => {
    setZoomLevel(1)
    setPanOffset({ x: 0, y: 0 })
    setSelectedNode(null)
    setBlastRadiusMode(false)
    setSearchQuery('')
    setFilterType('ALL')
  }

  return (
    <div className="knowledge-graph-workspace">
      {/* Header */}
      <section className="workspace-header">
        <div className="workspace-header-copy">
          <p className="eyebrow">TOPOLOGICAL SECURITY FABRIC</p>
          <h2>AI Security &amp; Provenance Knowledge Graph</h2>
          <p>
            This account&apos;s agents and the hosts they run on, from the fleet projection.
            Dedicated local enforcers escalate to the one shared cloud agent.
          </p>
          {loadError && <p role="alert">Fleet projection unavailable: {loadError}</p>}
          {!loadError && nodes.length === 0 && <p>No agents are associated with this account yet.</p>}
        </div>
        <div className="workspace-header-actions">
          <button
            type="button"
            className={`secondary-btn ${blastRadiusMode ? 'active-accent' : ''}`}
            onClick={() => setBlastRadiusMode((v) => !v)}
            title="Toggle multi-hop blast radius impact analysis"
          >
            <Zap size={14} aria-hidden="true" />
            {blastRadiusMode ? 'Blast Radius: ACTIVE' : 'Blast Radius Mode'}
          </button>
          <button
            type="button"
            className="secondary-btn"
            onClick={resetView}
            title="Reset zoom, pan and selections"
          >
            <RotateCcw size={14} aria-hidden="true" /> Reset View
          </button>
        </div>
      </section>

      {/* Control bar */}
      <section className="graph-controls-bar">
        {controlledSearch === undefined && (
          <div className="search-input-wrap">
            <Search size={14} aria-hidden="true" />
            <input
              type="search"
              placeholder="Search nodes by agent DID or host…"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              aria-label="Search graph entities"
            />
          </div>
        )}

        <div className="filter-pills-row" role="radiogroup" aria-label="Filter entity type">
          {['ALL', 'agent', 'host'].map((type) => (
            <button
              key={type}
              type="button"
              className={`filter-pill ${filterType === type ? 'active' : ''}`}
              onClick={() => setFilterType(type)}
            >
              {type === 'ALL' ? 'All Entities' : type === 'agent' ? 'Agents' : 'Hosts'}
            </button>
          ))}
        </div>

        <div className="zoom-controls">
          <button
            type="button"
            onClick={() => setZoomLevel((z) => Math.max(0.6, z - 0.15))}
            title="Zoom Out"
            aria-label="Zoom Out"
          >
            -
          </button>
          <span className="mono zoom-label">{Math.round(zoomLevel * 100)}%</span>
          <button
            type="button"
            onClick={() => setZoomLevel((z) => Math.min(1.8, z + 0.15))}
            title="Zoom In"
            aria-label="Zoom In"
          >
            +
          </button>
        </div>
      </section>

      {/* Main Interactive Canvas Area */}
      <div className="graph-canvas-container">
        <svg
          ref={svgRef}
          className="knowledge-graph-svg"
          viewBox="0 0 960 600"
          onMouseDown={handleMouseDown}
          onMouseMove={handleMouseMove}
          onMouseUp={handleMouseUp}
          role="img"
          aria-label="Topological Knowledge Graph"
        >
          {/* Subtle Grid Pattern */}
          <defs>
            <pattern id="graphGrid" width="40" height="40" patternUnits="userSpaceOnUse">
              <path d="M 40 0 L 0 0 0 40" fill="none" stroke="rgba(255, 255, 255, 0.04)" strokeWidth="1" />
            </pattern>
            <marker
              id="edgeArrow"
              viewBox="0 0 10 10"
              refX="18"
              refY="5"
              markerWidth="6"
              markerHeight="6"
              orient="auto-start-reverse"
            >
              <path d="M 0 0 L 10 5 L 0 10 z" fill="#64748b" />
            </marker>
            <marker
              id="edgeArrowActive"
              viewBox="0 0 10 10"
              refX="18"
              refY="5"
              markerWidth="6"
              markerHeight="6"
              orient="auto-start-reverse"
            >
              <path d="M 0 0 L 10 5 L 0 10 z" fill="#00d2ff" />
            </marker>
          </defs>

          <rect width="100%" height="100%" fill="url(#graphGrid)" className="graph-canvas-bg" />

          <g transform={`translate(${panOffset.x}, ${panOffset.y}) scale(${zoomLevel})`}>
            {/* Edges / Relationship lines */}
            {visibleEdges.map((edge, idx) => {
              const src = nodes.find((n) => n.id === edge.source)
              const dst = nodes.find((n) => n.id === edge.target)
              if (!src || !dst) return null

              const isEdgeHighlighted =
                selectedNode &&
                (edge.source === selectedNode.id ||
                  edge.target === selectedNode.id ||
                  (blastRadiusMode &&
                    connectedNodeIds.has(edge.source) &&
                    connectedNodeIds.has(edge.target)))

              const edgeOpacity = selectedNode ? (isEdgeHighlighted ? 1 : 0.12) : 0.65
              const strokeColor = isEdgeHighlighted
                ? '#00d2ff'
                : edge.label.includes('exfil') || edge.label.includes('unauthorized')
                ? '#ef4444'
                : '#334155'

              return (
                <g key={`edge-${edge.source}-${edge.target}-${idx}`}>
                  <line
                    x1={src.x}
                    y1={src.y}
                    x2={dst.x}
                    y2={dst.y}
                    stroke={strokeColor}
                    strokeWidth={isEdgeHighlighted ? 2.5 : 1.5}
                    strokeDasharray={
                      edge.label.includes('unauthorized') || edge.label.includes('exfil') ? '4 3' : 'none'
                    }
                    opacity={edgeOpacity}
                    markerEnd={isEdgeHighlighted ? 'url(#edgeArrowActive)' : 'url(#edgeArrow)'}
                  />
                  {/* Midpoint Label */}
                  {isEdgeHighlighted && (
                    <text
                      x={(src.x + dst.x) / 2}
                      y={(src.y + dst.y) / 2 - 4}
                      fill="#94a3b8"
                      fontSize="9"
                      fontFamily="monospace"
                      textAnchor="middle"
                      className="edge-label"
                    >
                      {edge.label}
                    </text>
                  )}
                </g>
              )
            })}

            {/* Nodes */}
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
                  className="graph-node-group"
                  onClick={() => setSelectedNode(node)}
                  opacity={isDimmed ? 0.2 : 1}
                  style={{ cursor: 'pointer' }}
                >
                  {/* Selection Glow */}
                  {isSelected && (
                    <circle
                      r={radius + 8}
                      fill="none"
                      stroke="#00d2ff"
                      strokeWidth="2"
                      strokeDasharray="4 2"
                      className="node-selection-ring"
                    />
                  )}

                  {/* Connected highlight pulse */}
                  {blastRadiusMode && isConnected && !isSelected && (
                    <circle
                      r={radius + 6}
                      fill="none"
                      stroke={node.threat === 'critical' ? '#ef4444' : node.threat === 'unknown' ? '#64748b' : '#00e5a3'}
                      strokeWidth="1.5"
                      opacity="0.8"
                    />
                  )}

                  {/* Outer Node Body */}
                  <circle
                    r={radius}
                    fill="#14171a"
                    stroke={nodeColor}
                    strokeWidth={isSelected ? 3 : 2}
                  />

                  {/* Inner Node Center */}
                  <circle r={radius - 6} fill={nodeColor} opacity="0.25" />

                  {/* Node Label Text */}
                  <text
                    y={radius + 16}
                    textAnchor="middle"
                    fill={isSelected ? '#ffffff' : '#e2e8f0'}
                    fontSize="11"
                    fontWeight={isSelected ? 'bold' : '500'}
                    fontFamily="var(--font-heading)"
                  >
                    {node.label}
                  </text>

                  <text
                    y={radius + 28}
                    textAnchor="middle"
                    fill="#64748b"
                    fontSize="9"
                    fontFamily="monospace"
                  >
                    {node.type.toUpperCase()}
                  </text>
                </g>
              )
            })}
          </g>
        </svg>

        {/* Legend Overlay */}
        <div className="graph-legend-box">
          <div className="legend-title">Entity Key</div>
          <div className="legend-items">
            <span className="legend-item">
              <i style={{ background: '#38bdf8' }} /> Agent
            </span>
            <span className="legend-item">
              <i style={{ background: '#72c0e5' }} /> Host / Endpoint
            </span>
            <span className="legend-item">
              <i style={{ background: '#64748b' }} /> Threat not reported
            </span>
          </div>
        </div>

        {/* Selected Node Details Drawer */}
        {selectedNode && (
          <aside className="graph-node-drawer" aria-label="Entity Inspector">
            <div className="drawer-header">
              <div className="drawer-title-wrap">
                <span className="entity-type-badge">{selectedNode.type.toUpperCase()}</span>
                <h3>{selectedNode.label}</h3>
              </div>
              <button
                type="button"
                className="close-drawer-btn"
                onClick={() => setSelectedNode(null)}
                aria-label="Close entity inspector"
              >
                ×
              </button>
            </div>

            <div className="drawer-body">
              <div className="drawer-meta-section">
                <div className="meta-pair">
                  <small>IDENTIFIER / DID</small>
                  <strong className="mono">{selectedNode.sub}</strong>
                </div>
                <div className="meta-pair">
                  <small>STATUS</small>
                  <span className={`status-pill ${selectedNode.status}`}>
                    {selectedNode.status.toUpperCase()}
                  </span>
                </div>
                {selectedNode.didClass && (
                  <div className="meta-pair">
                    <small>DID CLASS (v0.7)</small>
                    <span className="mono badge">{selectedNode.didClass}</span>
                  </div>
                )}
                {selectedNode.token && (
                  <div className="meta-pair">
                    <small>ERC-8004 PASSPORT</small>
                    <span className="mono badge accent">{selectedNode.token}</span>
                  </div>
                )}
                <div className="meta-pair">
                  <small>CONNECTED NEIGHBORS</small>
                  <strong>{connectedNodeIds.size - 1} Entities</strong>
                </div>
              </div>

              <div className="drawer-relationships">
                <h4>Direct Connections ({connectedNodeIds.size - 1})</h4>
                <ul className="connected-entities-list">
                  {edges
                    .filter((e) => e.source === selectedNode.id || e.target === selectedNode.id)
                    .map((edge, i) => {
                      const peerId = edge.source === selectedNode.id ? edge.target : edge.source
                      const peer = nodes.find((n) => n.id === peerId)
                      if (!peer) return null
                      return (
                        <li key={i} className="connected-entity-item" onClick={() => setSelectedNode(peer)}>
                          <span className="relationship-label mono">{edge.label}</span>
                          <strong>{peer.label}</strong>
                          <small className="mono">({peer.type})</small>
                        </li>
                      )
                    })}
                </ul>
              </div>

              {/* Remediation & Quick Actions */}
              <div className="drawer-actions">
                {(selectedNode.type === 'host' || selectedNode.type === 'agent') && (
                  <a
                    href={`http://127.0.0.1:8788/#${selectedNode.type === 'host' ? 'graph' : 'agents'}`}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="secondary-btn"
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'center',
                      gap: 6,
                      fontSize: 11,
                      textDecoration: 'none',
                      color: '#38bdf8',
                      border: '1px solid #38bdf8',
                      background: '#091824',
                      padding: '8px 12px',
                      marginBottom: 8,
                    }}
                    title="Drill down into local Edge Cockpit subgraph"
                  >
                    <ExternalLink size={13} />
                    <span>Drill Down to Edge Cockpit</span>
                  </a>
                )}
                {selectedNode.type === 'agent' && (
                  <button
                    type="button"
                    className="secondary-btn"
                    disabled
                    title="Per-agent containment is not wired to a control-plane endpoint in this view"
                  >
                    Containment not wired in this view
                  </button>
                )}
                <button
                  type="button"
                  className="secondary-btn"
                  onClick={() => setBlastRadiusMode(true)}
                >
                  Trace Blast Radius
                </button>
              </div>
            </div>
          </aside>
        )}
      </div>
    </div>
  )
}

export default KnowledgeGraphView;
