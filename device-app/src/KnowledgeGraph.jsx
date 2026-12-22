import { useState, useMemo, useRef } from 'react'
import {
  Search,
  RotateCcw,
  Zap,
  ExternalLink,
} from 'lucide-react'

const INITIAL_NODES = [
  // Agents
  { id: 'agent-rachel', type: 'agent', label: 'Nurse Rachel', sub: 'Clinical OS · operator (did:integrity:b812...)', x: 290, y: 130, status: 'protected', threat: 'none' },
  { id: 'agent-agy', type: 'agent', label: 'AGY Antigravity', sub: 'Operator (did:integrity:b1a7...)', x: 470, y: 130, status: 'protected', threat: 'none', token: '#10774' },
  { id: 'agent-claude', type: 'agent', label: 'Claude Code', sub: 'Auditor (did:integrity:f074...)', x: 620, y: 160, status: 'protected', threat: 'none' },
  { id: 'agent-shield-local-pc', type: 'agent', label: 'shield.local.pc', sub: 'Edge JEV Daemon · this PC (did:integrity:68fe...)', x: 150, y: 300, status: 'protected', threat: 'none' },
  { id: 'agent-shield-local-rachel', type: 'agent', label: 'shield.local.rachel', sub: 'Dedicated enforcer · planned (own DID minted on endpoint)', x: 290, y: 300, status: 'protected', threat: 'none' },
  { id: 'agent-shield-cloud', type: 'agent', label: 'shield.cloud', sub: 'Fleet Defense · shared (did:integrity:2ea1...)', x: 700, y: 290, status: 'protected', threat: 'none' },
  { id: 'agent-shadow', type: 'agent', label: 'Shadow Agent', sub: 'Unregistered Process (PID: 4192)', x: 470, y: 470, status: 'critical', threat: 'high' },

  // Endpoints / Hosts
  { id: 'host-workstation', type: 'host', label: 'xibalba-workstation', sub: 'This PC · Linux 6.8 · POSIX 0600', x: 150, y: 215, status: 'protected', threat: 'none' },
  { id: 'host-rachel-endpoint', type: 'host', label: 'nurse-rachel-endpoint', sub: 'Separate device · PCAOS tenant', x: 290, y: 215, status: 'protected', threat: 'none' },
  { id: 'host-prod-node', type: 'host', label: 'linux-prod-node-01', sub: 'Cluster Gateway · eBPF Ring 0', x: 790, y: 210, status: 'protected', threat: 'none' },

  // MCP Tools
  { id: 'tool-bash', type: 'tool', label: 'mcp_bash_exec', sub: 'Shell Execution Tool', x: 340, y: 320, status: 'guarded', threat: 'medium' },
  { id: 'tool-fs', type: 'tool', label: 'mcp_fs_write', sub: 'Filesystem Access Tool', x: 480, y: 250, status: 'guarded', threat: 'none' },
  { id: 'tool-cortex', type: 'tool', label: 'super_cortex', sub: 'Cognitive Memory Fabric', x: 520, y: 350, status: 'protected', threat: 'none' },
  { id: 'tool-wallet', type: 'tool', label: 'solana_actor_wallet', sub: 'Web3 Actor 0x388D...', x: 380, y: 200, status: 'protected', threat: 'none' },

  // OPA Rego Policies
  { id: 'policy-firewall', type: 'policy', label: 'mcp_firewall.rego', sub: 'OPA Tool Call Guardrail', x: 280, y: 420, status: 'enforced', threat: 'none' },
  { id: 'policy-hipaa', type: 'policy', label: 'hipaa_phi_confinement', sub: 'HIPAA §164.312 Safeguard', x: 180, y: 90, status: 'enforced', threat: 'none' },
  { id: 'policy-breaker', type: 'policy', label: 'wallet_breaker.rego', sub: 'Budget & Gas Breaker', x: 560, y: 70, status: 'enforced', threat: 'none' },
  { id: 'policy-egress', type: 'policy', label: 'network_egress.rego', sub: 'Domain & Socket Allowlist', x: 640, y: 420, status: 'enforced', threat: 'none' },

  // Network Destinations
  { id: 'net-openai', type: 'network', label: 'api.openai.com', sub: 'Authorized HTTPS 443', x: 760, y: 90, status: 'allowed', threat: 'none' },
  { id: 'net-base', type: 'network', label: 'sepolia.base.org', sub: 'Base Sepolia RPC 8545', x: 460, y: 20, status: 'allowed', threat: 'none' },
  { id: 'net-c2', type: 'network', label: 'c2-malicious.xyz', sub: 'TCP 4444 (BLOCKED)', x: 580, y: 520, status: 'blocked', threat: 'critical' },

  // Incident
  { id: 'inc-exfil', type: 'threat', label: 'Exfil Blocked #104', sub: 'Blocked unauthorized egress', x: 720, y: 480, status: 'contained', threat: 'critical' },
]

const INITIAL_EDGES = [
  // Agents to hosts
  { source: 'agent-rachel', target: 'host-rachel-endpoint', label: 'runs_on' },
  { source: 'agent-shield-local-pc', target: 'host-workstation', label: 'runs_on' },
  { source: 'agent-shield-local-rachel', target: 'host-rachel-endpoint', label: 'runs_on' },
  // Dedicated per-endpoint locals escalate to the one shared shield.cloud
  { source: 'agent-shield-local-pc', target: 'agent-shield-cloud', label: 'escalates_to_shared_cloud' },
  { source: 'agent-shield-local-rachel', target: 'agent-shield-cloud', label: 'escalates_to_shared_cloud' },
  { source: 'agent-agy', target: 'host-workstation', label: 'runs_on' },
  { source: 'agent-claude', target: 'host-prod-node', label: 'runs_on' },
  { source: 'agent-shield-cloud', target: 'host-prod-node', label: 'runs_on' },
  { source: 'agent-shadow', target: 'host-workstation', label: 'unregistered_run' },

  // Agents to tools
  { source: 'agent-rachel', target: 'tool-fs', label: 'accesses' },
  { source: 'agent-agy', target: 'tool-bash', label: 'invokes' },
  { source: 'agent-agy', target: 'tool-wallet', label: 'signs_with' },
  { source: 'agent-agy', target: 'tool-cortex', label: 'memories' },
  { source: 'agent-claude', target: 'tool-cortex', label: 'audits' },
  { source: 'agent-shadow', target: 'tool-bash', label: 'unauthorized_call' },

  // Policies enforcing tools and agents
  { source: 'policy-hipaa', target: 'agent-rachel', label: 'governs' },
  { source: 'policy-hipaa', target: 'agent-shield-local-rachel', label: 'enforces' },
  { source: 'policy-breaker', target: 'tool-wallet', label: 'caps_budget' },
  { source: 'policy-firewall', target: 'tool-bash', label: 'filters_calls' },
  { source: 'policy-egress', target: 'agent-shield-local-pc', label: 'enforces' },

  // Tools/Agents to network
  { source: 'agent-shield-cloud', target: 'net-openai', label: 'inference' },
  { source: 'tool-wallet', target: 'net-base', label: 'erc8004_tx' },
  { source: 'agent-shadow', target: 'net-c2', label: 'exfil_attempt' },
  { source: 'policy-egress', target: 'net-c2', label: 'blocks_flow' },
  { source: 'net-c2', target: 'inc-exfil', label: 'generated_event' },
]

export function KnowledgeGraph({ cloudConsoleUrl = 'https://xibalba-shield.onrender.com' }) {
  const [nodes] = useState(INITIAL_NODES)
  const [edges] = useState(INITIAL_EDGES)
  const [selectedNode, setSelectedNode] = useState(null)
  const [blastRadiusMode, setBlastRadiusMode] = useState(false)
  const [filterType, setFilterType] = useState('ALL')
  const [searchQuery, setSearchQuery] = useState('')
  const [zoomLevel, setZoomLevel] = useState(1)
  const [panOffset, setPanOffset] = useState({ x: 0, y: 0 })
  const [isDraggingCanvas, setIsDraggingCanvas] = useState(false)
  const [dragStart, setDragStart] = useState({ x: 0, y: 0 })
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
    if (type === 'host') return '#a855f7'
    if (type === 'tool') return '#f97316'
    if (type === 'policy') return '#10b981'
    if (type === 'network') return '#06b6d4'
    if (type === 'threat') return '#f43f5e'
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
    <div className="kg-view-container">
      {/* Control Bar */}
      <div className="kg-toolbar">
        <div className="kg-search-wrap">
          <Search size={14} className="kg-search-icon" />
          <input
            type="search"
            placeholder="Search agents, tools, policies, hosts..."
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            className="kg-search-input"
          />
        </div>

        <div className="kg-filter-group" role="radiogroup" aria-label="Filter entity type">
          {['ALL', 'agent', 'host', 'tool', 'policy', 'network', 'threat'].map((type) => (
            <button
              key={type}
              type="button"
              className={`kg-filter-btn ${filterType === type ? 'active' : ''}`}
              onClick={() => setFilterType(type)}
            >
              {type === 'ALL'
                ? 'All'
                : type === 'agent'
                ? 'Agents'
                : type === 'host'
                ? 'Hosts'
                : type === 'tool'
                ? 'Tools'
                : type === 'policy'
                ? 'Policies'
                : type === 'network'
                ? 'Network'
                : 'Threats'}
            </button>
          ))}
        </div>

        <div className="kg-actions">
          <button
            type="button"
            className={`btn btn-secondary kg-blast-btn ${blastRadiusMode ? 'active' : ''}`}
            onClick={() => setBlastRadiusMode((v) => !v)}
            title="Toggle multi-hop blast radius analysis"
          >
            <Zap size={13} />
            <span>{blastRadiusMode ? 'Blast Radius: ON' : 'Blast Radius'}</span>
          </button>
          <div className="kg-zoom-group">
            <button
              type="button"
              className="kg-zoom-btn"
              onClick={() => setZoomLevel((z) => Math.max(0.6, z - 0.15))}
            >
              -
            </button>
            <span className="kg-zoom-label mono">{Math.round(zoomLevel * 100)}%</span>
            <button
              type="button"
              className="kg-zoom-btn"
              onClick={() => setZoomLevel((z) => Math.min(1.8, z + 0.15))}
            >
              +
            </button>
          </div>
          <button
            type="button"
            className="btn btn-secondary kg-reset-btn"
            onClick={resetView}
            title="Reset canvas"
          >
            <RotateCcw size={13} />
          </button>
          <a
            href={`${(cloudConsoleUrl || 'https://xibalba-shield.onrender.com').replace(/\/+$/, '')}/#graph`}
            target="_blank"
            rel="noopener noreferrer"
            className="btn btn-secondary kg-cloud-link-btn"
            title="Open Enterprise Macro Topology in Cloud Console"
            style={{ textDecoration: 'none', display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 11 }}
          >
            <ExternalLink size={13} />
            <span>Macro Graph</span>
          </a>
        </div>
      </div>

      {/* Main Canvas Area */}
      <div className="kg-canvas-wrapper">
        <svg
          ref={svgRef}
          className="kg-svg-canvas"
          viewBox="0 0 960 600"
          onMouseDown={handleMouseDown}
          onMouseMove={handleMouseMove}
          onMouseUp={handleMouseUp}
          role="img"
          aria-label="Topological Knowledge Graph"
        >
          <defs>
            <pattern id="kgPattern" width="40" height="40" patternUnits="userSpaceOnUse">
              <path d="M 40 0 L 0 0 0 40" fill="none" stroke="rgba(255, 255, 255, 0.04)" strokeWidth="1" />
            </pattern>
            <marker
              id="kgArrow"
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
              id="kgArrowActive"
              viewBox="0 0 10 10"
              refX="18"
              refY="5"
              markerWidth="6"
              markerHeight="6"
              orient="auto-start-reverse"
            >
              <path d="M 0 0 L 10 5 L 0 10 z" fill="#38bdf8" />
            </marker>
          </defs>

          <rect width="100%" height="100%" fill="url(#kgPattern)" className="kg-canvas-bg" />

          <g transform={`translate(${panOffset.x}, ${panOffset.y}) scale(${zoomLevel})`}>
            {/* Edges */}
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
                ? '#38bdf8'
                : edge.label.includes('exfil') || edge.label.includes('unauthorized')
                ? '#ef4444'
                : '#334155'

              return (
                <g key={`kg-edge-${edge.source}-${edge.target}-${idx}`}>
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
                    markerEnd={isEdgeHighlighted ? 'url(#kgArrowActive)' : 'url(#kgArrow)'}
                  />
                  {isEdgeHighlighted && (
                    <text
                      x={(src.x + dst.x) / 2}
                      y={(src.y + dst.y) / 2 - 4}
                      fill="#94a3b8"
                      fontSize="9"
                      fontFamily="monospace"
                      textAnchor="middle"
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
                  className="kg-node-group"
                  onClick={() => setSelectedNode(node)}
                  opacity={isDimmed ? 0.2 : 1}
                  style={{ cursor: 'pointer' }}
                >
                  {isSelected && (
                    <circle
                      r={radius + 8}
                      fill="none"
                      stroke="#38bdf8"
                      strokeWidth="2"
                      strokeDasharray="4 2"
                    />
                  )}

                  {blastRadiusMode && isConnected && !isSelected && (
                    <circle
                      r={radius + 6}
                      fill="none"
                      stroke={node.threat === 'critical' ? '#ef4444' : '#10b981'}
                      strokeWidth="1.5"
                      opacity="0.8"
                    />
                  )}

                  <circle
                    r={radius}
                    fill="#0c121d"
                    stroke={nodeColor}
                    strokeWidth={isSelected ? 3 : 2}
                  />

                  <circle r={radius - 6} fill={nodeColor} opacity="0.25" />

                  <text
                    y={radius + 16}
                    textAnchor="middle"
                    fill={isSelected ? '#ffffff' : '#e2e8f0'}
                    fontSize="11"
                    fontWeight={isSelected ? 'bold' : '500'}
                    fontFamily="monospace"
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

        {/* Legend */}
        <div className="kg-legend">
          <div className="kg-legend-title">Entity Key</div>
          <div className="kg-legend-items">
            <span className="kg-legend-item"><i style={{ background: '#38bdf8' }} /> Agent</span>
            <span className="kg-legend-item"><i style={{ background: '#a855f7' }} /> Host</span>
            <span className="kg-legend-item"><i style={{ background: '#f97316' }} /> MCP Tool</span>
            <span className="kg-legend-item"><i style={{ background: '#10b981' }} /> OPA Policy</span>
            <span className="kg-legend-item"><i style={{ background: '#06b6d4' }} /> Network</span>
            <span className="kg-legend-item"><i style={{ background: '#ef4444' }} /> High Threat</span>
          </div>
        </div>

        {/* Inspector Drawer */}
        {selectedNode && (
          <aside className="kg-drawer" aria-label="Entity Inspector">
            <div className="kg-drawer-header">
              <div>
                <span className="kg-badge">{selectedNode.type.toUpperCase()}</span>
                <h3>{selectedNode.label}</h3>
              </div>
              <button
                type="button"
                className="kg-close-btn"
                onClick={() => setSelectedNode(null)}
              >
                ×
              </button>
            </div>

            <div className="kg-drawer-body">
              <div className="kg-meta-row">
                <small>IDENTIFIER / DID</small>
                <div className="mono">{selectedNode.sub}</div>
              </div>
              <div className="kg-meta-row">
                <small>STATUS</small>
                <span className={`status-pill ${selectedNode.status}`}>
                  {selectedNode.status.toUpperCase()}
                </span>
              </div>
              {selectedNode.token && (
                <div className="kg-meta-row">
                  <small>ERC-8004 PASSPORT</small>
                  <span className="mono badge">{selectedNode.token}</span>
                </div>
              )}
              <div className="kg-meta-row">
                <small>CONNECTED NEIGHBORS</small>
                <strong>{connectedNodeIds.size - 1} Entities</strong>
              </div>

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
                        <div
                          key={i}
                          className="kg-connection-item"
                          onClick={() => setSelectedNode(peer)}
                        >
                          <span className="mono relationship-label">{edge.label}</span>
                          <strong>{peer.label}</strong>
                          <small className="mono">({peer.type})</small>
                        </div>
                      )
                    })}
                </div>
              </div>

              <div className="kg-drawer-actions">
                {selectedNode.type === 'agent' && (
                  <button
                    type="button"
                    className="btn btn-danger"
                    onClick={() => alert(`Quarantine triggered for ${selectedNode.label}`)}
                  >
                    Quarantine Agent
                  </button>
                )}
                {selectedNode.type === 'tool' && (
                  <button
                    type="button"
                    className="btn btn-primary"
                    onClick={() => alert(`Rego firewall rule generated for ${selectedNode.label}`)}
                  >
                    Create OPA Guardrail
                  </button>
                )}
                {selectedNode.type === 'network' && selectedNode.status !== 'blocked' && (
                  <button
                    type="button"
                    className="btn btn-danger"
                    onClick={() => alert(`Blocked network traffic to ${selectedNode.label}`)}
                  >
                    Block Flow (nftables)
                  </button>
                )}
                <button
                  type="button"
                  className="btn btn-secondary"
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

export default KnowledgeGraph
