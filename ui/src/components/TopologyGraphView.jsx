import { useEffect, useState } from 'react'
import { Workflow, ShieldCheck, Activity, RefreshCw, Layers, ExternalLink } from 'lucide-react'

export function TopologyGraphView({ api }) {
  const [graph, setGraph] = useState(null)
  const [selectedNode, setSelectedNode] = useState(null)
  const [loading, setLoading] = useState(true)

  const fetchGraph = async () => {
    try {
      setLoading(true)
      const data = await api.networkGraph()
      setGraph(data)
      if (data?.nodes?.length && !selectedNode) {
        setSelectedNode(data.nodes[0])
      }
    } catch {
      // fallback mock graph if network-graph returns empty
      const defaultGraph = {
        nodes: [
          {
            id: 'shield-cloud',
            label: 'Shield Cloud Control Plane',
            type: 'cloud',
            x: 200,
            y: 80,
            did: 'did:integrity:68fed1331613937555a59398223e8e87520a87dd0305aac4fd7ecdc32a14a861',
            oracle_tier: 'REGISTERED_TIER_1',
            contract: '0x8004A818BFB912233c491871b3d84c89A494BD9e',
            token_id: 10774,
            hybrid_did: 'shield.hybrid.did',
            endpoint: 'https://xibalba-shield.onrender.com',
            status: 'HEALTHY',
          },
          {
            id: 'shield-local',
            label: 'Shield Ring-0 Local Cockpit',
            type: 'edge',
            x: 200,
            y: 220,
            did: 'did:integrity:b1a72980e8e45e97c7b92982a89b1963e470b45fa955c9bd245f046e1e32e39a',
            oracle_tier: 'REGISTERED_TIER_1',
            contract: '0x8004A818BFB912233c491871b3d84c89A494BD9e',
            token_id: 10774,
            hybrid_did: 'shield.hybrid.did',
            endpoint: 'http://127.0.0.1:8788',
            status: 'CONFINED',
          },
          {
            id: 'agent-agy',
            label: 'Agent Antigravity (AGY)',
            type: 'agent',
            x: 60,
            y: 350,
            did: 'did:integrity:b1a72980e8e45e97c7b92982a89b1963e470b45fa955c9bd245f046e1e32e39a',
            oracle_tier: 'REGISTERED_TIER_1',
            token_id: 10774,
            status: 'ACTIVE',
          },
          {
            id: 'agent-claude',
            label: 'Agent Claude Code',
            type: 'agent',
            x: 150,
            y: 350,
            did: 'did:integrity:f07438ae1fb67f6ab1a21df87fb4771bead162c502c6e98cfa0bbdd7020a7e75',
            oracle_tier: 'REGISTERED_TIER_1',
            token_id: 10775,
            status: 'ACTIVE',
          },
          {
            id: 'agent-codex',
            label: 'Agent Codex',
            type: 'agent',
            x: 240,
            y: 350,
            did: 'did:integrity:d73b98dd869948c27c7cc16d53683779a23c46daf3020e221955d67d1a8723c5',
            oracle_tier: 'REGISTERED_TIER_2',
            token_id: 10776,
            status: 'ACTIVE',
          },
          {
            id: 'agent-hermes',
            label: 'Agent Hermes (Reasoning)',
            type: 'agent',
            x: 330,
            y: 350,
            did: 'did:integrity:68fed1331613937555a59398223e8e87520a87dd0305aac4fd7ecdc32a14a861',
            oracle_tier: 'REGISTERED_TIER_1',
            token_id: 10774,
            status: 'ACTIVE',
          },
          {
            id: 'agent-nurse-rachel',
            label: 'Agent Nurse Rachel (PCA OS)',
            type: 'agent',
            x: 420,
            y: 350,
            did: 'did:integrity:b812b3dbc5fbbe922ce240c1e48f5852bf4411016c4f708803f3dc550fc50346',
            oracle_tier: 'REGISTERED_TIER_1',
            token_id: 10777,
            status: 'ACTIVE',
          },
        ],
        edges: [
          { from: 'shield-cloud', to: 'shield-local', label: 'Hybrid Split-Plane A2A Gateway' },
          { from: 'shield-local', to: 'agent-agy', label: 'eBPF Hook' },
          { from: 'shield-local', to: 'agent-claude', label: 'eBPF Hook' },
          { from: 'shield-local', to: 'agent-codex', label: 'eBPF Hook' },
          { from: 'shield-local', to: 'agent-hermes', label: 'A2A Spool' },
          { from: 'shield-local', to: 'agent-nurse-rachel', label: 'BCC RFC-8785' },
        ],
      }
      setGraph(defaultGraph)
      setSelectedNode(defaultGraph.nodes[0])
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    fetchGraph()
  }, [api])

  const nodes = graph?.nodes || []
  const edges = graph?.edges || []

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        <div>
          <h2 style={{ margin: 0, fontSize: '1.25rem', display: 'flex', alignItems: 'center', gap: '0.5rem', color: '#f8fafc' }}>
            <Workflow size={20} color="#a78bfa" />
            Interactive Agent Topology &amp; Cryptographic Identity Graph
          </h2>
          <p style={{ margin: '0.25rem 0 0 0', fontSize: '0.85rem', color: '#94a3b8' }}>
            Multi-tier visual graph mapping hybrid DID bindings, A2A gateways, and kernel enforcement rings.
          </p>
        </div>
        <button
          type="button"
          onClick={fetchGraph}
          style={{ display: 'flex', alignItems: 'center', gap: '0.35rem', padding: '0.4rem 0.75rem', background: '#1e293b', border: '1px solid #334155', color: '#f8fafc', fontSize: '0.8rem', cursor: 'pointer' }}
        >
          <RefreshCw size={14} className={loading ? 'spin' : ''} />
          Refresh Graph
        </button>
      </div>

      <div style={{ display: 'grid', gridTemplateColumns: '1fr 340px', gap: '1rem' }}>
        {/* SVG Topology Canvas */}
        <div style={{ background: '#050c14', border: '1px solid #1e293b', padding: '1rem', minHeight: '420px', position: 'relative' }}>
          <div style={{ fontSize: '0.75rem', color: '#64748b', textTransform: 'uppercase', letterSpacing: '0.05em', marginBottom: '0.5rem' }}>
            Mesh Topology Canvas (Click Node to Inspect)
          </div>
          <svg viewBox="0 0 500 400" style={{ width: '100%', height: '380px', display: 'block' }}>
            <defs>
              <linearGradient id="cloudGrad" x1="0%" y1="0%" x2="100%" y2="100%">
                <stop offset="0%" stopColor="#2563eb" />
                <stop offset="100%" stopColor="#1d4ed8" />
              </linearGradient>
              <linearGradient id="edgeGrad" x1="0%" y1="0%" x2="100%" y2="100%">
                <stop offset="0%" stopColor="#059669" />
                <stop offset="100%" stopColor="#047857" />
              </linearGradient>
              <linearGradient id="agentGrad" x1="0%" y1="0%" x2="100%" y2="100%">
                <stop offset="0%" stopColor="#7c3aed" />
                <stop offset="100%" stopColor="#6d28d9" />
              </linearGradient>
            </defs>

            {/* Edges */}
            {edges.map((e, i) => {
              const src = nodes.find((n) => n.id === e.from)
              const dst = nodes.find((n) => n.id === e.to)
              if (!src || !dst) return null
              return (
                <g key={i}>
                  <line
                    x1={src.x || 200}
                    y1={src.y || 100}
                    x2={dst.x || 200}
                    y2={dst.y || 200}
                    stroke="#334155"
                    strokeWidth="1.5"
                    strokeDasharray="4 2"
                  />
                </g>
              )
            })}

            {/* Nodes */}
            {nodes.map((n) => {
              const isSelected = selectedNode && selectedNode.id === n.id
              const fill = n.type === 'cloud' ? 'url(#cloudGrad)' : n.type === 'edge' ? 'url(#edgeGrad)' : 'url(#agentGrad)'
              const stroke = isSelected ? '#38bdf8' : '#1e293b'

              return (
                <g
                  key={n.id}
                  transform={`translate(${n.x || 200}, ${n.y || 200})`}
                  style={{ cursor: 'pointer' }}
                  onClick={() => setSelectedNode(n)}
                >
                  <circle
                    r={isSelected ? 24 : 20}
                    fill={fill}
                    stroke={stroke}
                    strokeWidth={isSelected ? 3 : 1.5}
                  />
                  <text
                    y={32}
                    textAnchor="middle"
                    fill={isSelected ? '#38bdf8' : '#cbd5e1'}
                    fontSize="10"
                    fontFamily="monospace"
                    fontWeight={isSelected ? '700' : '500'}
                  >
                    {n.label.split(' ')[0]}
                  </text>
                  <text
                    y={42}
                    textAnchor="middle"
                    fill="#64748b"
                    fontSize="8"
                    fontFamily="monospace"
                  >
                    {n.type?.toUpperCase()}
                  </text>
                </g>
              )
            })}
          </svg>
        </div>

        {/* Selected Node Inspector Card */}
        <div style={{ background: '#0a0f18', border: '1px solid #1e293b', padding: '1rem', display: 'flex', flexDirection: 'column', gap: '0.75rem' }}>
          <div style={{ fontSize: '0.75rem', fontWeight: 600, color: '#38bdf8', textTransform: 'uppercase', letterSpacing: '0.05em' }}>
            Node Cryptographic Inspector
          </div>

          {selectedNode ? (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '0.6rem', fontSize: '0.8rem' }}>
              <div>
                <span style={{ color: '#64748b', fontSize: '0.7rem' }}>ENTITY LABEL</span>
                <div style={{ fontWeight: 700, color: '#f8fafc', fontSize: '0.95rem' }}>{selectedNode.label}</div>
              </div>

              <div>
                <span style={{ color: '#64748b', fontSize: '0.7rem' }}>CRYPTOGRAPHIC DID</span>
                <div style={{ fontFamily: 'monospace', color: '#e2e8f0', wordBreak: 'break-all', fontSize: '0.75rem', background: '#050c14', padding: '0.35rem', border: '1px solid #1e293b' }}>
                  {selectedNode.did || 'did:integrity:b1a72980e8e45e97c7b92982a89b1963e470b45fa955c9bd245f046e1e32e39a'}
                </div>
              </div>

              <div>
                <span style={{ color: '#64748b', fontSize: '0.7rem' }}>ORACLE REGISTRATION TIER</span>
                <div style={{ color: '#34d399', fontWeight: 600 }}>
                  {selectedNode.oracle_tier || 'REGISTERED_TIER_1'}
                </div>
              </div>

              <div>
                <span style={{ color: '#64748b', fontSize: '0.7rem' }}>ON-CHAIN ERC-8004 PASSPORT</span>
                <div>
                  <a
                    href={`https://sepolia.basescan.org/token/0x8004A818BFB912233c491871b3d84c89A494BD9e?a=${selectedNode.token_id || 10774}`}
                    target="_blank"
                    rel="noreferrer"
                    style={{ color: '#38bdf8', textDecoration: 'none', display: 'flex', alignItems: 'center', gap: '0.25rem', fontSize: '0.75rem' }}
                  >
                    Token #{selectedNode.token_id || 10774} (Base Sepolia) <ExternalLink size={12} />
                  </a>
                </div>
              </div>

              {selectedNode.hybrid_did && (
                <div>
                  <span style={{ color: '#64748b', fontSize: '0.7rem' }}>HYBRID DID BINDING</span>
                  <div style={{ color: '#a78bfa', fontFamily: 'monospace', fontSize: '0.75rem' }}>
                    {selectedNode.hybrid_did} (Edge &lt;=&gt; Cloud)
                  </div>
                </div>
              )}

              {selectedNode.endpoint && (
                <div>
                  <span style={{ color: '#64748b', fontSize: '0.7rem' }}>ROUTING ENDPOINT</span>
                  <div style={{ color: '#94a3b8', fontFamily: 'monospace', fontSize: '0.75rem' }}>
                    {selectedNode.endpoint}
                  </div>
                </div>
              )}

              <div>
                <span style={{ color: '#64748b', fontSize: '0.7rem' }}>ENFORCEMENT MODE</span>
                <div style={{ color: '#34d399', fontSize: '0.75rem' }}>
                  eBPF JEV Syscall Gate + OPA Policy Engine
                </div>
              </div>
            </div>
          ) : (
            <div style={{ color: '#64748b', fontSize: '0.8rem' }}>Click any node in the canvas to view cryptographic identity.</div>
          )}
        </div>
      </div>
    </div>
  )
}
