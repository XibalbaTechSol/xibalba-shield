import { useMemo, useState } from 'react'
import { List, Network } from 'lucide-react'
import { EmptyState, Pill } from '../components/v07/OntologyPrimitives'
import { classifyDid, shortId, splitRealAndSynthetic } from '../ontology/v07'

const NODE_COLORS = {
  host: '#60a5fa',
  subject: '#34d399',
  legacy: '#fbbf24',
  core: '#93c5fd',
  cortex: '#a78bfa',
}

export function TopologyView({ fleet = [], coreStatus, devices = [], onSelectAgent }) {
  const [viewMode, setViewMode] = useState('graph')
  const [selectedNode, setSelectedNode] = useState(null)

  const { real } = useMemo(() => splitRealAndSynthetic(fleet), [fleet])

  const graph = useMemo(() => {
    const nodes = []
    const edges = []
    const hostMap = new Map()

    // Core nodes (left column)
    nodes.push({
      id: 'core:oracle',
      kind: 'core',
      label: 'Integrity Oracle',
      sub: coreStatus?.oracle?.state || 'unknown',
      x: 110,
      y: 120,
    })
    nodes.push({
      id: 'core:bcc',
      kind: 'core',
      label: 'BCC Middleware',
      sub: coreStatus?.bcc?.state || 'unknown',
      x: 110,
      y: 260,
    })

    // Host nodes (right column)
    const allHosts = new Set()
    for (const d of devices) {
      if (d.device_id) allHosts.add(d.device_id)
    }
    for (const a of real) {
      if (Array.isArray(a.hosts) && a.hosts.length > 0) {
        a.hosts.forEach((h) => allHosts.add(h.host_name || h.host))
      } else if (Array.isArray(a.devices) && a.devices.length > 0) {
        a.devices.forEach((d) => allHosts.add(d.device_id))
      }
    }
    const hostList = Array.from(allHosts).filter(Boolean).slice(0, 8)
    hostList.forEach((h, i) => {
      const id = `host:${h}`
      const y = 80 + i * (hostList.length > 1 ? 280 / (hostList.length - 1) : 0)
      hostMap.set(h, id)
      nodes.push({ id, kind: 'host', label: h, sub: 'xb:Host', x: 760, y })
    })

    // Subject nodes (center column)
    const agentsSlice = real.slice(0, 12)
    agentsSlice.forEach((a, i) => {
      const did = a.did || a.agent_id
      const cls = classifyDid(did, a.did_class)
      const id = `agent:${did}`
      const y = agentsSlice.length > 1 ? 50 + i * (340 / (agentsSlice.length - 1)) : 210
      nodes.push({
        id,
        kind: cls.id === 'SubjectId' ? 'subject' : 'legacy',
        label: a.display_name || a.name || a.handle || shortId(did, 10, 4),
        sub: cls.id,
        x: 430,
        y,
        agent: a,
      })
      if (a.oracle_registered) {
        edges.push({ from: id, to: 'core:oracle', label: 'registered' })
      }
      edges.push({ from: id, to: 'core:bcc', label: 'gated by' })

      const placed = []
      if (Array.isArray(a.hosts)) a.hosts.forEach((h) => placed.push(h.host_name || h.host))
      if (Array.isArray(a.devices)) a.devices.forEach((d) => placed.push(d.device_id))
      for (const h of new Set(placed)) {
        if (hostMap.has(h)) {
          edges.push({ from: id, to: hostMap.get(h), label: 'xb:runsOn' })
        }
      }
    })

    return { nodes, edges }
  }, [real, devices, coreStatus])

  const byId = useMemo(() => new Map(graph.nodes.map((n) => [n.id, n])), [graph.nodes])

  return (
    <div>
      <div className="view-head">
        <div>
          <h2>Topology Graph</h2>
          <p>
            v0.7 structural map connecting <span className="mono">xb:Subject</span> identities, <span className="mono">xb:Host</span> placement (<span className="mono">xb:runsOn</span>), and Render <span className="mono">integrity-core</span> planes.
          </p>
        </div>
        <div className="view-actions">
          <button
            type="button"
            className={`btn btn-sm ${viewMode === 'graph' ? 'btn-primary' : ''}`}
            onClick={() => setViewMode('graph')}
          >
            <Network size={12} /> Graph
          </button>
          <button
            type="button"
            className={`btn btn-sm ${viewMode === 'list' ? 'btn-primary' : ''}`}
            onClick={() => setViewMode('list')}
          >
            <List size={12} /> Accessible List
          </button>
        </div>
      </div>

      {real.length === 0 ? (
        <EmptyState
          title="No subjects to plot"
          description="Enroll a device or load an xb:FleetMembership snapshot to render the live topology."
        />
      ) : viewMode === 'list' ? (
        <section className="panel">
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Source Node</th>
                  <th>Relation</th>
                  <th>Target Node</th>
                </tr>
              </thead>
              <tbody>
                {graph.edges.map((e, i) => (
                  <tr key={i}>
                    <td className="mono small">{byId.get(e.from)?.label || e.from}</td>
                    <td><Pill tone="muted">{e.label}</Pill></td>
                    <td className="mono small">{byId.get(e.to)?.label || e.to}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      ) : (
        <div className="panel" style={{ padding: 12 }}>
          <div className="row-inline" style={{ marginBottom: 10, gap: 12 }}>
            <Pill tone="ok">SubjectId (durable)</Pill>
            <Pill tone="warn">LegacyKeyId</Pill>
            <Pill tone="accent">xb:Host</Pill>
            <Pill tone="muted">Integrity Core</Pill>
          </div>
          <div className="topo-stage">
            <svg viewBox="0 0 880 430" width="100%" height="100%" role="img" aria-label="Agent and host topology graph">
              {graph.edges.map((e, i) => {
                const a = byId.get(e.from)
                const b = byId.get(e.to)
                if (!a || !b) return null
                return (
                  <line
                    key={i}
                    x1={a.x}
                    y1={a.y}
                    x2={b.x}
                    y2={b.y}
                    stroke="#2f394d"
                    strokeWidth={e.label === 'xb:runsOn' ? 1.8 : 1}
                    strokeDasharray={e.label === 'gated by' ? '4 4' : undefined}
                  />
                )
              })}
              {graph.nodes.map((n) => {
                const color = NODE_COLORS[n.kind] || '#9aa7ba'
                const active = selectedNode?.id === n.id
                return (
                  <g
                    key={n.id}
                    className="topo-node"
                    transform={`translate(${n.x}, ${n.y})`}
                    onClick={() => {
                      setSelectedNode(n)
                      if (n.agent && onSelectAgent) onSelectAgent(n.agent)
                    }}
                  >
                    <rect
                      x={-84}
                      y={-22}
                      width={168}
                      height={44}
                      rx={5}
                      fill="#11151d"
                      stroke={active ? color : '#2f394d'}
                      strokeWidth={active ? 2 : 1}
                    />
                    <circle cx={-68} cy={0} r={4.5} fill={color} />
                    <text x={-56} y={-2} fill="#e6ebf2" fontSize={11.5} fontWeight={600}>
                      {String(n.label).slice(0, 18)}
                    </text>
                    <text x={-56} y={12} fill="#7d8ba3" fontSize={10} fontFamily="monospace">
                      {String(n.sub).slice(0, 20)}
                    </text>
                  </g>
                )
              })}
            </svg>
          </div>
          {selectedNode ? (
            <div className="panel-inset small muted" style={{ marginTop: 10 }}>
              Selected: <strong style={{ color: 'var(--text)' }}>{selectedNode.label}</strong> ({selectedNode.sub})
            </div>
          ) : null}
        </div>
      )}
    </div>
  )
}
