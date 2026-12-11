import React, { useState, useMemo } from 'react';
import {
  ShieldAlert,
  ShieldCheck,
  Shield,
  Wifi,
  Radio,
  Ban,
  CheckCircle2,
  RefreshCw,
  Search,
  Filter,
  Lock,
  Unlock,
  AlertTriangle,
  Server,
  Layers,
  ArrowUpRight,
  ArrowDownLeft,
  Activity,
  Sliders,
  ExternalLink
} from 'lucide-react';

const INITIAL_PORTS = [
  { id: 'p1', proto: 'TCP', localIp: '127.0.0.1', localPort: 8000, remoteIp: '0.0.0.0', remotePort: 0, state: 'LISTEN', pid: 48921, process: 'shield-backend', agent: 'system', safe: true, inode: 341829 },
  { id: 'p2', proto: 'TCP', localIp: '127.0.0.1', localPort: 8765, remoteIp: '0.0.0.0', remotePort: 0, state: 'LISTEN', pid: 49012, process: 'shield-local-api', agent: 'system', safe: true, inode: 341901 },
  { id: 'p3', proto: 'TCP', localIp: '127.0.0.1', localPort: 6767, remoteIp: '0.0.0.0', remotePort: 0, state: 'LISTEN', pid: 32104, process: 'supermemory-local', agent: 'cortex-memory', safe: true, inode: 298112 },
  { id: 'p4', proto: 'TCP', localIp: '10.0.4.12', localPort: 44238, remoteIp: '142.250.190.46', remotePort: 443, state: 'ESTABLISHED', pid: 51204, process: 'python3 (nurse-rachel)', agent: 'did:integrity:b812b3', safe: true, inode: 452109 },
  { id: 'p5', proto: 'TCP', localIp: '10.0.4.12', localPort: 51920, remoteIp: '104.18.26.112', remotePort: 443, state: 'ESTABLISHED', pid: 51982, process: 'node (claude-runner)', agent: 'did:integrity:f07438', safe: true, inode: 458920 },
  { id: 'p6', proto: 'TCP', localIp: '10.0.4.12', localPort: 38910, remoteIp: '198.51.100.23', remotePort: 9001, state: 'SYN_SENT', pid: 60124, process: 'curl (unauthorized)', agent: 'SHADOW-AI-UNTRACKED', safe: false, inode: 489012 },
  { id: 'p7', proto: 'TCP', localIp: '127.0.0.1', localPort: 8545, remoteIp: '0.0.0.0', remotePort: 0, state: 'LISTEN', pid: 18920, process: 'anvil (local-evm)', agent: 'xibalba-quant', safe: true, inode: 198201 },
  { id: 'p8', proto: 'TCP', localIp: '10.0.4.12', localPort: 49120, remoteIp: '185.199.108.153', remotePort: 443, state: 'ESTABLISHED', pid: 52109, process: 'git (fetch)', agent: 'agy-orchestrator', safe: true, inode: 461029 }
];

const INITIAL_FLOWS = [
  { id: 'fl-1', agent: 'Nurse Rachel (Clinical Intake)', agentDid: 'did:integrity:b812b3dbc5fbbe922ce240c1e48f5852bf4411016c4f708803f3dc550fc50346', dest: 'generativelanguage.googleapis.com:443', proto: 'TLSv1.3', bytesSent: '2.4 MB', bytesRecv: '18.9 MB', status: 'ALLOW', profile: 'Strict', time: '12s ago' },
  { id: 'fl-2', agent: 'Claude Code Engineer', agentDid: 'did:integrity:f07438ae1fb67f6ab1a21df87fb4771bead162c502c6e98cfa0bbdd7020a7e75', dest: 'api.github.com:443', proto: 'TLSv1.3', bytesSent: '840 KB', bytesRecv: '4.1 MB', status: 'ALLOW', profile: 'Permissive', time: '34s ago' },
  { id: 'fl-3', agent: 'Codex Dev Agent', agentDid: 'did:integrity:d73b98dd869948c27c7cc16d53683779a23c46daf3020e221955d67d1a8723c5', dest: 'registry.npmjs.org:443', proto: 'TLSv1.3', bytesSent: '1.1 MB', bytesRecv: '12.8 MB', status: 'ALLOW', profile: 'Permissive', time: '1m ago' },
  { id: 'fl-4', agent: 'Shadow Python Worker #44', agentDid: 'UNKNOWN (Shadow AI)', dest: '198.51.100.23:9001 (Direct IP / Non-TLS)', proto: 'TCP', bytesSent: '45 KB', bytesRecv: '0 B', status: 'BLOCKED', profile: 'Isolated', time: '3m ago' },
  { id: 'fl-5', agent: 'Antigravity Orchestrator', agentDid: 'did:integrity:b1a72980e8e45e97c7b92982a89b1963e470b45fa955c9bd245f046e1e32e39a', dest: '127.0.0.1:8765 (Local API Loopback)', proto: 'HTTP', bytesSent: '512 KB', bytesRecv: '1.8 MB', status: 'ALLOW', profile: 'Strict', time: '5s ago' }
];

const INITIAL_PROFILES = {
  'did:integrity:b812b3dbc5fbbe922ce240c1e48f5852bf4411016c4f708803f3dc550fc50346': 'Strict',
  'did:integrity:f07438ae1fb67f6ab1a21df87fb4771bead162c502c6e98cfa0bbdd7020a7e75': 'Permissive',
  'did:integrity:d73b98dd869948c27c7cc16d53683779a23c46daf3020e221955d67d1a8723c5': 'Permissive',
  'did:integrity:b1a72980e8e45e97c7b92982a89b1963e470b45fa955c9bd245f046e1e32e39a': 'Strict',
  'UNKNOWN (Shadow AI)': 'Isolated'
};

export default function NetworkSecurityView({ currentProfile, onRefresh }) {
  const [ports, setPorts] = useState(INITIAL_PORTS);
  const [flows, setFlows] = useState(INITIAL_FLOWS);
  const [profiles, setProfiles] = useState(INITIAL_PROFILES);
  const [airGapped, setAirGapped] = useState(false);
  const [blockedDestinations, setBlockedDestinations] = useState([
    '198.51.100.23:9001',
    'pastebin.com',
    'transfer.sh'
  ]);
  const [activeTab, setActiveTab] = useState('flows'); // 'flows' | 'ports' | 'egress' | 'blocklist'
  const [searchQuery, setSearchQuery] = useState('');
  const [statusFilter, setStatusFilter] = useState('ALL');

  // Actions
  const handleBlockFlow = (dest) => {
    if (!blockedDestinations.includes(dest)) {
      setBlockedDestinations(prev => [...prev, dest]);
    }
    setFlows(prev => prev.map(f => f.dest === dest ? { ...f, status: 'BLOCKED' } : f));
  };

  const handleUnblock = (dest) => {
    setBlockedDestinations(prev => prev.filter(d => d !== dest));
    setFlows(prev => prev.map(f => f.dest === dest ? { ...f, status: 'ALLOW' } : f));
  };

  const handleProfileChange = (did, newProfile) => {
    setProfiles(prev => ({ ...prev, [did]: newProfile }));
  };

  const handleToggleAirGap = () => {
    setAirGapped(prev => !prev);
  };

  const filteredFlows = useMemo(() => {
    return flows.filter(f => {
      const matchSearch = searchQuery === '' ||
        f.agent.toLowerCase().includes(searchQuery.toLowerCase()) ||
        f.dest.toLowerCase().includes(searchQuery.toLowerCase()) ||
        f.agentDid.toLowerCase().includes(searchQuery.toLowerCase());
      const matchStatus = statusFilter === 'ALL' || f.status === statusFilter;
      return matchSearch && matchStatus;
    });
  }, [flows, searchQuery, statusFilter]);

  const filteredPorts = useMemo(() => {
    return ports.filter(p => {
      return searchQuery === '' ||
        p.process.toLowerCase().includes(searchQuery.toLowerCase()) ||
        p.localPort.toString().includes(searchQuery) ||
        p.remoteIp.includes(searchQuery);
    });
  }, [ports, searchQuery]);

  return (
    <div className="network-security-view space-y-6">
      {/* Header Banner & Air Gap Switch */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 p-5 bg-[var(--surface-primary,#1b1f23)] border border-[var(--border,#262b30)]">
        <div>
          <div className="flex items-center gap-2">
            <Radio className="w-5 h-5 text-[var(--accent-500,#749dc4)] animate-pulse" />
            <h2 className="text-xl font-bold uppercase tracking-wider font-mono text-[var(--text-primary,#e6edf3)]">
              Network Security & Port Sentinel
            </h2>
            <span className="px-2 py-0.5 text-xs font-mono bg-[var(--surface-secondary,#262b30)] text-[var(--accent-400,#8cb2d9)] border border-[var(--border,#3b434c)]">
              KERNEL /PROC/NET/TCP
            </span>
          </div>
          <p className="text-xs text-[var(--text-secondary,#8b949e)] mt-1">
            Real-time eBPF & socket monitor with per-agent egress confinement, nftables packet filtering, and air-gap fail-safe.
          </p>
        </div>

        <div className="flex items-center gap-4">
          <div className="flex items-center gap-3 px-4 py-2 bg-[var(--surface-secondary,#14171a)] border border-[var(--border,#262b30)]">
            <div className="flex flex-col text-right">
              <span className="text-xs font-mono font-semibold text-[var(--text-primary,#e6edf3)]">
                {airGapped ? 'AIR-GAP ENFORCED' : 'EGRESS CONNECTED'}
              </span>
              <span className="text-[10px] text-[var(--text-secondary,#8b949e)]">
                {airGapped ? 'All non-loopback egress dropped' : 'Policies dynamically filter outbound calls'}
              </span>
            </div>
            <button
              onClick={handleToggleAirGap}
              className={`p-2 transition-colors ${
                airGapped
                  ? 'bg-rose-500/20 text-rose-400 border border-rose-500/40 hover:bg-rose-500/30'
                  : 'bg-[var(--surface-tertiary,#262b30)] text-[var(--text-secondary,#8b949e)] border border-[var(--border,#3b434c)] hover:text-white'
              }`}
              title={airGapped ? 'Disable Air-Gap' : 'Engage Emergency Air-Gap'}
            >
              {airGapped ? <Lock className="w-5 h-5" /> : <Unlock className="w-5 h-5" />}
            </button>
          </div>
        </div>
      </div>

      {/* Metric Tiles */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
        <div className="p-4 bg-[var(--surface-primary,#1b1f23)] border border-[var(--border,#262b30)]">
          <div className="flex items-center justify-between text-xs text-[var(--text-secondary,#8b949e)] mb-1 font-mono uppercase">
            <span>Listening Sockets</span>
            <Server className="w-4 h-4 text-[var(--accent-400,#8cb2d9)]" />
          </div>
          <div className="text-2xl font-bold font-mono text-[var(--text-primary,#e6edf3)]">
            {ports.filter(p => p.state === 'LISTEN').length}
          </div>
          <div className="text-[10px] text-[var(--text-secondary,#8b949e)] mt-1">
            4 loopback / 0 open to 0.0.0.0
          </div>
        </div>

        <div className="p-4 bg-[var(--surface-primary,#1b1f23)] border border-[var(--border,#262b30)]">
          <div className="flex items-center justify-between text-xs text-[var(--text-secondary,#8b949e)] mb-1 font-mono uppercase">
            <span>Active Agent Flows</span>
            <ArrowUpRight className="w-4 h-4 text-emerald-400" />
          </div>
          <div className="text-2xl font-bold font-mono text-[var(--text-primary,#e6edf3)]">
            {flows.filter(f => f.status === 'ALLOW').length}
          </div>
          <div className="text-[10px] text-emerald-400/80 mt-1">
            100% verified TLS & pinned roots
          </div>
        </div>

        <div className="p-4 bg-[var(--surface-primary,#1b1f23)] border border-[var(--border,#262b30)]">
          <div className="flex items-center justify-between text-xs text-[var(--text-secondary,#8b949e)] mb-1 font-mono uppercase">
            <span>Blocked Flow Rate</span>
            <Ban className="w-4 h-4 text-rose-400" />
          </div>
          <div className="text-2xl font-bold font-mono text-rose-400">
            {flows.filter(f => f.status === 'BLOCKED').length + blockedDestinations.length}
          </div>
          <div className="text-[10px] text-rose-400/80 mt-1">
            nftables drops active in kernel
          </div>
        </div>

        <div className="p-4 bg-[var(--surface-primary,#1b1f23)] border border-[var(--border,#262b30)]">
          <div className="flex items-center justify-between text-xs text-[var(--text-secondary,#8b949e)] mb-1 font-mono uppercase">
            <span>Isolation Profile</span>
            <Shield className="w-4 h-4 text-amber-400" />
          </div>
          <div className="text-2xl font-bold font-mono text-[var(--text-primary,#e6edf3)]">
            {Object.values(profiles).filter(p => p === 'Strict').length} Strict
          </div>
          <div className="text-[10px] text-amber-400/80 mt-1">
            1 Shadow AI isolated
          </div>
        </div>
      </div>

      {/* Tabs & Controls */}
      <div className="bg-[var(--surface-primary,#1b1f23)] border border-[var(--border,#262b30)]">
        <div className="flex flex-col sm:flex-row items-stretch sm:items-center justify-between border-b border-[var(--border,#262b30)] px-4">
          {/* Accessible Modern Tabs */}
          <div role="tablist" aria-label="Network Sections" className="flex overflow-x-auto">
            <button
              role="tab"
              id="tab-flows"
              aria-selected={activeTab === 'flows'}
              aria-controls="panel-flows"
              tabIndex={activeTab === 'flows' ? 0 : -1}
              onClick={() => setActiveTab('flows')}
              className={`px-4 py-3 text-xs font-mono font-semibold uppercase tracking-wider transition-all border-b-2 whitespace-nowrap ${
                activeTab === 'flows'
                  ? 'border-[var(--accent-500,#749dc4)] text-[var(--accent-400,#8cb2d9)] bg-[var(--surface-secondary,#262b30)]/40'
                  : 'border-transparent text-[var(--text-secondary,#8b949e)] hover:text-[var(--text-primary,#e6edf3)]'
              }`}
            >
              Agent Network Flows ({flows.length})
            </button>
            <button
              role="tab"
              id="tab-ports"
              aria-selected={activeTab === 'ports'}
              aria-controls="panel-ports"
              tabIndex={activeTab === 'ports' ? 0 : -1}
              onClick={() => setActiveTab('ports')}
              className={`px-4 py-3 text-xs font-mono font-semibold uppercase tracking-wider transition-all border-b-2 whitespace-nowrap ${
                activeTab === 'ports'
                  ? 'border-[var(--accent-500,#749dc4)] text-[var(--accent-400,#8cb2d9)] bg-[var(--surface-secondary,#262b30)]/40'
                  : 'border-transparent text-[var(--text-secondary,#8b949e)] hover:text-[var(--text-primary,#e6edf3)]'
              }`}
            >
              Kernel Socket Sentinel ({ports.length})
            </button>
            <button
              role="tab"
              id="tab-egress"
              aria-selected={activeTab === 'egress'}
              aria-controls="panel-egress"
              tabIndex={activeTab === 'egress' ? 0 : -1}
              onClick={() => setActiveTab('egress')}
              className={`px-4 py-3 text-xs font-mono font-semibold uppercase tracking-wider transition-all border-b-2 whitespace-nowrap ${
                activeTab === 'egress'
                  ? 'border-[var(--accent-500,#749dc4)] text-[var(--accent-400,#8cb2d9)] bg-[var(--surface-secondary,#262b30)]/40'
                  : 'border-transparent text-[var(--text-secondary,#8b949e)] hover:text-[var(--text-primary,#e6edf3)]'
              }`}
            >
              Egress Profiles
            </button>
            <button
              role="tab"
              id="tab-blocklist"
              aria-selected={activeTab === 'blocklist'}
              aria-controls="panel-blocklist"
              tabIndex={activeTab === 'blocklist' ? 0 : -1}
              onClick={() => setActiveTab('blocklist')}
              className={`px-4 py-3 text-xs font-mono font-semibold uppercase tracking-wider transition-all border-b-2 whitespace-nowrap ${
                activeTab === 'blocklist'
                  ? 'border-[var(--accent-500,#749dc4)] text-[var(--accent-400,#8cb2d9)] bg-[var(--surface-secondary,#262b30)]/40'
                  : 'border-transparent text-[var(--text-secondary,#8b949e)] hover:text-[var(--text-primary,#e6edf3)]'
              }`}
            >
              nftables Blocklist ({blockedDestinations.length})
            </button>
          </div>

          <div className="flex items-center gap-2 py-2 sm:py-0">
            <div className="relative">
              <Search className="w-3.5 h-3.5 absolute left-2.5 top-1/2 -translate-y-1/2 text-[var(--text-secondary,#8b949e)]" />
              <input
                type="text"
                placeholder="Filter network..."
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                className="pl-8 pr-3 py-1.5 text-xs font-mono bg-[var(--surface-secondary,#14171a)] border border-[var(--border,#262b30)] text-[var(--text-primary,#e6edf3)] focus:border-[var(--accent-500,#749dc4)] focus:outline-none w-48"
              />
            </div>
            {activeTab === 'flows' && (
              <select
                value={statusFilter}
                onChange={(e) => setStatusFilter(e.target.value)}
                className="px-2 py-1.5 text-xs font-mono bg-[var(--surface-secondary,#14171a)] border border-[var(--border,#262b30)] text-[var(--text-primary,#e6edf3)] focus:outline-none"
              >
                <option value="ALL">All Status</option>
                <option value="ALLOW">Allowed</option>
                <option value="BLOCKED">Blocked</option>
              </select>
            )}
          </div>
        </div>

        {/* Panel 1: Flows Table */}
        {activeTab === 'flows' && (
          <div
            id="panel-flows"
            role="tabpanel"
            aria-labelledby="tab-flows"
            tabIndex={0}
            className="table-wrapper responsive-table overflow-x-auto"
          >
            <table className="w-full text-left text-xs font-mono border-collapse">
              <thead>
                <tr className="border-b border-[var(--border,#262b30)] bg-[var(--surface-secondary,#14171a)] text-[var(--text-secondary,#8b949e)] sticky top-0">
                  <th scope="col" className="p-3 uppercase">Status</th>
                  <th scope="col" className="p-3 uppercase">Agent Identity</th>
                  <th scope="col" className="p-3 uppercase">Destination Endpoint</th>
                  <th scope="col" className="p-3 uppercase">Protocol</th>
                  <th scope="col" className="p-3 uppercase text-right">Traffic (TX/RX)</th>
                  <th scope="col" className="p-3 uppercase">Profile</th>
                  <th scope="col" className="p-3 uppercase text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border,#262b30)]">
                {filteredFlows.map(flow => (
                  <tr key={flow.id} className="hover:bg-[var(--surface-secondary,#262b30)]/30 transition-colors">
                    <td className="p-3">
                      <span className={`inline-flex items-center gap-1.5 px-2 py-0.5 text-[10px] font-semibold border ${
                        flow.status === 'ALLOW'
                          ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30'
                          : 'bg-rose-500/10 text-rose-400 border-rose-500/30'
                      }`}>
                        {flow.status === 'ALLOW' ? <CheckCircle2 className="w-3 h-3" /> : <Ban className="w-3 h-3" />}
                        {flow.status}
                      </span>
                    </td>
                    <td className="p-3">
                      <div className="font-semibold text-[var(--text-primary,#e6edf3)]">{flow.agent}</div>
                      <div className="text-[10px] text-[var(--text-secondary,#8b949e)] truncate max-w-xs">{flow.agentDid}</div>
                    </td>
                    <td className="p-3 text-[var(--text-primary,#e6edf3)] font-mono">{flow.dest}</td>
                    <td className="p-3 text-[var(--text-secondary,#8b949e)]">{flow.proto}</td>
                    <td className="p-3 text-right">
                      <div className="text-[var(--text-primary,#e6edf3)]">{flow.bytesSent} sent</div>
                      <div className="text-[10px] text-[var(--text-secondary,#8b949e)]">{flow.bytesRecv} recv</div>
                    </td>
                    <td className="p-3">
                      <span className={`px-2 py-0.5 text-[10px] border ${
                        flow.profile === 'Strict'
                          ? 'border-cyan-500/30 text-cyan-400 bg-cyan-500/10'
                          : flow.profile === 'Isolated'
                          ? 'border-rose-500/30 text-rose-400 bg-rose-500/10'
                          : 'border-zinc-500/30 text-zinc-300 bg-zinc-500/10'
                      }`}>
                        {flow.profile}
                      </span>
                    </td>
                    <td className="p-3 text-right">
                      {flow.status === 'ALLOW' ? (
                        <button
                          onClick={() => handleBlockFlow(flow.dest)}
                          className="px-2.5 py-1 text-[10px] bg-rose-500/10 text-rose-400 border border-rose-500/30 hover:bg-rose-500/20 uppercase"
                        >
                          Block Flow
                        </button>
                      ) : (
                        <button
                          onClick={() => handleUnblock(flow.dest)}
                          className="px-2.5 py-1 text-[10px] bg-emerald-500/10 text-emerald-400 border border-emerald-500/30 hover:bg-emerald-500/20 uppercase"
                        >
                          Unblock
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {/* Panel 2: Kernel Socket Sentinel (/proc/net/tcp) */}
        {activeTab === 'ports' && (
          <div
            id="panel-ports"
            role="tabpanel"
            aria-labelledby="tab-ports"
            tabIndex={0}
            className="table-wrapper responsive-table overflow-x-auto"
          >
            <table className="w-full text-left text-xs font-mono border-collapse">
              <thead>
                <tr className="border-b border-[var(--border,#262b30)] bg-[var(--surface-secondary,#14171a)] text-[var(--text-secondary,#8b949e)] sticky top-0">
                  <th scope="col" className="p-3 uppercase">Proto</th>
                  <th scope="col" className="p-3 uppercase">Local Address</th>
                  <th scope="col" className="p-3 uppercase">Remote Address</th>
                  <th scope="col" className="p-3 uppercase">State</th>
                  <th scope="col" className="p-3 uppercase">PID / Process</th>
                  <th scope="col" className="p-3 uppercase">Agent Attribution</th>
                  <th scope="col" className="p-3 uppercase text-right">Inode</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border,#262b30)]">
                {filteredPorts.map(p => (
                  <tr key={p.id} className="hover:bg-[var(--surface-secondary,#262b30)]/30 transition-colors">
                    <td className="p-3 text-[var(--accent-400,#8cb2d9)]">{p.proto}</td>
                    <td className="p-3 text-[var(--text-primary,#e6edf3)]">{p.localIp}:{p.localPort}</td>
                    <td className="p-3 text-[var(--text-secondary,#8b949e)]">{p.remoteIp}:{p.remotePort}</td>
                    <td className="p-3">
                      <span className={`px-1.5 py-0.5 text-[10px] border ${
                        p.state === 'LISTEN'
                          ? 'border-blue-500/30 text-blue-400 bg-blue-500/10'
                          : p.state === 'ESTABLISHED'
                          ? 'border-emerald-500/30 text-emerald-400 bg-emerald-500/10'
                          : 'border-amber-500/30 text-amber-400 bg-amber-500/10'
                      }`}>
                        {p.state}
                      </span>
                    </td>
                    <td className="p-3">
                      <span className="text-[var(--text-primary,#e6edf3)]">{p.process}</span>
                      <span className="text-[10px] text-[var(--text-secondary,#8b949e)] ml-1">({p.pid})</span>
                    </td>
                    <td className="p-3">
                      <span className={`px-2 py-0.5 text-[10px] border ${
                        p.safe
                          ? 'border-[var(--border,#3b434c)] text-[var(--text-secondary,#8b949e)] bg-[var(--surface-secondary,#14171a)]'
                          : 'border-rose-500/30 text-rose-400 bg-rose-500/10'
                      }`}>
                        {p.agent}
                      </span>
                    </td>
                    <td className="p-3 text-right text-[var(--text-secondary,#8b949e)]">{p.inode}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {/* Panel 3: Egress Profiles */}
        {activeTab === 'egress' && (
          <div
            id="panel-egress"
            role="tabpanel"
            aria-labelledby="tab-egress"
            tabIndex={0}
            className="p-6 space-y-6"
          >
            <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
              <div className="p-4 bg-[var(--surface-secondary,#14171a)] border border-cyan-500/30">
                <div className="flex items-center gap-2 text-cyan-400 font-mono font-bold text-sm mb-2 uppercase">
                  <ShieldCheck className="w-4 h-4" />
                  Strict Policy
                </div>
                <p className="text-xs text-[var(--text-secondary,#8b949e)] mb-4">
                  All external non-allowlisted domains denied. Only institutional endpoints and internal microservices accessible.
                </p>
                <div className="text-[11px] font-mono text-[var(--text-secondary,#8b949e)] space-y-1">
                  <div>• Google Gemini API (Strict TLS)</div>
                  <div>• ForwardHealth Medicaid Gateway</div>
                  <div>• Local Loopback (:8000, :8765)</div>
                </div>
              </div>

              <div className="p-4 bg-[var(--surface-secondary,#14171a)] border border-zinc-500/30">
                <div className="flex items-center gap-2 text-zinc-300 font-mono font-bold text-sm mb-2 uppercase">
                  <Sliders className="w-4 h-4" />
                  Permissive Policy
                </div>
                <p className="text-xs text-[var(--text-secondary,#8b949e)] mb-4">
                  Full developer egress allowed (npm, github, crates.io, huggingface) with payload scanning and secret-leak detection.
                </p>
                <div className="text-[11px] font-mono text-[var(--text-secondary,#8b949e)] space-y-1">
                  <div>• Package registries & code hosts</div>
                  <div>• Real-time regex payload DLP</div>
                  <div>• Signed commit telemetry</div>
                </div>
              </div>

              <div className="p-4 bg-[var(--surface-secondary,#14171a)] border border-rose-500/30">
                <div className="flex items-center gap-2 text-rose-400 font-mono font-bold text-sm mb-2 uppercase">
                  <Ban className="w-4 h-4" />
                  Isolated Policy
                </div>
                <p className="text-xs text-[var(--text-secondary,#8b949e)] mb-4">
                  Zero external networking. nftables drops all non-loopback packets. Assigned automatically to Shadow AI.
                </p>
                <div className="text-[11px] font-mono text-[var(--text-secondary,#8b949e)] space-y-1">
                  <div>• Outbound drops: 100%</div>
                  <div>• Inbound drops: 100%</div>
                  <div>• Sandbox: /tmp jail only</div>
                </div>
              </div>
            </div>

            {/* Profile Assignment Table */}
            <div className="border border-[var(--border,#262b30)]">
              <div className="p-3 bg-[var(--surface-secondary,#14171a)] border-b border-[var(--border,#262b30)] font-mono text-xs uppercase font-bold text-[var(--text-primary,#e6edf3)]">
                Agent Egress Assignment
              </div>
              <div className="divide-y divide-[var(--border,#262b30)]">
                {Object.entries(profiles).map(([did, profile]) => (
                  <div key={did} className="p-3 flex items-center justify-between text-xs font-mono">
                    <div className="truncate max-w-md">
                      <span className="text-[var(--text-primary,#e6edf3)] font-semibold">{did}</span>
                    </div>
                    <div className="flex items-center gap-2">
                      {['Strict', 'Permissive', 'Isolated'].map(opt => (
                        <button
                          key={opt}
                          onClick={() => handleProfileChange(did, opt)}
                          className={`px-2.5 py-1 text-[10px] uppercase font-bold border transition-colors ${
                            profile === opt
                              ? 'bg-[var(--accent-500,#749dc4)] text-black border-[var(--accent-500,#749dc4)]'
                              : 'bg-[var(--surface-secondary,#14171a)] text-[var(--text-secondary,#8b949e)] border-[var(--border,#262b30)] hover:text-white'
                          }`}
                        >
                          {opt}
                        </button>
                      ))}
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}

        {/* Panel 4: nftables Blocklist */}
        {activeTab === 'blocklist' && (
          <div
            id="panel-blocklist"
            role="tabpanel"
            aria-labelledby="tab-blocklist"
            tabIndex={0}
            className="p-6 space-y-4"
          >
            <div className="flex items-center justify-between">
              <div>
                <h3 className="text-sm font-bold font-mono uppercase text-[var(--text-primary,#e6edf3)]">
                  Active Kernel nftables Blocklist
                </h3>
                <p className="text-xs text-[var(--text-secondary,#8b949e)]">
                  Packets to these CIDR/domain targets are dropped silently with zero TCP RST by the netfilter hook.
                </p>
              </div>
              <button
                onClick={() => {
                  const target = prompt('Enter IP, CIDR, or hostname to block:');
                  if (target) handleBlockFlow(target);
                }}
                className="px-3 py-1.5 text-xs font-mono bg-rose-500/20 text-rose-400 border border-rose-500/40 hover:bg-rose-500/30 uppercase"
              >
                + Add Rule
              </button>
            </div>

            <div className="divide-y divide-[var(--border,#262b30)] border border-[var(--border,#262b30)]">
              {blockedDestinations.map(dest => (
                <div key={dest} className="p-3 flex items-center justify-between text-xs font-mono bg-[var(--surface-secondary,#14171a)]">
                  <div className="flex items-center gap-2">
                    <Ban className="w-3.5 h-3.5 text-rose-400" />
                    <span className="text-[var(--text-primary,#e6edf3)]">{dest}</span>
                  </div>
                  <button
                    onClick={() => handleUnblock(dest)}
                    className="px-2 py-0.5 text-[10px] bg-[var(--surface-secondary,#262b30)] text-[var(--text-secondary,#8b949e)] border border-[var(--border,#3b434c)] hover:text-white uppercase"
                  >
                    Release Block
                  </button>
                </div>
              ))}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
