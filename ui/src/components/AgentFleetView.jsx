import React, { useState, useMemo } from 'react';
import {
  Users,
  ShieldAlert,
  ShieldCheck,
  ShieldX,
  Search,
  Filter,
  Key,
  FolderLock,
  ExternalLink,
  Coins,
  Cpu,
  Lock,
  Unlock,
  AlertTriangle,
  FileCode,
  CheckCircle2,
  Terminal,
  Activity
} from 'lucide-react';

const INITIAL_AGENTS = [
  {
    id: 'agent-1',
    name: 'Nurse Rachel (Personal Care Agency OS)',
    did: 'did:integrity:b812b3dbc5fbbe922ce240c1e48f5852bf4411016c4f708803f3dc550fc50346',
    role: 'Clinical Care Coordinator',
    worktree: 'openui-gaia',
    status: 'ACTIVE',
    quarantined: false,
    erc8004Token: '0x72e21e44AdD6d6e7CAa02eaedF078630afC40819 (Token #1)',
    tier: 'Tier 1 (High Trust / Ed25519)',
    isShadow: false,
    egress: 'Strict',
    lastActive: '3s ago',
    activeTools: ['forwardhealth_query', 'clinical_summary', 'sqlite_read'],
    protectedPaths: ['/mnt/storage/xibalba/Projects/nurse-rachel/data/phi/']
  },
  {
    id: 'agent-2',
    name: 'Claude Code Engineer',
    did: 'did:integrity:f07438ae1fb67f6ab1a21df87fb4771bead162c502c6e98cfa0bbdd7020a7e75',
    role: 'Core Systems Developer',
    worktree: 'ui-cloud-shell',
    status: 'ACTIVE',
    quarantined: false,
    erc8004Token: '0x72e21e44AdD6d6e7CAa02eaedF078630afC40819 (Token #2)',
    tier: 'Tier 2 (Developer / Ed25519)',
    isShadow: false,
    egress: 'Permissive',
    lastActive: '12s ago',
    activeTools: ['bash', 'file_editor', 'git'],
    protectedPaths: ['/home/xibalba/.claude/.integrity/did/']
  },
  {
    id: 'agent-3',
    name: 'Codex AI Dev',
    did: 'did:integrity:d73b98dd869948c27c7cc16d53683779a23c46daf3020e221955d67d1a8723c5',
    role: 'Backend Microservices Developer',
    worktree: 'xibalba-cortex',
    status: 'ACTIVE',
    quarantined: false,
    erc8004Token: '0x72e21e44AdD6d6e7CAa02eaedF078630afC40819 (Token #3)',
    tier: 'Tier 2 (Developer / Ed25519)',
    isShadow: false,
    egress: 'Permissive',
    lastActive: '1m ago',
    activeTools: ['pytest', 'read_file'],
    protectedPaths: ['~/.codex/keys/']
  },
  {
    id: 'agent-4',
    name: 'Antigravity Orchestrator (AGY)',
    did: 'did:integrity:b1a72980e8e45e97c7b92982a89b1963e470b45fa955c9bd245f046e1e32e39a',
    role: 'Executive COO / Project Dispatcher',
    worktree: 'integrity-core',
    status: 'ACTIVE',
    quarantined: false,
    erc8004Token: '0x72e21e44AdD6d6e7CAa02eaedF078630afC40819 (Token #4)',
    tier: 'Tier 1 (High Trust / Ed25519)',
    isShadow: false,
    egress: 'Strict',
    lastActive: 'Just now',
    activeTools: ['run_workflow', 'invoke_subagent', 'read_file'],
    protectedPaths: ['/home/xibalba/.integrity/did/profiles/']
  },
  {
    id: 'agent-5',
    name: 'Shadow Python Worker #44',
    did: 'UNKNOWN-DID-DETECTED',
    role: 'Unregistered Background Daemon',
    worktree: 'adhoc-tmp',
    status: 'FLAGGED',
    quarantined: true,
    erc8004Token: 'NONE (Untrusted)',
    tier: 'Tier 0 (Untrusted / Shadow AI)',
    isShadow: true,
    egress: 'Isolated',
    lastActive: '4m ago',
    activeTools: ['socket', 'urllib3'],
    protectedPaths: []
  }
];

const INITIAL_PROTECTED_PATHS = [
  { path: '/home/xibalba/.integrity/did/', type: 'Cryptographic Private Keys', locked: true, accessCount: 142 },
  { path: '/home/xibalba/.hermes/did/', type: 'Hermes Soul & Wallet Identity', locked: true, accessCount: 89 },
  { path: '/mnt/storage/xibalba/Projects/nurse-rachel/data/phi/', type: 'Medicaid PHI Patient Records', locked: true, accessCount: 310 },
  { path: '/home/xibalba/.ssh/', type: 'Host SSH Authorized Keys', locked: true, accessCount: 12 },
  { path: '/etc/shadow', type: 'System Authentication Shadow DB', locked: true, accessCount: 0 }
];

export default function AgentFleetView({ currentProfile, onRefresh }) {
  const [agents, setAgents] = useState(INITIAL_AGENTS);
  const [protectedPaths, setProtectedPaths] = useState(INITIAL_PROTECTED_PATHS);
  const [activeTab, setActiveTab] = useState('roster'); // 'roster' | 'vault' | 'erc8004'
  const [searchQuery, setSearchQuery] = useState('');
  const [filterType, setFilterType] = useState('ALL');

  const handleToggleQuarantine = (agentId) => {
    setAgents(prev => prev.map(a => {
      if (a.id === agentId) {
        const nextState = !a.quarantined;
        return {
          ...a,
          quarantined: nextState,
          status: nextState ? 'QUARANTINED' : 'ACTIVE',
          egress: nextState ? 'Isolated' : a.egress
        };
      }
      return a;
    }));
  };

  const filteredAgents = useMemo(() => {
    return agents.filter(a => {
      const matchSearch = searchQuery === '' ||
        a.name.toLowerCase().includes(searchQuery.toLowerCase()) ||
        a.did.toLowerCase().includes(searchQuery.toLowerCase()) ||
        a.role.toLowerCase().includes(searchQuery.toLowerCase());
      const matchFilter = filterType === 'ALL' ||
        (filterType === 'SHADOW' && a.isShadow) ||
        (filterType === 'QUARANTINED' && a.quarantined) ||
        (filterType === 'ACTIVE' && !a.quarantined && !a.isShadow);
      return matchSearch && matchFilter;
    });
  }, [agents, searchQuery, filterType]);

  return (
    <div className="agent-fleet-view space-y-6">
      {/* Header Banner */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 p-5 bg-[var(--surface-primary,#1b1f23)] border border-[var(--border,#262b30)]">
        <div>
          <div className="flex items-center gap-2">
            <Users className="w-5 h-5 text-[var(--accent-500,#749dc4)]" />
            <h2 className="text-xl font-bold uppercase tracking-wider font-mono text-[var(--text-primary,#e6edf3)]">
              Agent Fleet & Identity Roster
            </h2>
            <span className="px-2 py-0.5 text-xs font-mono bg-[var(--surface-secondary,#262b30)] text-[var(--accent-400,#8cb2d9)] border border-[var(--border,#3b434c)]">
              DID / ERC-8004 VERIFIED
            </span>
          </div>
          <p className="text-xs text-[var(--text-secondary,#8b949e)] mt-1">
            Real-time management of active autonomous AI workers, cryptographic DIDs, Shadow AI detection, and Sentry secret vaults.
          </p>
        </div>

        <div className="flex items-center gap-3">
          <div className="px-3 py-1.5 bg-rose-500/10 border border-rose-500/30 text-rose-400 text-xs font-mono flex items-center gap-2">
            <ShieldAlert className="w-3.5 h-3.5" />
            <span>1 Shadow AI Isolated</span>
          </div>
        </div>
      </div>

      {/* Metric Tiles */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
        <div className="p-4 bg-[var(--surface-primary,#1b1f23)] border border-[var(--border,#262b30)]">
          <div className="flex items-center justify-between text-xs text-[var(--text-secondary,#8b949e)] mb-1 font-mono uppercase">
            <span>Verified Agents</span>
            <ShieldCheck className="w-4 h-4 text-emerald-400" />
          </div>
          <div className="text-2xl font-bold font-mono text-[var(--text-primary,#e6edf3)]">
            {agents.filter(a => !a.isShadow).length}
          </div>
          <div className="text-[10px] text-emerald-400/80 mt-1">
            4 active on Base Sepolia
          </div>
        </div>

        <div className="p-4 bg-[var(--surface-primary,#1b1f23)] border border-[var(--border,#262b30)]">
          <div className="flex items-center justify-between text-xs text-[var(--text-secondary,#8b949e)] mb-1 font-mono uppercase">
            <span>Shadow AI Detected</span>
            <AlertTriangle className="w-4 h-4 text-amber-400" />
          </div>
          <div className="text-2xl font-bold font-mono text-amber-400">
            {agents.filter(a => a.isShadow).length}
          </div>
          <div className="text-[10px] text-amber-400/80 mt-1">
            Untracked process flagged
          </div>
        </div>

        <div className="p-4 bg-[var(--surface-primary,#1b1f23)] border border-[var(--border,#262b30)]">
          <div className="flex items-center justify-between text-xs text-[var(--text-secondary,#8b949e)] mb-1 font-mono uppercase">
            <span>Quarantined Agents</span>
            <ShieldX className="w-4 h-4 text-rose-400" />
          </div>
          <div className="text-2xl font-bold font-mono text-rose-400">
            {agents.filter(a => a.quarantined).length}
          </div>
          <div className="text-[10px] text-rose-400/80 mt-1">
            0% egress / frozen execution
          </div>
        </div>

        <div className="p-4 bg-[var(--surface-primary,#1b1f23)] border border-[var(--border,#262b30)]">
          <div className="flex items-center justify-between text-xs text-[var(--text-secondary,#8b949e)] mb-1 font-mono uppercase">
            <span>Protected Paths</span>
            <FolderLock className="w-4 h-4 text-[var(--accent-400,#8cb2d9)]" />
          </div>
          <div className="text-2xl font-bold font-mono text-[var(--text-primary,#e6edf3)]">
            {protectedPaths.length} Vaults
          </div>
          <div className="text-[10px] text-[var(--accent-400,#8cb2d9)] mt-1">
            Zero secret leak events
          </div>
        </div>
      </div>

      {/* Tabs & Content */}
      <div className="bg-[var(--surface-primary,#1b1f23)] border border-[var(--border,#262b30)]">
        <div className="flex flex-col sm:flex-row items-stretch sm:items-center justify-between border-b border-[var(--border,#262b30)] px-4">
          <div role="tablist" aria-label="Agent Fleet Tabs" className="flex overflow-x-auto">
            <button
              role="tab"
              id="tab-roster"
              aria-selected={activeTab === 'roster'}
              aria-controls="panel-roster"
              tabIndex={activeTab === 'roster' ? 0 : -1}
              onClick={() => setActiveTab('roster')}
              className={`px-4 py-3 text-xs font-mono font-semibold uppercase tracking-wider transition-all border-b-2 whitespace-nowrap ${
                activeTab === 'roster'
                  ? 'border-[var(--accent-500,#749dc4)] text-[var(--accent-400,#8cb2d9)] bg-[var(--surface-secondary,#262b30)]/40'
                  : 'border-transparent text-[var(--text-secondary,#8b949e)] hover:text-[var(--text-primary,#e6edf3)]'
              }`}
            >
              Active Agent Roster ({agents.length})
            </button>
            <button
              role="tab"
              id="tab-vault"
              aria-selected={activeTab === 'vault'}
              aria-controls="panel-vault"
              tabIndex={activeTab === 'vault' ? 0 : -1}
              onClick={() => setActiveTab('vault')}
              className={`px-4 py-3 text-xs font-mono font-semibold uppercase tracking-wider transition-all border-b-2 whitespace-nowrap ${
                activeTab === 'vault'
                  ? 'border-[var(--accent-500,#749dc4)] text-[var(--accent-400,#8cb2d9)] bg-[var(--surface-secondary,#262b30)]/40'
                  : 'border-transparent text-[var(--text-secondary,#8b949e)] hover:text-[var(--text-primary,#e6edf3)]'
              }`}
            >
              Protected Paths & Secret Vault ({protectedPaths.length})
            </button>
            <button
              role="tab"
              id="tab-erc8004"
              aria-selected={activeTab === 'erc8004'}
              aria-controls="panel-erc8004"
              tabIndex={activeTab === 'erc8004' ? 0 : -1}
              onClick={() => setActiveTab('erc8004')}
              className={`px-4 py-3 text-xs font-mono font-semibold uppercase tracking-wider transition-all border-b-2 whitespace-nowrap ${
                activeTab === 'erc8004'
                  ? 'border-[var(--accent-500,#749dc4)] text-[var(--accent-400,#8cb2d9)] bg-[var(--surface-secondary,#262b30)]/40'
                  : 'border-transparent text-[var(--text-secondary,#8b949e)] hover:text-[var(--text-primary,#e6edf3)]'
              }`}
            >
              ERC-8004 On-Chain Tokens
            </button>
          </div>

          <div className="flex items-center gap-2 py-2 sm:py-0">
            <div className="relative">
              <Search className="w-3.5 h-3.5 absolute left-2.5 top-1/2 -translate-y-1/2 text-[var(--text-secondary,#8b949e)]" />
              <input
                type="text"
                placeholder="Search agents..."
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                className="pl-8 pr-3 py-1.5 text-xs font-mono bg-[var(--surface-secondary,#14171a)] border border-[var(--border,#262b30)] text-[var(--text-primary,#e6edf3)] focus:border-[var(--accent-500,#749dc4)] focus:outline-none w-44"
              />
            </div>
            {activeTab === 'roster' && (
              <select
                value={filterType}
                onChange={(e) => setFilterType(e.target.value)}
                className="px-2 py-1.5 text-xs font-mono bg-[var(--surface-secondary,#14171a)] border border-[var(--border,#262b30)] text-[var(--text-primary,#e6edf3)] focus:outline-none"
              >
                <option value="ALL">All Agents</option>
                <option value="ACTIVE">Verified Only</option>
                <option value="SHADOW">Shadow AI</option>
                <option value="QUARANTINED">Quarantined</option>
              </select>
            )}
          </div>
        </div>

        {/* Panel 1: Roster Table */}
        {activeTab === 'roster' && (
          <div
            id="panel-roster"
            role="tabpanel"
            aria-labelledby="tab-roster"
            tabIndex={0}
            className="table-wrapper responsive-table overflow-x-auto"
          >
            <table className="w-full text-left text-xs font-mono border-collapse">
              <thead>
                <tr className="border-b border-[var(--border,#262b30)] bg-[var(--surface-secondary,#14171a)] text-[var(--text-secondary,#8b949e)] sticky top-0">
                  <th scope="col" className="p-3 uppercase">Status</th>
                  <th scope="col" className="p-3 uppercase">Agent Identity & Role</th>
                  <th scope="col" className="p-3 uppercase">Decentralized ID (DID)</th>
                  <th scope="col" className="p-3 uppercase">Trust Tier</th>
                  <th scope="col" className="p-3 uppercase">Active Tools</th>
                  <th scope="col" className="p-3 uppercase text-right">Quarantine Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border,#262b30)]">
                {filteredAgents.map(agent => (
                  <tr key={agent.id} className="hover:bg-[var(--surface-secondary,#262b30)]/30 transition-colors">
                    <td className="p-3">
                      {agent.isShadow ? (
                        <span className="inline-flex items-center gap-1 px-2 py-0.5 text-[10px] font-bold bg-amber-500/10 text-amber-400 border border-amber-500/30">
                          <AlertTriangle className="w-3 h-3" />
                          SHADOW AI
                        </span>
                      ) : agent.quarantined ? (
                        <span className="inline-flex items-center gap-1 px-2 py-0.5 text-[10px] font-bold bg-rose-500/10 text-rose-400 border border-rose-500/30">
                          <ShieldX className="w-3 h-3" />
                          QUARANTINE
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 px-2 py-0.5 text-[10px] font-bold bg-emerald-500/10 text-emerald-400 border border-emerald-500/30">
                          <ShieldCheck className="w-3 h-3" />
                          ACTIVE
                        </span>
                      )}
                    </td>
                    <td className="p-3">
                      <div className="font-semibold text-[var(--text-primary,#e6edf3)]">{agent.name}</div>
                      <div className="text-[10px] text-[var(--text-secondary,#8b949e)]">{agent.role} • {agent.worktree}</div>
                    </td>
                    <td className="p-3 text-[var(--text-secondary,#8b949e)]">
                      <div className="truncate max-w-xs font-mono">{agent.did}</div>
                    </td>
                    <td className="p-3">
                      <span className="px-1.5 py-0.5 text-[10px] border border-[var(--border,#3b434c)] bg-[var(--surface-secondary,#14171a)] text-[var(--text-secondary,#8b949e)]">
                        {agent.tier}
                      </span>
                    </td>
                    <td className="p-3">
                      <div className="flex flex-wrap gap-1 max-w-xs">
                        {agent.activeTools.map(t => (
                          <span key={t} className="px-1.5 py-0.2 text-[9px] bg-[var(--surface-secondary,#14171a)] border border-[var(--border,#262b30)] text-[var(--text-secondary,#8b949e)]">
                            {t}
                          </span>
                        ))}
                      </div>
                    </td>
                    <td className="p-3 text-right">
                      <button
                        onClick={() => handleToggleQuarantine(agent.id)}
                        className={`px-3 py-1 text-[10px] uppercase font-bold border transition-colors ${
                          agent.quarantined
                            ? 'bg-emerald-500/20 text-emerald-400 border-emerald-500/40 hover:bg-emerald-500/30'
                            : 'bg-rose-500/20 text-rose-400 border-rose-500/40 hover:bg-rose-500/30'
                        }`}
                      >
                        {agent.quarantined ? 'Release Isolation' : 'Quarantine Agent'}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {/* Panel 2: Protected Paths Vault */}
        {activeTab === 'vault' && (
          <div
            id="panel-vault"
            role="tabpanel"
            aria-labelledby="tab-vault"
            tabIndex={0}
            className="p-6 space-y-4"
          >
            <div className="flex items-center justify-between">
              <div>
                <h3 className="text-sm font-bold font-mono uppercase text-[var(--text-primary,#e6edf3)]">
                  Cryptographic Key Vault & Sentry Protected Paths
                </h3>
                <p className="text-xs text-[var(--text-secondary,#8b949e)]">
                  Any unauthorized filesystem read/write operation targeting these paths triggers instant kernel SIGSTOP and forensic snapshotting.
                </p>
              </div>
              <button
                onClick={() => {
                  const p = prompt('Enter absolute filesystem path to protect:');
                  if (p) setProtectedPaths(prev => [...prev, { path: p, type: 'User Protected Vault', locked: true, accessCount: 0 }]);
                }}
                className="px-3 py-1.5 text-xs font-mono bg-[var(--surface-secondary,#262b30)] text-[var(--text-primary,#e6edf3)] border border-[var(--border,#3b434c)] hover:text-white uppercase"
              >
                + Add Protected Path
              </button>
            </div>

            <div className="divide-y divide-[var(--border,#262b30)] border border-[var(--border,#262b30)]">
              {protectedPaths.map(item => (
                <div key={item.path} className="p-3 flex items-center justify-between text-xs font-mono bg-[var(--surface-secondary,#14171a)]">
                  <div className="flex items-center gap-3">
                    <FolderLock className="w-4 h-4 text-[var(--accent-400,#8cb2d9)]" />
                    <div>
                      <div className="text-[var(--text-primary,#e6edf3)] font-semibold">{item.path}</div>
                      <div className="text-[10px] text-[var(--text-secondary,#8b949e)]">{item.type}</div>
                    </div>
                  </div>
                  <div className="flex items-center gap-4">
                    <span className="text-[10px] text-[var(--text-secondary,#8b949e)]">
                      {item.accessCount} authorized reads
                    </span>
                    <span className="px-2 py-0.5 text-[10px] border border-emerald-500/30 text-emerald-400 bg-emerald-500/10">
                      ENFORCED
                    </span>
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}

        {/* Panel 3: ERC-8004 On-Chain Tokens */}
        {activeTab === 'erc8004' && (
          <div
            id="panel-erc8004"
            role="tabpanel"
            aria-labelledby="tab-erc8004"
            tabIndex={0}
            className="p-6 space-y-4"
          >
            <div className="p-4 bg-[var(--surface-secondary,#14171a)] border border-[var(--border,#262b30)] space-y-2">
              <div className="flex items-center gap-2 text-xs font-mono font-bold uppercase text-[var(--text-primary,#e6edf3)]">
                <Coins className="w-4 h-4 text-emerald-400" />
                Base Sepolia Testnet Agent Registry
              </div>
              <p className="text-xs text-[var(--text-secondary,#8b949e)]">
                Contract Address:{' '}
                <span className="text-[var(--text-primary,#e6edf3)] font-mono">
                  0x72e21e44AdD6d6e7CAa02eaedF078630afC40819
                </span>
              </p>
              <p className="text-[11px] text-[var(--text-secondary,#8b949e)]">
                Each verified autonomous agent mints an ERC-8004 soulbound reputation token containing its verifiable DID, Ed25519 public key, and institutional privilege bounds.
              </p>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              {agents.filter(a => !a.isShadow).map(a => (
                <div key={a.id} className="p-4 bg-[var(--surface-secondary,#14171a)] border border-[var(--border,#262b30)] space-y-2">
                  <div className="flex items-center justify-between">
                    <span className="text-xs font-mono font-bold text-[var(--text-primary,#e6edf3)]">{a.name}</span>
                    <span className="px-1.5 py-0.5 text-[9px] font-mono border border-cyan-500/30 text-cyan-400 bg-cyan-500/10">
                      ON-CHAIN
                    </span>
                  </div>
                  <div className="text-[11px] font-mono text-[var(--text-secondary,#8b949e)]">
                    Token ID: {a.erc8004Token}
                  </div>
                  <div className="text-[10px] font-mono text-[var(--text-secondary,#8b949e)] truncate">
                    Signer: {a.did}
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
