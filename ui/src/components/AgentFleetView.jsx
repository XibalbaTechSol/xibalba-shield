import { DevicePairingModal } from "./DevicePairingModal"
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
  Laptop,
  Activity
} from 'lucide-react';
import { DEMO_MODE, demoSeed } from '../demoMode';
import { DemoBanner } from './DemoBanner';

const INITIAL_AGENTS = [
  {
    id: 'agent-xibalba',
    name: 'Xibalba Sovereign',
    did: 'did:integrity:agent:55bw323gvoq7upjob4adw4ts7u',
    role: 'Sovereign / Guardian (root)',
    worktree: 'hermes',
    status: 'ACTIVE',
    quarantined: false,
    erc8004Token: 'Token #11427',
    tier: 'Tier 1 (High Trust / Ed25519)',
    isShadow: false,
    egress: 'Strict',
    lastActive: 'Just now',
    activeTools: ['run_workflow', 'invoke_subagent', 'read_file'],
    protectedPaths: ['/home/xibalba/.integrity/']
  },
  {
    id: 'agent-agy',
    name: 'Antigravity Orchestrator (agy)',
    did: 'did:integrity:agent:g6r7tjfcwabqa4wgt6w5gdgxtu',
    role: 'Executive COO / Project Dispatcher',
    worktree: 'agy',
    status: 'ACTIVE',
    quarantined: false,
    erc8004Token: 'Token #11428',
    tier: 'Tier 1 (High Trust / Ed25519)',
    isShadow: false,
    egress: 'Strict',
    lastActive: 'Just now',
    activeTools: ['run_workflow', 'invoke_subagent', 'read_file'],
    protectedPaths: ['/home/xibalba/.integrity/']
  },
  {
    id: 'agent-quant',
    name: 'Quant (xibalba-quant)',
    did: 'did:integrity:agent:6cwn63l7hnuc23hrtmy4xirgzi',
    role: 'Quantitative Trading / Analysis',
    worktree: 'xibalba-quant',
    status: 'ACTIVE',
    quarantined: false,
    erc8004Token: 'Token #11429',
    tier: 'Tier 1 (High Trust / Ed25519)',
    isShadow: false,
    egress: 'Permissive',
    lastActive: 'Just now',
    activeTools: ['backtest', 'replay'],
    protectedPaths: ['/home/xibalba/.integrity/']
  },
  {
    id: 'agent-nurse-rachel',
    name: 'Nurse Rachel',
    did: 'did:integrity:agent:jjszoehypxtdwcye536ybwyzhy',
    role: 'Clinical Care Coordinator',
    worktree: 'nurse-rachel',
    status: 'ACTIVE',
    quarantined: false,
    erc8004Token: 'Token #11430',
    tier: 'Tier 1 (High Trust / Ed25519)',
    isShadow: false,
    egress: 'Strict',
    lastActive: 'Just now',
    activeTools: ['clinical_summary', 'sqlite_read'],
    protectedPaths: ['/mnt/storage/xibalba/Projects/nurse-rachel/data/phi/']
  },
  {
    id: 'agent-shield-local',
    name: 'shield.local (frozen v2)',
    did: 'did:integrity:0cc1d4f6ad910b6e971973e1a955c7864318610a941f66d2a196ed05be34a1d0',
    role: 'Edge JEV Daemon',
    worktree: 'shield',
    status: 'ACTIVE',
    quarantined: false,
    erc8004Token: 'Token #11366',
    tier: 'Tier 1 (High Trust / Ed25519)',
    isShadow: false,
    egress: 'Strict',
    lastActive: 'Just now',
    activeTools: ['eBPF_monitor'],
    protectedPaths: []
  },
  {
    id: 'agent-shield-cloud',
    name: 'shield.cloud (frozen v2)',
    did: 'did:integrity:10e895be5304073bd72390738820e7054247a2b92ea9be20634459580014c2a6',
    role: 'Fleet Defense',
    worktree: 'shield',
    status: 'ACTIVE',
    quarantined: false,
    erc8004Token: 'Token #11367',
    tier: 'Tier 1 (High Trust / Ed25519)',
    isShadow: false,
    egress: 'Permissive',
    lastActive: 'Just now',
    activeTools: ['policy_dist'],
    protectedPaths: []
  },
  {
    id: 'agent-claude',
    name: 'Claude Code',
    did: 'did:integrity:f07438ae1fb67f6ab1a21df87fb4771bead162c502c6e98cfa0bbdd7020a7e75',
    role: 'Core Systems Developer',
    worktree: 'claude',
    status: 'ACTIVE',
    quarantined: false,
    erc8004Token: 'Token #11431',
    tier: 'Tier 1 (High Trust / Ed25519)',
    isShadow: false,
    egress: 'Permissive',
    lastActive: 'Just now',
    activeTools: ['bash', 'file_editor', 'git'],
    protectedPaths: ['/home/xibalba/.claude/.integrity/did/']
  },
  {
    id: 'agent-codex',
    name: 'Codex',
    did: 'did:integrity:d73b98dd869948c27c7cc16d53683779a23c46daf3020e221955d67d1a8723c5',
    role: 'Backend Microservices Developer',
    worktree: 'codex',
    status: 'ACTIVE',
    quarantined: false,
    erc8004Token: 'Token #11432',
    tier: 'Tier 1 (High Trust / Ed25519)',
    isShadow: false,
    egress: 'Permissive',
    lastActive: 'Just now',
    activeTools: ['pytest', 'read_file'],
    protectedPaths: ['~/.codex/keys/']
  }
];

const INITIAL_PROTECTED_PATHS = [
  { path: '/home/xibalba/.integrity/did/', type: 'Cryptographic Private Keys', locked: true, accessCount: 142 },
  { path: '/home/xibalba/.hermes/did/', type: 'Hermes Soul & Wallet Identity', locked: true, accessCount: 89 },
  { path: '/mnt/storage/xibalba/Projects/nurse-rachel/data/phi/', type: 'Medicaid PHI Patient Records', locked: true, accessCount: 310 },
  { path: '/home/xibalba/.ssh/', type: 'Host SSH Authorized Keys', locked: true, accessCount: 12 },
  { path: '/etc/shadow', type: 'System Authentication Shadow DB', locked: true, accessCount: 0 }
];

export default function AgentFleetView({
  currentProfile,
  onRefresh,
  activeTab: controlledTab,
  onTabChange,
  searchQuery: controlledSearch,
  onSearchChange,
}) {
  const [agents, setAgents] = useState(() => demoSeed(INITIAL_AGENTS, []));
  const [protectedPaths, setProtectedPaths] = useState(() => demoSeed(INITIAL_PROTECTED_PATHS, []));
  const [internalTab, setInternalTab] = useState('roster'); // 'roster' | 'vault' | 'erc8004'
  const [internalSearch, setInternalSearch] = useState('');
  const [pairingOpen, setPairingOpen] = useState(false);
  const [filterType, setFilterType] = useState('ALL');

  const activeTab = controlledTab ?? internalTab;
  const setActiveTab = onTabChange ?? setInternalTab;
  const searchQuery = controlledSearch ?? internalSearch;
  const setSearchQuery = onSearchChange ?? setInternalSearch;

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
      <DemoBanner what="agent roster and protected paths" />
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
          <a
            href="http://127.0.0.1:8788/#agents"
            target="_blank"
            rel="noopener noreferrer"
            className="px-3 py-1.5 bg-[#091824] hover:bg-[#0c2233] text-[#38bdf8] border border-[#0284c7] text-xs font-mono font-bold flex items-center gap-2 cursor-pointer transition-colors"
            title="Open Edge Cockpit Agent Fleet & Tasks (http://127.0.0.1:8788/#agents)"
          >
            <ExternalLink className="w-3.5 h-3.5 text-[#38bdf8]" />
            <span>EDGE COCKPIT</span>
          </a>
          <button
            onClick={() => setPairingOpen(true)}
            className="px-3 py-1.5 bg-[var(--surface-secondary,#1e293b)] hover:bg-[var(--border,#334155)] text-sky-400 border border-sky-500/40 text-xs font-mono font-bold flex items-center gap-2 cursor-pointer transition-colors"
            title="Enroll an edge workstation / desktop agent daemon"
          >
            <Laptop className="w-3.5 h-3.5 text-sky-400" />
            <span>ENROLL DEVICE</span>
          </button>
          <div className="px-3 py-1.5 bg-rose-500/10 border border-rose-500/30 text-rose-400 text-xs font-mono flex items-center gap-2">
            <ShieldAlert className="w-3.5 h-3.5" />
            <span>1 Shadow AI Isolated</span>
          </div>
        </div>
      </div>

      {/* Metric Tiles */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
        <div className="p-5 bg-[var(--surface-primary,#111827)] border border-[var(--border,#1e293b)] border-t-2 border-t-emerald-400 shadow-sm">
          <div className="flex items-center justify-between text-xs text-[var(--text-secondary,#94a3b8)] mb-2 font-mono uppercase tracking-wider font-semibold">
            <span>Verified Agents</span>
            <ShieldCheck className="w-4 h-4 text-emerald-400" />
          </div>
          <div className="text-3xl font-bold font-mono text-[var(--text-primary,#f8fafc)]">
            {agents.filter(a => !a.isShadow).length}
          </div>
          <div className="text-[11px] font-mono text-emerald-400/90 mt-2 flex items-center gap-1.5">
            <span className="w-1.5 h-1.5 bg-emerald-400 rounded-none inline-block"></span>
            4 active on Base Sepolia
          </div>
        </div>

        <div className="p-5 bg-[var(--surface-primary,#111827)] border border-[var(--border,#1e293b)] border-t-2 border-t-amber-400 shadow-sm">
          <div className="flex items-center justify-between text-xs text-[var(--text-secondary,#94a3b8)] mb-2 font-mono uppercase tracking-wider font-semibold">
            <span>Shadow AI Detected</span>
            <AlertTriangle className="w-4 h-4 text-amber-400" />
          </div>
          <div className="text-3xl font-bold font-mono text-amber-400">
            {agents.filter(a => a.isShadow).length}
          </div>
          <div className="text-[11px] font-mono text-amber-400/90 mt-2 flex items-center gap-1.5">
            <span className="w-1.5 h-1.5 bg-amber-400 rounded-none inline-block"></span>
            Untracked process flagged
          </div>
        </div>

        <div className="p-5 bg-[var(--surface-primary,#111827)] border border-[var(--border,#1e293b)] border-t-2 border-t-rose-400 shadow-sm">
          <div className="flex items-center justify-between text-xs text-[var(--text-secondary,#94a3b8)] mb-2 font-mono uppercase tracking-wider font-semibold">
            <span>Quarantined Agents</span>
            <ShieldX className="w-4 h-4 text-rose-400" />
          </div>
          <div className="text-3xl font-bold font-mono text-rose-400">
            {agents.filter(a => a.quarantined).length}
          </div>
          <div className="text-[11px] font-mono text-rose-400/90 mt-2 flex items-center gap-1.5">
            <span className="w-1.5 h-1.5 bg-rose-400 rounded-none inline-block"></span>
            0% egress / frozen execution
          </div>
        </div>

        <div className="p-5 bg-[var(--surface-primary,#111827)] border border-[var(--border,#1e293b)] border-t-2 border-t-[#38bdf8] shadow-sm">
          <div className="flex items-center justify-between text-xs text-[var(--text-secondary,#94a3b8)] mb-2 font-mono uppercase tracking-wider font-semibold">
            <span>Protected Paths</span>
            <FolderLock className="w-4 h-4 text-[#38bdf8]" />
          </div>
          <div className="text-3xl font-bold font-mono text-[var(--text-primary,#f8fafc)]">
            {protectedPaths.length} Vaults
          </div>
          <div className="text-[11px] font-mono text-[#38bdf8]/90 mt-2 flex items-center gap-1.5">
            <span className="w-1.5 h-1.5 bg-[#38bdf8] rounded-none inline-block"></span>
            Zero secret leak events
          </div>
        </div>
      </div>

      {/* Tabs & Content */}
      <div className="bg-[var(--surface-primary,#0c121d)] border border-[var(--border,#1e293b)] shadow-sm">
        {activeTab === 'roster' && (
          <div className="flex items-center justify-between border-b border-[#1e293b] px-4 py-2.5 bg-[#0a0e17]">
            <span className="text-xs font-mono text-[#94a3b8]">Roster Filter</span>
            <select
              value={filterType}
              onChange={(e) => setFilterType(e.target.value)}
              style={{ height: '32px', padding: '0 12px' }}
              className="text-xs font-mono bg-[#111827] border border-[#1e293b] text-[#f1f5f9] focus:outline-none cursor-pointer"
            >
              <option value="ALL">All Agents ({agents.length})</option>
              <option value="ACTIVE">Verified Only</option>
              <option value="SHADOW">Shadow AI Flagged</option>
              <option value="QUARANTINED">Quarantined</option>
            </select>
          </div>
        )}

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
                <tr className="border-b border-[#1e293b] bg-[#0c121d] text-[#64748b] sticky top-0">
                  <th scope="col" style={{ padding: '14px 18px' }} className="uppercase font-bold tracking-wider">Status</th>
                  <th scope="col" style={{ padding: '14px 18px' }} className="uppercase font-bold tracking-wider">Agent Identity & Role</th>
                  <th scope="col" style={{ padding: '14px 18px' }} className="uppercase font-bold tracking-wider">Decentralized ID (DID)</th>
                  <th scope="col" style={{ padding: '14px 18px' }} className="uppercase font-bold tracking-wider">Trust Tier</th>
                  <th scope="col" style={{ padding: '14px 18px' }} className="uppercase font-bold tracking-wider">Active Tools</th>
                  <th scope="col" style={{ padding: '14px 18px' }} className="uppercase font-bold tracking-wider text-right">Quarantine Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1e293b]">
                {filteredAgents.map(agent => (
                  <tr key={agent.id} className="hover:bg-[#162032]/40 transition-colors">
                    <td style={{ padding: '16px 18px' }}>
                      {agent.isShadow ? (
                        <span className="inline-flex items-center gap-1.5 px-2.5 py-1 text-[10px] font-bold bg-amber-500/10 text-amber-400 border border-amber-500/40">
                          <AlertTriangle className="w-3.5 h-3.5" />
                          SHADOW AI
                        </span>
                      ) : agent.quarantined ? (
                        <span className="inline-flex items-center gap-1.5 px-2.5 py-1 text-[10px] font-bold bg-rose-500/10 text-rose-400 border border-rose-500/40">
                          <ShieldX className="w-3.5 h-3.5" />
                          QUARANTINED
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1.5 px-2.5 py-1 text-[10px] font-bold bg-emerald-500/10 text-emerald-400 border border-emerald-500/40">
                          <ShieldCheck className="w-3.5 h-3.5" />
                          ACTIVE
                        </span>
                      )}
                    </td>
                    <td style={{ padding: '16px 18px' }}>
                      <div className="font-bold text-[#f1f5f9] text-sm">{agent.name}</div>
                      <div className="text-[11px] text-[#94a3b8] mt-0.5">{agent.role} · <span className="text-[#38bdf8] font-mono">{agent.worktree}</span></div>
                    </td>
                    <td style={{ padding: '16px 18px' }} className="text-[#94a3b8]">
                      <div className="font-mono text-xs bg-[#080c14] px-2.5 py-1 border border-[#1e293b] inline-block text-[#38bdf8] max-w-sm truncate" title={agent.did}>
                        {agent.did}
                      </div>
                    </td>
                    <td style={{ padding: '16px 18px' }}>
                      <span className="px-2 py-1 text-[10px] font-mono font-semibold border border-[#334155] bg-[#111827] text-[#cbd5e1]">
                        {agent.tier}
                      </span>
                    </td>
                    <td style={{ padding: '16px 18px' }}>
                      <div className="flex flex-wrap gap-1.5 max-w-xs">
                        {agent.activeTools.map(t => (
                          <span key={t} className="px-2 py-0.5 text-[10px] font-mono bg-[#111827] border border-[#1e293b] text-[#94a3b8]">
                            {t}
                          </span>
                        ))}
                      </div>
                    </td>
                    <td style={{ padding: '16px 18px' }} className="text-right">
                      <button
                        type="button"
                        onClick={() => handleToggleQuarantine(agent.id)}
                        style={{ padding: '8px 16px', display: 'inline-flex', alignItems: 'center', gap: '6px' }}
                        className={`text-xs uppercase font-bold border transition-colors cursor-pointer ${
                          agent.quarantined
                            ? 'bg-emerald-500/20 text-emerald-400 border-emerald-500/50 hover:bg-emerald-500/30'
                            : 'bg-rose-500/20 text-rose-400 border-rose-500/50 hover:bg-rose-500/30'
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
      <DevicePairingModal isOpen={pairingOpen} onClose={() => setPairingOpen(false)} />
    </div>
  );
}
