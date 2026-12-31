import { DevicePairingModal } from "./DevicePairingModal"
import React, { useState, useMemo, useEffect } from 'react';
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
import { ShieldApi } from '../api';




export default function AgentFleetView({
  currentProfile,
  onRefresh,
  activeTab: controlledTab,
  onTabChange,
  searchQuery: controlledSearch,
  onSearchChange,
}) {
  const [agents, setAgents] = useState([]);
  const [tenantId, setTenantId] = useState('');
  const [ontologyVersion, setOntologyVersion] = useState('0.7.0');
  const [loadError, setLoadError] = useState('');
  const api = useMemo(() => {
    try { return new ShieldApi(currentProfile?.baseUrl, currentProfile?.tenant, currentProfile?.token); }
    catch { return null; }
  }, [currentProfile]);
  useEffect(() => {
    if (!api) { setLoadError('No Shield connection configured for this view.'); return; }
    let cancelled = false;
    setLoadError('');
    api.agents()
      .then(res => {
        if (cancelled) return;
        const list = Array.isArray(res?.agents) ? res.agents : [];
        setTenantId(res?.tenant_id || currentProfile?.tenant || '');
        setOntologyVersion(res?.ontology_version || '0.7.0');
        setAgents(list.map(a => {
          const creds = Array.isArray(a.erc8004_identities)
            ? a.erc8004_identities
            : (a.erc8004 ? [a.erc8004] : []);
          const primary = a.erc8004 || creds.find(c => c.binding_state === 'BindingVerified') || creds[0] || null;
          return {
            id: a.agent_id,
            did: a.did || a.agent_id,
            didClass: a.did_class || (String(a.did || a.agent_id).startsWith('did:integrity:agent:') ? 'SubjectId' : 'LegacyKeyId'),
            handle: a.handle || '',
            name: a.display_name || a.name || a.handle || a.agent_id,
            instanceLabel: a.instance_label || '',
            identityConflict: Boolean(a.identity_conflict),
            reasoningScope: a.reasoning_scope || null,
            assertedBy: a.asserted_by || null,
            livenessState: a.liveness_state || null,
            harness: a.harness || null,
            agentRole: a.agent_role || null,
            registrationStatus: a.registration_status || '',
            membershipState: a.membership_state || '',
            oracleRegistered: Boolean(a.oracle_registered),
            controller: a.controller || a.wallet_address || '',
            deploymentScope: a.deployment_scope || 'TenantSoftware',
            devices: a.devices || [],
            hosts: a.hosts || [],
            sources: a.sources || [],
            erc8004Identities: creds,
            erc8004: primary,
            synthetic: Boolean(a.synthetic),
          };
        }));
      })
      .catch(err => { if (!cancelled) setLoadError(String(err?.message || err)); });
    return () => { cancelled = true; };
  }, [api, currentProfile?.tenant]);
  const [protectedPaths, setProtectedPaths] = useState([]);
  const [internalTab, setInternalTab] = useState('roster'); // 'roster' | 'vault' | 'erc8004'
  const [internalSearch, setInternalSearch] = useState('');
  const [pairingOpen, setPairingOpen] = useState(false);
  const [filterType, setFilterType] = useState('ALL');

  const activeTab = controlledTab ?? internalTab;
  const setActiveTab = onTabChange ?? setInternalTab;
  const searchQuery = controlledSearch ?? internalSearch;
  const setSearchQuery = onSearchChange ?? setInternalSearch;

  const isRegistered = (a) => a.registrationStatus === 'registered' || a.membershipState === 'Registered';
  const filteredAgents = useMemo(() => {
    return agents.filter(a => {
      const q = searchQuery.toLowerCase();
      const matchSearch = searchQuery === '' ||
        a.name.toLowerCase().includes(q) ||
        (a.handle || '').toLowerCase().includes(q) ||
        a.did.toLowerCase().includes(q) ||
        a.deploymentScope.toLowerCase().includes(q);
      const matchFilter = filterType === 'ALL' ||
        (filterType === 'REGISTERED' && isRegistered(a)) ||
        (filterType === 'SHARED' && a.deploymentScope === 'SharedCloud') ||
        (filterType === 'DEDICATED' && a.deploymentScope === 'DedicatedLocal');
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
              ONTOLOGY v{ontologyVersion}
            </span>
            {tenantId && (
              <span className="px-2 py-0.5 text-xs font-mono bg-emerald-500/10 text-emerald-400 border border-emerald-500/30">
                {tenantId}
              </span>
            )}
          </div>
          <p className="text-xs text-[var(--text-secondary,#8b949e)] mt-1">
            Agents associated with your account tenant: Shield device enrollment plus ontology fleet memberships, enriched from the Oracle by DID. Agents with no association to this account are not listed.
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
        </div>
      </div>

      {/* Metric Tiles */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
        <div className="p-5 bg-[var(--surface-primary,#111827)] border border-[var(--border,#1e293b)] border-t-2 border-t-emerald-400 shadow-sm">
          <div className="flex items-center justify-between text-xs text-[var(--text-secondary,#94a3b8)] mb-2 font-mono uppercase tracking-wider font-semibold">
            <span>Agents in this account</span>
            <ShieldCheck className="w-4 h-4 text-emerald-400" />
          </div>
          <div className="text-3xl font-bold font-mono text-[var(--text-primary,#f8fafc)]">
            {agents.length}
          </div>
          <div className="text-[11px] font-mono text-emerald-400/90 mt-2 flex items-center gap-1.5">
            <span className="w-1.5 h-1.5 bg-emerald-400 rounded-none inline-block"></span>
            {agents.filter(a => a.oracleRegistered).length} Oracle-registered
          </div>
        </div>

        <div className="p-5 bg-[var(--surface-primary,#111827)] border border-[var(--border,#1e293b)] border-t-2 border-t-amber-400 shadow-sm">
          <div className="flex items-center justify-between text-xs text-[var(--text-secondary,#94a3b8)] mb-2 font-mono uppercase tracking-wider font-semibold">
            <span>Shared Cloud Agents</span>
            <AlertTriangle className="w-4 h-4 text-amber-400" />
          </div>
          <div className="text-3xl font-bold font-mono text-amber-400">
            {agents.filter(a => a.deploymentScope === 'SharedCloud').length}
          </div>
          <div className="text-[11px] font-mono text-amber-400/90 mt-2 flex items-center gap-1.5">
            <span className="w-1.5 h-1.5 bg-amber-400 rounded-none inline-block"></span>
            One instance serving every enrolled tenant
          </div>
        </div>

        <div className="p-5 bg-[var(--surface-primary,#111827)] border border-[var(--border,#1e293b)] border-t-2 border-t-rose-400 shadow-sm">
          <div className="flex items-center justify-between text-xs text-[var(--text-secondary,#94a3b8)] mb-2 font-mono uppercase tracking-wider font-semibold">
            <span>Dedicated Local Agents</span>
            <ShieldX className="w-4 h-4 text-rose-400" />
          </div>
          <div className="text-3xl font-bold font-mono text-rose-400">
            {agents.filter(a => a.deploymentScope === 'DedicatedLocal').length}
          </div>
          <div className="text-[11px] font-mono text-rose-400/90 mt-2 flex items-center gap-1.5">
            <span className="w-1.5 h-1.5 bg-rose-400 rounded-none inline-block"></span>
            Bound to one enrolled endpoint device
          </div>
        </div>

        <div className="p-5 bg-[var(--surface-primary,#111827)] border border-[var(--border,#1e293b)] border-t-2 border-t-[#38bdf8] shadow-sm">
          <div className="flex items-center justify-between text-xs text-[var(--text-secondary,#94a3b8)] mb-2 font-mono uppercase tracking-wider font-semibold">
            <span>ERC-8004 Passports</span>
            <Coins className="w-4 h-4 text-[#38bdf8]" />
          </div>
          <div className="text-3xl font-bold font-mono text-[var(--text-primary,#f8fafc)]">
            {agents.filter(a => (a.erc8004Identities || []).some(c => c.binding_state === 'BindingVerified')).length} / {agents.length}
          </div>
          <div className="text-[11px] font-mono text-[#38bdf8]/90 mt-2 flex items-center gap-1.5">
            <span className="w-1.5 h-1.5 bg-[#38bdf8] rounded-none inline-block"></span>
            Verified xb:Erc8004Identity credentials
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
              <option value="REGISTERED">Registered Only</option>
              <option value="SHARED">Shared Cloud</option>
              <option value="DEDICATED">Dedicated Local</option>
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
                  <th scope="col" style={{ padding: '14px 18px' }} className="uppercase font-bold tracking-wider">Agent Identity</th>
                  <th scope="col" style={{ padding: '14px 18px' }} className="uppercase font-bold tracking-wider">Decentralized ID (DID)</th>
                  <th scope="col" style={{ padding: '14px 18px' }} className="uppercase font-bold tracking-wider">ERC-8004 Passport</th>
                  <th scope="col" style={{ padding: '14px 18px' }} className="uppercase font-bold tracking-wider">Registration & Oracle</th>
                  <th scope="col" style={{ padding: '14px 18px' }} className="uppercase font-bold tracking-wider">Placement & Scope</th>
                  <th scope="col" style={{ padding: '14px 18px' }} className="uppercase font-bold tracking-wider text-right">Sources</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1e293b]">
                {loadError && (
                  <tr><td colSpan={7} style={{ padding: '16px 18px' }} className="text-rose-400">
                    Fleet projection unavailable: {loadError}
                  </td></tr>
                )}
                {!loadError && agents.length === 0 && (
                  <tr><td colSpan={7} style={{ padding: '16px 18px' }} className="text-[#94a3b8]">
                    No agents are associated with this account yet. Enroll a device (its bound agent appears here automatically) or add a fleet membership for this tenant.
                  </td></tr>
                )}
                {filteredAgents.map(agent => (
                  <tr key={agent.id} className="hover:bg-[#162032]/40 transition-colors">
                    <td style={{ padding: '16px 18px' }}>
                      {isRegistered(agent) ? (
                        <span className="inline-flex items-center gap-1.5 px-2.5 py-1 text-[10px] font-bold bg-emerald-500/10 text-emerald-400 border border-emerald-500/40">
                          <ShieldCheck className="w-3.5 h-3.5" />
                          REGISTERED
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1.5 px-2.5 py-1 text-[10px] font-bold bg-amber-500/10 text-amber-400 border border-amber-500/40">
                          <AlertTriangle className="w-3.5 h-3.5" />
                          {(agent.registrationStatus || agent.membershipState || 'UNREGISTERED').toUpperCase()}
                        </span>
                      )}
                    </td>
                    <td style={{ padding: '16px 18px' }}>
                      <div className="font-bold text-[#f1f5f9] text-sm">{agent.name}</div>
                      {agent.identityConflict && (
                        <div className="text-[10px] font-bold text-red-400 mt-0.5">
                          IDENTITY CONFLICT · one DID claims multiple hosts
                        </div>
                      )}
                      <div className="text-[11px] text-[#94a3b8] mt-0.5">
                        {agent.instanceLabel
                          ? <span className="font-mono text-[#38bdf8]">{agent.instanceLabel}</span>
                          : (agent.handle ? `@${agent.handle}` : 'No handle reported')}
                        {agent.controller ? <> · controller <span className="text-[#38bdf8] font-mono">{agent.controller}</span></> : ''}
                      </div>
                    </td>
                    <td style={{ padding: '16px 18px' }} className="text-[#94a3b8]">
                      <div className="font-mono text-xs bg-[#080c14] px-2.5 py-1 border border-[#1e293b] inline-block text-[#38bdf8] max-w-sm truncate" title={agent.did}>
                        {agent.did}
                      </div>
                      <div className="mt-1 flex items-center gap-1.5">
                        <span className={`px-1.5 py-0.5 text-[9px] font-bold border ${
                          agent.didClass === 'SubjectId'
                            ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30'
                            : 'bg-amber-500/10 text-amber-400 border-amber-500/30'
                        }`}>
                          {agent.didClass}
                        </span>
                        {agent.harness && (
                          <span className="text-[9px] text-[#94a3b8]">{agent.harness}</span>
                        )}
                      </div>
                    </td>
                    <td style={{ padding: '16px 18px' }}>
                      {(agent.erc8004Identities || []).length === 0 ? (
                        <span className="text-[10px] text-[#64748b]">None</span>
                      ) : (
                        <div className="flex flex-col gap-1">
                          {agent.erc8004Identities.map(cred => {
                            const badgeCls = cred.binding_state === 'BindingVerified'
                              ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30'
                              : cred.binding_state === 'BindingRevoked'
                                ? 'bg-rose-500/10 text-rose-400 border-rose-500/30'
                                : 'bg-amber-500/10 text-amber-400 border-amber-500/30';
                            const explorer = cred.chain_id === 84532
                              ? `https://sepolia.basescan.org/token/${cred.registry}?a=${cred.token_id}`
                              : null;
                            return (
                              <div key={`${cred.registry}:${cred.chain_id}:${cred.token_id}`} className="flex items-center gap-1.5">
                                {explorer ? (
                                  <a href={explorer} target="_blank" rel="noopener noreferrer" className="font-mono text-[11px] text-[#38bdf8] hover:underline">
                                    #{cred.token_id}
                                  </a>
                                ) : (
                                  <span className="font-mono text-[11px] text-[#e2e8f0]">#{cred.token_id}</span>
                                )}
                                <span className="text-[10px] text-[#64748b]">c{cred.chain_id}</span>
                                <span className={`px-1 py-0.5 text-[9px] font-bold border ${badgeCls}`}>
                                  {cred.binding_state.replace('Binding', '')}
                                </span>
                              </div>
                            );
                          })}
                        </div>
                      )}
                    </td>
                    <td style={{ padding: '16px 18px' }}>
                      <div className="text-[11px] text-[#cbd5e1]">
                        {agent.registrationStatus || agent.membershipState || 'unregistered'}
                        <div className="text-[10px] text-[#94a3b8]">
                          Oracle: {agent.oracleRegistered ? 'registered' : 'not found'}
                          {agent.livenessState ? ` · ${agent.livenessState}` : ''}
                        </div>
                      </div>
                    </td>
                    <td style={{ padding: '16px 18px' }}>
                      <div className="flex flex-wrap gap-1.5 max-w-xs">
                        {agent.devices.length > 0 ? agent.devices.map(d => (
                          <span key={d.device_id} className="px-2 py-0.5 text-[10px] font-mono bg-[#111827] border border-[#1e293b] text-[#94a3b8]">
                            {d.device_id}{d.last_seen_at ? ` · seen ${d.last_seen_at}` : ''}
                          </span>
                        )) : (agent.hosts || []).map(h => (
                          <span key={h.host} className="px-2 py-0.5 text-[10px] font-mono bg-[#111827] border border-[#1e293b] text-[#94a3b8]">
                            {h.host_name || h.host}
                          </span>
                        ))}
                      </div>
                      <div className="text-[10px] text-[#94a3b8] mt-1">
                        {agent.deploymentScope}
                        {agent.reasoningScope ? ` · reasons over ${agent.reasoningScope.tenants.length} tenant(s)` : ''}
                      </div>
                    </td>
                    <td style={{ padding: '16px 18px' }} className="text-right">
                      <div className="flex flex-wrap gap-1.5 justify-end max-w-xs ml-auto">
                        {agent.sources.map(s => (
                          <span key={s} className="px-2 py-0.5 text-[10px] font-mono bg-[#111827] border border-[#1e293b] text-[#94a3b8]">
                            {s === 'enrolled_device' ? 'device enrollment' : 'fleet membership'}
                          </span>
                        ))}
                      </div>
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
                  Local Protected-Path Entries (this view only)
                </h3>
                <p className="text-xs text-[var(--text-secondary,#8b949e)]">
                  Entries added here are kept in this browser view only; no host enforcement is claimed or applied from this panel.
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
                      local entry
                    </span>
                    <span className="px-2 py-0.5 text-[10px] border border-emerald-500/30 text-emerald-400 bg-emerald-500/10">
                      LOCAL ONLY
                    </span>
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}

        {/* Panel 3: Registry records for this account's agents */}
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
                ERC-8004 Passport Credentials (xb:Erc8004Identity · v{ontologyVersion})
              </div>
              <p className="text-xs text-[var(--text-secondary,#8b949e)]">
                Passports are credentials bound to a durable xb:Subject DID, uniquely keyed by (registry, chainId, tokenId). Pending and revoked bindings are preserved as evidence; token custody (nftOwner) is never treated as agent identity.
              </p>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              {agents.map(a => {
                const creds = a.erc8004Identities || [];
                return (
                  <div key={a.id} className="p-4 bg-[var(--surface-secondary,#14171a)] border border-[var(--border,#262b30)] space-y-2.5">
                    <div className="flex items-center justify-between gap-2">
                      <div>
                        <span className="text-xs font-mono font-bold text-[var(--text-primary,#e6edf3)]">{a.name}</span>
                        <span className={`ml-2 px-1.5 py-0.5 text-[9px] font-mono border ${
                          a.didClass === 'SubjectId'
                            ? 'border-emerald-500/30 text-emerald-400 bg-emerald-500/10'
                            : 'border-amber-500/30 text-amber-400 bg-amber-500/10'
                        }`}>
                          {a.didClass}
                        </span>
                      </div>
                      <span className="px-1.5 py-0.5 text-[9px] font-mono border border-cyan-500/30 text-cyan-400 bg-cyan-500/10">
                        {creds.length > 0 ? `${creds.length} PASSPORT${creds.length > 1 ? 'S' : ''}` : 'NO PASSPORT'}
                      </span>
                    </div>
                    <div className="text-[10px] font-mono text-[var(--text-secondary,#8b949e)] truncate" title={a.did}>
                      Subject DID: {a.did}
                    </div>
                    {creds.length === 0 ? (
                      <div className="text-[11px] font-mono text-[#64748b] pt-1 border-t border-[var(--border,#262b30)]">
                        No ERC-8004 passport bound in Oracle or snapshot.
                      </div>
                    ) : (
                      creds.map(c => {
                        const stateCls = c.binding_state === 'BindingVerified'
                          ? 'border-emerald-500/40 text-emerald-400 bg-emerald-500/10'
                          : c.binding_state === 'BindingRevoked'
                            ? 'border-rose-500/40 text-rose-400 bg-rose-500/10'
                            : 'border-amber-500/40 text-amber-400 bg-amber-500/10';
                        const explorer = c.chain_id === 84532
                          ? `https://sepolia.basescan.org/token/${c.registry}?a=${c.token_id}`
                          : null;
                        return (
                          <div key={`${c.registry}:${c.chain_id}:${c.token_id}`} className="pt-2 border-t border-[var(--border,#262b30)] space-y-1 text-[10px] font-mono">
                            <div className="flex items-center justify-between">
                              <span className="text-[#38bdf8] font-bold">
                                Token #{c.token_id} · Chain {c.chain_id}
                              </span>
                              <span className={`px-1.5 py-0.5 text-[9px] border ${stateCls}`}>
                                {c.binding_state}
                              </span>
                            </div>
                            <div className="text-[var(--text-secondary,#8b949e)] truncate" title={c.registry}>
                              Registry: {c.registry}
                            </div>
                            <div className="text-[var(--text-secondary,#8b949e)] truncate" title={c.nft_owner || ''}>
                              Token Custody (nftOwner): {c.nft_owner || 'Not reported'}
                            </div>
                            <div className="text-[var(--text-secondary,#8b949e)] truncate" title={c.agent_wallet || ''}>
                              Agent Wallet: {c.agent_wallet || 'Not reported'}
                            </div>
                            {c.verified_at && (
                              <div className="text-[var(--text-secondary,#8b949e)]">
                                Verified At: {c.verified_at}
                              </div>
                            )}
                            {c.registration_sha256 && (
                              <div className="text-[var(--text-secondary,#8b949e)] truncate" title={c.registration_sha256}>
                                SHA-256: {c.registration_sha256.slice(0, 16)}…{c.registration_sha256.slice(-8)}
                              </div>
                            )}
                            {explorer && (
                              <a href={explorer} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1 text-[#38bdf8] hover:underline pt-0.5">
                                <ExternalLink className="w-3 h-3" /> BaseScan Token #{c.token_id}
                              </a>
                            )}
                          </div>
                        );
                      })
                    )}
                  </div>
                );
              })}
            </div>
          </div>
        )}
      </div>
      <DevicePairingModal isOpen={pairingOpen} onClose={() => setPairingOpen(false)} />
    </div>
  );
}
