import React, { useState, useEffect, useRef, useMemo } from 'react';
import {
  Laptop,
  CheckCircle2,
  ShieldAlert,
  WifiOff,
  ExternalLink,
  RefreshCw,
  ChevronDown,
  Layers,
  LayoutDashboard,
  Share2,
  Activity,
  Bot,
  Wifi,
  Lock,
  Cpu,
  FileText,
  Key
} from 'lucide-react';
import { DevicePairingModal } from './DevicePairingModal';

const COCKPIT_VIEWS = [
  { id: 'dashboard', label: 'Command Center', icon: LayoutDashboard },
  { id: 'graph', label: 'Topology Graph', icon: Share2 },
  { id: 'telemetry', label: 'Live Telemetry', icon: Activity },
  { id: 'agents', label: 'Agent Fleet & Tasks', icon: Bot },
  { id: 'network', label: 'Network Sentinel', icon: Wifi },
  { id: 'vault', label: 'Sentry Vault', icon: Lock },
  { id: 'posture', label: 'Hardware Posture', icon: Cpu },
  { id: 'audit', label: 'Audit SIEM', icon: FileText },
];

export function DeviceBridgePill({ devices = [] }) {
  const [deviceState, setDeviceState] = useState({
    status: 'checking', // 'checking' | 'connected' | 'offline'
    port: 8788,
    deviceId: null,
    deviceDid: null,
    enforcementMode: null,
    quarantined: false,
    version: null,
  });
  const [dropdownOpen, setDropdownOpen] = useState(false);
  const [pairingModalOpen, setPairingModalOpen] = useState(false);
  const pillRef = useRef(null);

  const checkLocalBridge = async () => {
    const candidatePorts = [8788, 8765];
    for (const port of candidatePorts) {
      try {
        const controller = new AbortController();
        const timeoutId = setTimeout(() => controller.abort(), 1200);
        const res = await fetch(`http://127.0.0.1:${port}/local/probe`, { credentials: 'omit', signal: controller.signal });
        clearTimeout(timeoutId);
        if (res.ok) {
          const data = await res.json();
          setDeviceState({
            status: 'connected',
            port,
            deviceId: data.device_id || 'local-workstation',
            deviceDid: data.device_did || 'did:integrity:local',
            enforcementMode: data.enforcement_mode || 'enforce',
            quarantined: !!data.quarantined,
            version: data.version || '0.1.0',
          });
          return;
        }
      } catch (e) {
        // try next port
      }
    }
    setDeviceState({
      status: 'offline',
      port: 8788,
      deviceId: null,
      deviceDid: null,
      enforcementMode: null,
      quarantined: false,
      version: null,
    });
  };

  useEffect(() => {
    checkLocalBridge();
    const timer = setInterval(checkLocalBridge, 10000);
    return () => clearInterval(timer);
  }, []);

  useEffect(() => {
    function handleClickOutside(e) {
      if (pillRef.current && !pillRef.current.contains(e.target)) {
        setDropdownOpen(false);
      }
    }
    document.addEventListener('mousedown', handleClickOutside);
    return () => document.removeEventListener('mousedown', handleClickOutside);
  }, []);

  const enrolledCloudDevice = useMemo(() => {
    if (!Array.isArray(devices) || devices.length === 0) return null;
    return (
      devices.find((d) => d.status === 'online' || d.status === 'registered') ||
      devices[0]
    );
  }, [devices]);

  const isLocalConnected = deviceState.status === 'connected';
  const isCloudSynced = !isLocalConnected && !!enrolledCloudDevice;

  return (
    <div className="relative inline-block" ref={pillRef}>
      {isLocalConnected ? (
        <div
          className="device-bridge-pill flex items-center gap-2 px-2.5 h-[34px] bg-[#091824] border border-[#0284c7] text-[#38bdf8] shadow-sm select-none cursor-pointer"
          title={`Connected to Local Agent Daemon (${deviceState.deviceDid || 'Local Workstation'})`}
          style={{ borderRadius: 0 }}
          onClick={() => setDropdownOpen((v) => !v)}
        >
          <span className="w-2 h-2 rounded-full bg-[#10b981] animate-pulse flex-shrink-0" />
          <Laptop className="w-3.5 h-3.5 text-[#38bdf8] flex-shrink-0" />
          <span className="text-[10px] font-mono font-bold uppercase tracking-wider whitespace-nowrap">
            EDGE LINKED
          </span>
          <span className="text-[9px] font-mono px-1 bg-[#10b981]/20 text-[#10b981] border border-[#10b981]/40 whitespace-nowrap hidden sm:inline-block">
            {deviceState.enforcementMode?.toUpperCase() || 'ENFORCE'}
          </span>
          <ChevronDown className="w-3 h-3 text-[#38bdf8] opacity-70 flex-shrink-0" />
        </div>
      ) : isCloudSynced ? (
        <div
          className="device-bridge-pill flex items-center gap-2 px-2.5 h-[34px] bg-[#091824] border border-[#0284c7]/70 text-[#38bdf8] shadow-sm select-none cursor-pointer"
          title={`Device enrolled via Cloud Sync: ${enrolledCloudDevice.device_id || enrolledCloudDevice.id} (${enrolledCloudDevice.device_did || 'Registered'})`}
          style={{ borderRadius: 0 }}
          onClick={() => setDropdownOpen((v) => !v)}
        >
          <span className="w-2 h-2 rounded-full bg-[#10b981] animate-pulse flex-shrink-0" />
          <Laptop className="w-3.5 h-3.5 text-[#38bdf8] flex-shrink-0" />
          <span className="text-[10px] font-mono font-bold uppercase tracking-wider whitespace-nowrap">
            DEVICE SYNCED
          </span>
          <span className="text-[9px] font-mono px-1 bg-[#0284c7]/20 text-[#38bdf8] border border-[#0284c7]/40 whitespace-nowrap hidden sm:inline-block">
            {enrolledCloudDevice.device_id || 'LOCAL-1'}
          </span>
          <ChevronDown className="w-3 h-3 text-[#38bdf8] opacity-70 flex-shrink-0" />
        </div>
      ) : (
        <div
          className="device-bridge-pill flex items-center gap-2 px-2.5 h-[34px] bg-[#111827] border border-[#1e293b] text-[#64748b] select-none cursor-pointer"
          title={`Local daemon not detected on http://127.0.0.1:${deviceState.port || 8788}. Operating in Pure Cloud Telemetry mode.`}
          style={{ borderRadius: 0 }}
          onClick={() => setDropdownOpen((v) => !v)}
        >
          <span className="w-2 h-2 rounded-full bg-slate-600 flex-shrink-0" />
          <Laptop className="w-3.5 h-3.5 text-slate-500 flex-shrink-0" />
          <span className="text-[10px] font-mono font-bold uppercase tracking-wider text-slate-400 whitespace-nowrap">
            CLOUD TELEMETRY
          </span>
          <span className="text-[9px] font-mono text-slate-500 hidden sm:inline-block whitespace-nowrap">
            STANDBY
          </span>
          <ChevronDown className="w-3 h-3 text-slate-500 opacity-70 flex-shrink-0" />
        </div>
      )}

      {/* Fast Navigation & Device Control Dropdown */}
      {dropdownOpen && (
        <div
          className="absolute right-0 top-full mt-1.5 w-64 bg-[#0c121d] border border-[#1e293b] shadow-2xl z-50 p-2 font-mono text-xs"
          style={{ borderRadius: 0 }}
        >
          <div className="px-2 py-1.5 mb-1.5 border-b border-[#1e293b] flex items-center justify-between">
            <span className="text-[10px] uppercase font-bold text-[#94a3b8]">
              {isLocalConnected || isCloudSynced ? 'Edge Cockpit Navigation' : 'Edge Device Control'}
            </span>
            <button
              type="button"
              onClick={checkLocalBridge}
              className="text-[#64748b] hover:text-[#38bdf8]"
              title="Refresh Edge Bridge"
            >
              <RefreshCw className="w-3 h-3" />
            </button>
          </div>

          {isLocalConnected || isCloudSynced ? (
            <div className="space-y-0.5">
              <div className="px-2 py-1 text-[9px] text-[#64748b] uppercase font-bold">
                Jump to Edge View:
              </div>
              {COCKPIT_VIEWS.map((item) => {
                const Icon = item.icon;
                return (
                  <a
                    key={item.id}
                    href={`http://127.0.0.1:${deviceState.port || 8788}/#${item.id}`}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="flex items-center justify-between px-2 py-1.5 text-slate-300 hover:text-white hover:bg-[#162238] transition-colors"
                  >
                    <div className="flex items-center gap-2">
                      <Icon className="w-3.5 h-3.5 text-[#38bdf8]" />
                      <span>{item.label}</span>
                    </div>
                    <ExternalLink className="w-2.5 h-2.5 text-[#64748b]" />
                  </a>
                );
              })}
              <div className="border-t border-[#1e293b] my-1 pt-1">
                <button
                  type="button"
                  onClick={() => {
                    setDropdownOpen(false);
                    setPairingModalOpen(true);
                  }}
                  className="w-full text-left flex items-center gap-2 px-2 py-1.5 text-sky-400 hover:bg-[#162238] transition-colors"
                >
                  <Key className="w-3.5 h-3.5" />
                  <span>Enroll Additional Device</span>
                </button>
              </div>
            </div>
          ) : (
            <div className="p-2 text-center space-y-2">
              <p className="text-[11px] text-[#94a3b8]">
                No active daemon on <code>127.0.0.1:{deviceState.port || 8788}</code>. Run <code>shield cockpit</code> locally or enroll your workstation.
              </p>
              <button
                type="button"
                onClick={() => {
                  setDropdownOpen(false);
                  setPairingModalOpen(true);
                }}
                className="w-full py-1.5 bg-[#162238] border border-[#38bdf8] text-[#38bdf8] font-bold text-xs uppercase hover:bg-[#1e2d4a]"
                style={{ borderRadius: 0 }}
              >
                Enroll Workstation
              </button>
            </div>
          )}
        </div>
      )}

      <DevicePairingModal
        isOpen={pairingModalOpen}
        onClose={() => setPairingModalOpen(false)}
      />
    </div>
  );
}
