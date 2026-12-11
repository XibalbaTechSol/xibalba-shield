import React, { useState, useEffect } from 'react';
import { Laptop, CheckCircle2, ShieldAlert, WifiOff, ExternalLink, RefreshCw } from 'lucide-react';

export function DeviceBridgePill() {
  const [deviceState, setDeviceState] = useState({
    status: 'checking', // 'checking' | 'connected' | 'offline'
    deviceId: null,
    deviceDid: null,
    enforcementMode: null,
    quarantined: false,
    version: null,
  });

  const checkLocalBridge = async () => {
    try {
      const controller = new AbortController();
      const timeoutId = setTimeout(() => controller.abort(), 2000);
      const res = await fetch('http://127.0.0.1:8765/local/probe', { credentials: 'omit', signal: controller.signal });
      clearTimeout(timeoutId);
      if (res.ok) {
        const data = await res.json();
        setDeviceState({
          status: 'connected',
          deviceId: data.device_id || 'local-workstation',
          deviceDid: data.device_did || 'did:integrity:local',
          enforcementMode: data.enforcement_mode || 'enforce',
          quarantined: !!data.quarantined,
          version: data.version || '0.1.0',
        });
        return;
      }
    } catch (e) {
      // Local daemon not running on port 8765
    }
    setDeviceState({
      status: 'offline',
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

  if (deviceState.status === 'connected') {
    return (
      <div 
        className="device-bridge-pill flex items-center gap-2 px-3 py-1 bg-[#091824] border border-[#0284c7] shadow-sm select-none"
        title={`Connected to Local Agent Daemon (${deviceState.deviceDid})`}
        style={{ borderRadius: 0 }}
      >
        <span className="w-2 h-2 rounded-full bg-[#10b981] animate-pulse" />
        <Laptop className="w-3.5 h-3.5 text-[#38bdf8]" />
        <div className="flex flex-col text-left">
          <div className="flex items-center gap-1.5 text-[10px] font-mono font-bold uppercase tracking-wider text-[#38bdf8]">
            <span>EDGE DAEMON LINKED</span>
            <span className="text-[9px] px-1 bg-[#10b981]/20 text-[#10b981] border border-[#10b981]/40">
              {deviceState.enforcementMode?.toUpperCase()}
            </span>
          </div>
          <div className="text-[9px] font-mono text-[#94a3b8]">
            {deviceState.deviceId} · :8765
          </div>
        </div>
        <a 
          href="http://127.0.0.1:8765" 
          target="_blank" 
          rel="noopener noreferrer" 
          className="text-[#64748b] hover:text-[#38bdf8] ml-1"
          title="Open Local Desktop Cockpit in new tab"
        >
          <ExternalLink className="w-3 h-3" />
        </a>
      </div>
    );
  }

  return (
    <div 
      className="device-bridge-pill flex items-center gap-2 px-2.5 py-1 bg-[#111827] border border-[#1e293b] text-[#64748b] select-none"
      title="Local daemon not detected on http://127.0.0.1:8765. Operating in Pure Cloud Telemetry mode."
      style={{ borderRadius: 0 }}
    >
      <span className="w-2 h-2 rounded-full bg-slate-600" />
      <Laptop className="w-3.5 h-3.5 text-slate-500" />
      <div className="flex flex-col text-left">
        <span className="text-[10px] font-mono font-bold uppercase tracking-wider text-slate-400">
          CLOUD TELEMETRY
        </span>
        <span className="text-[9px] font-mono text-slate-600">
          EDGE STANDBY (:8765)
        </span>
      </div>
      <button 
        type="button" 
        onClick={checkLocalBridge} 
        className="p-1 hover:text-white"
        title="Check for local Shield daemon"
      >
        <RefreshCw className="w-2.5 h-2.5" />
      </button>
    </div>
  );
}
