import React, { useState } from 'react';
import { QrCode, Copy, Check, Shield, Laptop, Key, RefreshCw, X } from 'lucide-react';

export function DevicePairingModal({ isOpen, onClose, tenantId = "default" }) {
  const [copied, setCopied] = useState(false);
  const [tokenData] = useState(() => {
    const nonce = Math.random().toString(36).substring(2, 10);
    const payload = {
      tenant_id: tenantId,
      gateway_url: "https://xibalba-shield.onrender.com/v1/a2a/gateway",
      gateway_did: "did:integrity:b1a72980e8e45e97c7b92982a89b1963e470b45fa955c9bd245f046e1e32e39a",
      pairing_nonce: nonce,
      expires_at: Date.now() + 15 * 60 * 1000,
    };
    const encoded = btoa(JSON.stringify(payload));
    return { payload, encoded };
  });

  if (!isOpen) return null;

  const handleCopy = () => {
    navigator.clipboard?.writeText(tokenData.encoded);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 backdrop-blur-sm p-4">
      <div className="bg-[#0c121d] border border-[#1e293b] max-w-lg w-full p-6 shadow-2xl relative">
        <button 
          type="button" 
          onClick={onClose}
          className="absolute right-4 top-4 text-slate-400 hover:text-white"
        >
          <X className="w-5 h-5" />
        </button>

        <div className="flex items-center gap-3 border-b border-[#1e293b] pb-4 mb-4">
          <div className="p-2 bg-[#162238] border border-[#38bdf8]/40 text-[#38bdf8]">
            <Laptop className="w-5 h-5" />
          </div>
          <div>
            <h3 className="text-base font-mono font-bold uppercase tracking-wider text-white">
              Enroll Edge Workstation / Device
            </h3>
            <p className="text-xs font-mono text-[#94a3b8]">
              Cryptographic A2A Mutual Handshake (Ed25519 & RFC-8785)
            </p>
          </div>
        </div>

        <div className="space-y-4">
          <div className="p-4 bg-[#090e17] border border-[#1e293b] flex flex-col items-center justify-center text-center">
            {/* SVG QR Code Simulation */}
            <div className="w-40 h-40 bg-white p-2 mb-3 flex items-center justify-center">
              <svg viewBox="0 0 100 100" className="w-full h-full">
                <rect width="100" height="100" fill="white" />
                {/* 3 Position Detection Patterns */}
                <rect x="5" y="5" width="25" height="25" fill="black" />
                <rect x="9" y="9" width="17" height="17" fill="white" />
                <rect x="13" y="13" width="9" height="9" fill="black" />

                <rect x="70" y="5" width="25" height="25" fill="black" />
                <rect x="74" y="9" width="17" height="17" fill="white" />
                <rect x="78" y="13" width="9" height="9" fill="black" />

                <rect x="5" y="70" width="25" height="25" fill="black" />
                <rect x="9" y="74" width="17" height="17" fill="white" />
                <rect x="13" y="78" width="9" height="9" fill="black" />

                {/* Simulated Data Matrix */}
                <rect x="36" y="10" width="8" height="8" fill="black" />
                <rect x="48" y="15" width="6" height="6" fill="black" />
                <rect x="40" y="35" width="20" height="20" fill="black" />
                <rect x="45" y="40" width="10" height="10" fill="white" />
                <rect x="15" y="45" width="12" height="12" fill="black" />
                <rect x="70" y="45" width="15" height="15" fill="black" />
                <rect x="40" y="70" width="15" height="10" fill="black" />
                <rect x="65" y="75" width="20" height="15" fill="black" />
              </svg>
            </div>
            <p className="text-[11px] font-mono text-[#94a3b8]">
              Scan with the <b>Xibalba Shield Mobile</b> or <b>Tauri Desktop Cockpit</b> app
            </p>
          </div>

          <div>
            <div className="flex items-center justify-between text-xs font-mono mb-1">
              <span className="text-[#94a3b8]">One-Time Cryptographic Enrollment Token:</span>
              <button 
                type="button" 
                onClick={handleCopy}
                className="flex items-center gap-1 text-[#38bdf8] hover:underline"
              >
                {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                <span>{copied ? 'Copied' : 'Copy Token'}</span>
              </button>
            </div>
            <div className="bg-[#090e17] border border-[#1e293b] p-2.5 font-mono text-[10px] text-slate-300 break-all select-all max-h-20 overflow-y-auto">
              {tokenData.encoded}
            </div>
          </div>

          <div className="p-3 bg-[#111827] border border-[#1e293b] text-xs font-mono text-[#94a3b8] space-y-1">
            <div className="text-white font-bold text-[11px] flex items-center gap-1.5">
              <Key className="w-3.5 h-3.5 text-[#38bdf8]" />
              Zero-Trust Registration Protocol:
            </div>
            <div>• The edge device initiates an outbound A2A long-poll tunnel to Cloud Gateway.</div>
            <div>• Zero open inbound ports required on the local machine.</div>
            <div>• Local SIGSTOP and nftables policies bind to this tenant keypair.</div>
          </div>
        </div>

        <div className="flex justify-end gap-3 border-t border-[#1e293b] pt-4 mt-4">
          <button 
            type="button" 
            onClick={onClose}
            className="px-4 py-2 bg-[#162238] border border-[#38bdf8] text-[#38bdf8] font-mono text-xs uppercase font-bold hover:bg-[#1e2d4a]"
            style={{ borderRadius: 0 }}
          >
            Done
          </button>
        </div>
      </div>
    </div>
  );
}
