import React, { useState } from 'react'
import { Radio, ExternalLink, RefreshCw, Key, CheckCircle2, Shield } from 'lucide-react'

export function CloudUplinkPill({ deviceInfo, bridge, onSync, onOpenEnroll }) {
  const [syncing, setSyncing] = useState(false)
  const [syncSuccess, setSyncSuccess] = useState(false)
  const [syncNote, setSyncNote] = useState('')

  const tenantId = deviceInfo?.tenant_id || 'not enrolled'
  const cloudUrl = (deviceInfo?.backend_url || 'https://xibalba-shield.onrender.com').replace(/\/+$/, '')
  const isBoundToTenant = Boolean(deviceInfo?.tenant_id)

  const handleSync = async () => {
    if (!bridge?.syncCloudGateway || syncing) return
    setSyncing(true)
    setSyncSuccess(false)
    try {
      const res = await bridge.syncCloudGateway()
      setSyncSuccess(Boolean(res?.synced))
      setSyncNote(res?.synced ? (res.source === 'demo' ? 'Demo sync (simulated)' : 'Synced with Gateway') : 'Not synced: local snapshot only')
      if (onSync) onSync()
      setTimeout(() => setSyncSuccess(false), 3000)
    } catch {
      // sync error handled gracefully
    } finally {
      setSyncing(false)
    }
  }

  return (
    <div className="cloud-uplink-pill" title="Hybrid Split-Plane: Cloud Console Gateway Link">
      <div className="uplink-header">
        <div className="flex items-center gap-1.5">
          <span className={`pulse-dot ${isBoundToTenant ? 'online' : 'standby'}`} />
          <Radio size={12} className={isBoundToTenant ? 'text-cyan' : 'text-muted'} />
          <span className="uplink-title mono">CLOUD UPLINK</span>
        </div>
        <span className={`uplink-tenant mono ${isBoundToTenant ? 'bound' : 'sovereign'}`}>
          {tenantId}
        </span>
      </div>

      <div className="uplink-body">
        <div className="uplink-meta mono">
          <span>Transport:</span>
          <span className="text-cyan">device-dials-out A2A</span>
        </div>
        {(syncSuccess || syncNote) && (
          <div className="uplink-sync-msg text-emerald mono flex items-center gap-1">
            <CheckCircle2 size={11} />
            <span>{syncNote || 'Synced with Gateway'}</span>
          </div>
        )}
      </div>

      <div className="uplink-actions">
        <a
          href={cloudUrl}
          target="_blank"
          rel="noopener noreferrer"
          className="uplink-btn cloud-launch-btn"
          title={`Launch Xibalba Shield Cloud Console (${cloudUrl})`}
        >
          <ExternalLink size={11} />
          <span>Cloud Console</span>
        </a>

        <div className="flex items-center gap-1">
          <button
            type="button"
            className="uplink-btn icon-only"
            onClick={handleSync}
            disabled={syncing}
            title="Synchronize Edge Telemetry & Rules with Cloud Gateway"
          >
            <RefreshCw size={11} className={syncing ? 'spin' : ''} />
          </button>
          <button
            type="button"
            className="uplink-btn icon-only"
            onClick={onOpenEnroll}
            title="Pair/Enroll Workstation with Cloud Tenant"
          >
            <Key size={11} />
          </button>
        </div>
      </div>
    </div>
  )
}
