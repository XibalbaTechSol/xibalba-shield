# Nurse Rachel → Super-Cortex telemetry

End-to-end wiring for Nurse Rachel (`pca-os`), Shield (local cockpit + cloud),
Super-Cortex and the Integrity Console.

```
 Nurse Rachel agent (Render: aer, tool)
   ├── OTLP traces  ── OTEL_EXPORTER_OTLP_ENDPOINT ──┐
   ├── BCC + Shield metadata logs ── /v1/logs ───────┤
   └── Shield gate ──► xibalba-shield (Render)        │
                          └── receipt in response ───┤
 Shield local cockpit (127.0.0.1:8788)               │
   └── outbox worker ── /api/agent/<id>/memories ─────┤
                                                     ▼
                                       Super-Cortex (tenant API key)
                                                     │
                                                     ▼
                                       Integrity Console (VITE_CORTEX_URL)
```

## 1. Super-Cortex tenant key

Super-Cortex authenticates ingest with a tenant API key
(`Authorization: Bearer sc_live_...` or `x-api-key`). Create one from the
Cortex tenant settings (`/api/tenants/keys`) and store it in the Render
dashboard, never in a repo:

- Nurse Rachel: `OTEL_EXPORTER_OTLP_HEADERS=x-api-key=sc_live_...`,
  `XIBALBA_CORTEX_TOKEN=sc_live_...`
- Shield: `XIBALBA_CORTEX_TOKEN=sc_live_...`

## 2. Nurse Rachel (pca-os, Render)

`apps/nurse-rachel-agent/render.yaml` sets, on both `nurse-rachel-aer` and
`nurse-rachel-tool`:

| Variable | Purpose |
|---|---|
| `OTEL_EXPORTER_OTLP_ENDPOINT` | SDK auto-exports traces to Cortex `/v1/traces` |
| `OTEL_EXPORTER_OTLP_HEADERS` | tenant key (secret) |
| `XIBALBA_CORTEX_URL` / `_TOKEN` | BCC + Shield metadata logs (`/v1/logs`) |
| `XIBALBA_CORTEX_SCOPE` | `agent:nurse-rachel` partition |

The runner SDK already calls `setup_tracing()`; setting the endpoint is enough
to add the OTLP span exporter. BCC commitments are mirrored by
`clinical_core.integrations.cortex_telemetry.emit_bcc_commitment()` from
`integrity_client.commit_intent()`, and Shield decisions by
`emit_shield_decision()` from the Shield gate. Both are metadata-only and
best-effort: a Cortex outage never blocks a clinical decision.

## 3. Shield cloud instance (Render)

`xibalba-shield/render.yaml` sets `XIBALBA_CORTEX_URL`, `XIBALBA_CORTEX_TOKEN`,
`XIBALBA_AGENT_ID=shield.cloud` and `SHIELD_CORTEX_SCOPE=agent:shield.cloud`.
`/api/shield/nurse-rachel/evaluate` returns a `receipt` block whose
`receipt_hash` is the SHA-256 of the canonical decision basis; recompute it to
verify.

## 4. Shield local cockpit

The local instance is a set of system units already shipped under
`packaging/systemd/`. Install the Cortex credential file once:

```
sudo install -d -o root -g xibalba-shield -m 0750 /etc/xibalba-shield
sudo install -o root -g xibalba-shield -m 0640 \
  packaging/systemd/cortex.env.example /etc/xibalba-shield/cortex.env
# edit /etc/xibalba-shield/cortex.env and set the token
sudo systemctl restart xibalba-shield xibalba-shield-cortex-outbox xibalba-shield-cockpit
```

Relevant units:

| Unit | Role |
|---|---|
| `xibalba-shield.service` | endpoint agent (sensor -> policy -> containment -> exporter) |
| `xibalba-shield-ebpf-helper.service` | privileged eBPF/BCC probe bridge |
| `xibalba-shield-cortex-outbox.service` | durable retry boundary for Cortex delivery |
| `xibalba-shield-cockpit.service` | loopback console on `127.0.0.1:8788` (read by the Console) |
| `xibalba-shield-backend.service` | authenticated control plane on `127.0.0.1:8435` |

All publishing units read the same `/etc/xibalba-shield/cortex.env`, so the
token is never copied between services.

## 5. Integrity Console

`console/src/pages/CortexMemoryPage.tsx` lists the scopes; select
`nurse-rachel` to see the agent's traces, BCC commitments and Shield decisions,
and `shield.local` / `shield.cloud` for Shield's own partition. The Console
reads Cortex through `VITE_CORTEX_URL` (same-origin proxy in development).

## Verification

1. `curl -s https://cortex-managed-pilot.onrender.com/api/status` → healthy.
2. Trigger one Shield decision from Nurse Rachel; Cortex shows an
   `agent:nurse-rachel` log with `telemetry.kind=shield_decision`.
3. `shield status` locally, then `systemctl --user status xibalba-shield-cortex-outbox`
   → outbox drains, no dead letters.
4. Console → Cortex Memory → `nurse-rachel` shows the same records.
