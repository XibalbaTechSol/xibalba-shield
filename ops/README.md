# Ops fleet snapshot

`GET /api/shield/agents` reads an `xb:FleetMembership` Turtle snapshot
(`SHIELD_FLEET_SNAPSHOT_FILE`, or the BCC gate's `BCC_ONTOLOGY_GRANTS_FILE`).
Generate it from the operator's control plane, not from a second roster that
drifts.

On a host running the Shield backend, `sudo ops/apply_fleet_snapshot.sh
--tenant "$SHIELD_TENANT_ID"` does the whole roll-out idempotently (generate,
install, set the env line, restart, probe). The manual equivalent:

```bash
python -m shield.build_fleet_snapshot \
  --control-plane ~/.integrity/agents.json \
  --tenant "$SHIELD_TENANT_ID" \
  --host "$(hostname)" \
  --out /var/lib/xibalba/shield/fleet.ttl
```

The control plane is keyed by profile *and* by claimed handle (a profile name and
its claimed handle can key the same agent); the generator merges entries by DID, skips
non-DID pseudonyms, infers `SharedCloud` for `shield-cloud` and
`DedicatedLocal` for everything else, and marks unregistered agents
`PendingVerification` instead of assuming `Registered`.

`fleet-tenants.json` in this directory is now an **override**, not the primary
input: pass it with `--config` when a deployment needs to pin a scope or add an
agent the control plane does not know. Entries are merged by DID/handle and the
explicit config wins. The Oracle is optional enrichment (`--oracle-url`): a
handle-only entry the Oracle does not know still fails the build, while an
entry with an explicit DID is projected even when unregistered.
