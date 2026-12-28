"""Build the ontology fleet snapshot consumed by /api/shield/agents.

Ops-side generator (the snapshot is a deployment assertion -- see
xibalba-ontology and bcc_middleware's ontology gate, which reads the same TTL
shape). Preferred: read the operator's control plane directly, so the roster
cannot drift from the key material that actually exists:

    python -m shield.build_fleet_snapshot \
        --control-plane ~/.integrity/agents.json \
        --tenant jacob-v-universe-org \
        --out fleet.ttl

The Oracle directory is optional enrichment when --oracle-url is given. The
older explicit form still works for deployment-specific assertions:

    python -m shield.build_fleet_snapshot \
        --oracle-url https://integrity-oracle... \
        --config fleet-tenants.json \
        --out fleet.ttl

Config declares, per Shield tenant, which agents belong to that account:

    {
      "tenants": {
        "tenant-a": {"agents": [
          {"handle": "xibalba.shield", "deployment_scope": "SharedCloud"},
          {"handle": "agy", "deployment_scope": "DedicatedLocal",
           "runs_on": "xibalba-workstation"}
        ]},
        "tenant-rachel": {"agents": [
          {"handle": "xibalba.shield", "deployment_scope": "SharedCloud"}
        ]}
      }
    }

Every entry resolves by XNS handle or explicit DID against the Oracle's
/v1/agents directory. A handle-only entry that the Oracle does not know fails
the build and writes nothing: a snapshot that silently drops an agent would
make that account's fleet wrong in the opposite direction. An entry with an
explicit DID (as the control plane always has) is projected even when the
Oracle has never seen it, with its registration state reported honestly. A
shared agent listed under two tenants gets one membership per tenant -- that
is how a shared cloud agent legally appears in both accounts' fleets while each
dedicated local enforcer appears only under its endpoint's tenant.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from rdflib import Graph, Literal, Namespace, URIRef
from rdflib.namespace import RDF, XSD

XB = Namespace("https://ontology.xibalba.solutions/ns#")
XBI = Namespace("https://ontology.xibalba.solutions/instances#")

_SCOPE_MAP = {
    "dedicatedlocal": XB.DedicatedLocal,
    "dedicated": XB.DedicatedLocal,
    "local": XB.DedicatedLocal,
    "sharedcloud": XB.SharedCloud,
    "shared": XB.SharedCloud,
    "cloud": XB.SharedCloud,
}


def _scope_uri(value: Any) -> URIRef:
    key = str(value or "").strip().lower().replace("_", "").replace("-", "").replace(" ", "")
    if key in _SCOPE_MAP:
        return _SCOPE_MAP[key]
    raise ValueError(f"unknown deployment_scope {value!r}")


# ---------------------------------------------------------------------------
# Local control plane -> tenant config
#
# ``~/.integrity/agents.json`` is the operator's own record of which agents
# exist on this machine and which key material backs them. It is a stronger
# statement about *control* than the Oracle directory, which only knows what
# registered. The snapshot used to need a second, hand-written
# ``fleet-tenants.json``; that file drifted from the control plane the moment
# an agent was rotated, which is how the console ended up showing old DIDs.
# ---------------------------------------------------------------------------

#: Deployment scope implied by the control plane's ``kind`` label.
_KIND_SCOPE = {
    "shield-cloud": "SharedCloud",
    "shield-local": "DedicatedLocal",
}


def load_control_plane(path: str | Path) -> list[dict[str, Any]]:
    """Canonicalise the control plane into one entry per DID.

    The file is keyed by profile *and* by claimed handle (``agy`` and
    ``xibalba.agy`` are the same agent), so entries are merged by DID, never
    by key. Pseudonym entries (``pseudonym:...``) are not DIDs and are skipped.
    Handles are unioned and the XNS-style one (contains a dot) wins for display.
    """
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError(f"control plane {path!s} must be a JSON object")

    merged: dict[str, dict[str, Any]] = {}
    for key, record in payload.items():
        if not isinstance(record, dict):
            continue
        did = str(record.get("did") or "")
        if not did.startswith("did:integrity:"):
            continue
        entry = merged.setdefault(did, {
            "did": did,
            "aliases": [],
            "handles": [],
            "name": None,
            "kind": None,
            "profile_root": None,
            "registered": False,
            "oracle_registered": False,
        })
        entry["aliases"].append(str(key))
        handle = str(record.get("handle") or "")
        if handle:
            entry["handles"].append(handle)
        entry["name"] = entry["name"] or record.get("name")
        entry["kind"] = entry["kind"] or record.get("kind")
        entry["profile_root"] = entry["profile_root"] or record.get("profile_root")
        entry["registered"] = entry["registered"] or bool(record.get("registered"))
        entry["oracle_registered"] = entry["oracle_registered"] or bool(record.get("oracle_registered"))

    for entry in merged.values():
        handles = sorted(set(entry["handles"]), key=lambda h: ("." not in h, -len(h), h))
        entry["handle"] = handles[0] if handles else None
        entry["deployment_scope"] = _KIND_SCOPE.get(str(entry["kind"] or ""), "DedicatedLocal")
    return sorted(merged.values(), key=lambda e: (e["handle"] or "", e["did"]))


def control_plane_config(
    entries: list[dict[str, Any]],
    tenants: list[str],
    *,
    host: str | None = None,
) -> dict[str, Any]:
    """Tenant config declaring every controlled agent under each tenant.

    A tenant is where the agent serves; the control plane is who controls it.
    The same agent therefore appears under every tenant this operator runs.
    """
    if not tenants:
        raise ValueError("at least one tenant is required to project the control plane")
    agents = []
    for entry in entries:
        agent: dict[str, Any] = {
            "did": entry["did"],
            "deployment_scope": entry["deployment_scope"],
            "asserted_by": "local-control-plane",
            "registration_state": "RegistrationStateRegistered" if entry["registered"] else "RegistrationStatePendingVerification",
        }
        if entry.get("handle"):
            agent["handle"] = entry["handle"]
        if entry.get("name"):
            agent["display_name"] = entry["name"]
        if host and entry["deployment_scope"] == "DedicatedLocal":
            agent["runs_on"] = host
        agents.append(agent)
    return {"tenants": {tenant: {"agents": list(agents)} for tenant in tenants}}


def merge_configs(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    """Merge two tenant configs; a later entry for the same DID/handle wins."""
    merged: dict[str, Any] = {"tenants": {}}
    tenants = set((base.get("tenants") or {})) | set((override.get("tenants") or {}))
    for tenant in sorted(tenants):
        entries: list[dict[str, Any]] = []
        index: dict[str, int] = {}
        for source in (base, override):
            tenant_cfg = (source.get("tenants") or {}).get(tenant) or {}
            for entry in tenant_cfg.get("agents") or []:
                if not isinstance(entry, dict):
                    continue
                key = str(entry.get("did") or entry.get("handle") or "")
                if key in index:
                    entries[index[key]] = {**entries[index[key]], **entry}
                else:
                    index[key] = len(entries)
                    entries.append(dict(entry))
        merged["tenants"][tenant] = {"agents": entries}
    return merged


def build_snapshot_graph(
    oracle_agents: list[dict[str, Any]],
    config: dict[str, Any],
    *,
    surface: str = "shield",
    oracle_erc8004: dict[str, dict[str, Any]] | None = None,
) -> tuple[Graph, list[str]]:
    """Project (Oracle directory x tenant config) into FleetMembership triples.

    Returns ``(graph, errors)``; callers must not write the graph when
    errors is non-empty.
    """
    oracle_erc8004 = oracle_erc8004 or {}
    by_handle = {str(a.get("handle")): a for a in oracle_agents if a.get("handle")}
    by_did = {str(a.get("id") or a.get("did") or ""): a for a in oracle_agents}
    graph = Graph()
    graph.bind("xb", XB)
    graph.bind("xbi", XBI)
    errors: list[str] = []
    counter = 0

    tenants = config.get("tenants")
    if not isinstance(tenants, dict) or not tenants:
        return graph, ["config.tenants must be a non-empty object"]

    for tenant_id, tenant_cfg in tenants.items():
        entries = (tenant_cfg or {}).get("agents")
        if not isinstance(entries, list):
            errors.append(f"tenant {tenant_id!r}: agents must be a list")
            continue
        tenant_node = XBI[f"tenant/{tenant_id}"]
        graph.add((tenant_node, RDF.type, XB.Tenant))
        for entry in entries:
            if not isinstance(entry, dict):
                errors.append(f"tenant {tenant_id!r}: agent entry must be an object: {entry!r}")
                continue
            did = str(entry.get("did") or "")
            handle = str(entry.get("handle") or "")
            oracle = by_did.get(did) if did else by_handle.get(handle)
            if oracle is None and not did:
                errors.append(
                    f"tenant {tenant_id!r}: agent handle {handle!r} "
                    "is not in the Oracle directory and carries no DID; refusing to project it"
                )
                continue
            # An explicit DID is a local assertion of identity: the agent is
            # controlled even when the Oracle has never seen it (unregistered).
            oracle = oracle or {}
            did = str(oracle.get("id") or oracle.get("did") or did)
            agent_node = URIRef(did)
            tail = hashlib.sha256(did.encode("utf-8")).hexdigest()[:16]
            identity_node = XBI[f"identity/{tail}"]

            # v0.8: the Agent *is* its Subject -- no separate subject node.
            # The Identity credential links back to the agent itself.
            graph.add((agent_node, RDF.type, XB.Agent))
            graph.add((agent_node, RDF.type, XB.Subject))
            graph.add((identity_node, RDF.type, XB.Identity))
            graph.add((identity_node, XB.hasSubject, agent_node))
            graph.add((identity_node, XB.identityDid, Literal(did, datatype=XSD.string)))
            graph.add((
                identity_node,
                XB.didClass,
                XB.DidClassSubject if did.startswith("did:integrity:agent:") else XB.DidClassKey,
            ))
            graph.add((agent_node, XB.didClass, XB.DidClassSubject if did.startswith("did:integrity:agent:") else XB.DidClassKey))
            graph.add((agent_node, XB.hasIdentity, identity_node))
            graph.add((agent_node, XB.activeIdentity, identity_node))
            graph.add((agent_node, XB.currentDid, Literal(did, datatype=XSD.string)))
            display = entry.get("display_name") or oracle.get("name") or oracle.get("handle") or handle
            if display:
                graph.add((agent_node, XB.displayName, Literal(str(display))))
            resolved_handle = handle or str(oracle.get("handle") or "")
            if resolved_handle:
                graph.add((agent_node, XB.handle, Literal(resolved_handle)))
            try:
                scope = _scope_uri(entry.get("deployment_scope"))
            except ValueError as exc:
                errors.append(f"tenant {tenant_id!r} agent {did}: {exc}")
                continue
            host = entry.get("runs_on") or entry.get("host")
            if host:
                host_node = XBI[f"host/{str(host).strip().replace(' ', '-').lower()}"]
                instance_node = XBI[f"instance/{tail}"]
                graph.add((host_node, RDF.type, XB.Host))
                graph.add((host_node, XB.hostName, Literal(str(host))))
                graph.add((instance_node, RDF.type, XB.AgentInstance))
                graph.add((instance_node, XB.instanceOf, agent_node))
                graph.add((instance_node, XB.runsOn, host_node))
                graph.add((instance_node, XB.deploymentScope, scope))
            else:
                # No running instance is known; deploymentScope is also allowed
                # on the durable agent.
                graph.add((agent_node, XB.deploymentScope, scope))

            membership = XBI[f"membership/{surface}/{counter}-{tail}"]
            counter += 1
            graph.add((membership, RDF.type, XB.FleetMembership))
            graph.add((membership, XB.memberAgent, agent_node))
            graph.add((membership, XB.memberOf, tenant_node))
            # Canonical RegistrationState* individuals (v0.8); legacy bare
            # labels (Registered/PendingVerification/Expired) still accepted.
            state = {
                "registered": XB.RegistrationStateRegistered,
                "registrationstateregistered": XB.RegistrationStateRegistered,
                "pendingverification": XB.RegistrationStatePendingVerification,
                "registrationstatependingverification": XB.RegistrationStatePendingVerification,
                "expired": XB.RegistrationStateExpired,
                "registrationstateexpired": XB.RegistrationStateExpired,
            }.get(
                str(entry.get("registration_state") or "registered").lower().replace("_", "").replace(" ", ""),
                XB.RegistrationStateRegistered,
            )
            graph.add((membership, XB.registrationState, state))
            graph.add((membership, XB.observedOn, Literal(surface)))
            # v0.5: a roster row without an evidence source is indistinguishable
            # from a hardcoded constant. Callers state their source; the Oracle
            # directory remains the default for the original ops path.
            graph.add((membership, XB.assertedBy, Literal(str(entry.get("asserted_by") or "oracle-directory"))))
            created = oracle.get("created_at")
            if created:
                graph.add((membership, XB.enrolledAt, Literal(str(created), datatype=XSD.dateTime)))

            binding = oracle_erc8004.get(did) or entry.get("erc8004")
            if isinstance(binding, dict):
                registry = str(
                    binding.get("registry")
                    or binding.get("identity_registry_address")
                    or ""
                ).strip()
                chain_id = binding.get("chain_id")
                token_id = binding.get("token_id")
                if token_id is None:
                    token_id = binding.get("agent_token_id")
                if registry and chain_id is not None and token_id is not None:
                    b_seed = f"{registry.lower()}:{chain_id}:{token_id}:{did}"
                    b_node = XBI[f"erc8004/{hashlib.sha256(b_seed.encode('utf-8')).hexdigest()[:16]}"]
                    raw_state = str(binding.get("binding_state") or binding.get("binding_status") or "").strip().lower()
                    state_ind = {
                        "verified": XB.BindingVerified,
                        "bindingverified": XB.BindingVerified,
                        "pending": XB.BindingPending,
                        "stale": XB.BindingPending,
                        "bindingpending": XB.BindingPending,
                        "revoked": XB.BindingRevoked,
                        "transfer_conflict": XB.BindingRevoked,
                        "bindingrevoked": XB.BindingRevoked,
                    }.get(raw_state, XB.BindingPending)
                    graph.add((b_node, RDF.type, XB.Erc8004Identity))
                    graph.add((b_node, XB.hasSubject, agent_node))
                    graph.add((b_node, XB.erc8004Registry, Literal(registry, datatype=XSD.string)))
                    graph.add((b_node, XB.chainId, Literal(int(chain_id), datatype=XSD.nonNegativeInteger)))
                    graph.add((b_node, XB.erc8004TokenId, Literal(int(token_id), datatype=XSD.nonNegativeInteger)))
                    graph.add((state_ind, RDF.type, XB.BindingState))
                    graph.add((b_node, XB.bindingState, state_ind))
                    if binding.get("verified_at"):
                        graph.add((b_node, XB.verifiedAt, Literal(str(binding["verified_at"]), datatype=XSD.dateTime)))
                    nft_owner = binding.get("nft_owner") or binding.get("nft_owner_address")
                    if nft_owner:
                        graph.add((b_node, XB.nftOwner, Literal(str(nft_owner), datatype=XSD.string)))
                    wallet = binding.get("agent_wallet") or binding.get("agent_wallet_address")
                    if wallet:
                        graph.add((b_node, XB.agentWallet, Literal(str(wallet), datatype=XSD.string)))
                    reg_uri = binding.get("registration_uri")
                    if reg_uri:
                        graph.add((b_node, XB.registrationUri, Literal(str(reg_uri), datatype=XSD.string)))
                    reg_sha = binding.get("registration_sha256")
                    if reg_sha:
                        graph.add((b_node, XB.registrationSha256, Literal(str(reg_sha), datatype=XSD.string)))
    return graph, errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--oracle-url", help="Base URL of the Integrity Oracle (optional when DIDs come from --control-plane/--config)")
    parser.add_argument("--config", help="Tenant->agents JSON config (explicit deployment assertions)")
    parser.add_argument("--control-plane", help="Path to the local control plane (~/.integrity/agents.json)")
    parser.add_argument("--tenant", action="append", default=[], help="Tenant id for control-plane agents (repeatable; defaults to $SHIELD_TENANT_ID)")
    parser.add_argument("--host", default=os.environ.get("SHIELD_HOST_NAME") or platform.node(), help="Host name for dedicated local agents")
    parser.add_argument("--out", required=True, help="Destination .ttl path")
    parser.add_argument("--surface", default="shield", help="xb:observedOn value (default: shield)")
    args = parser.parse_args(argv)

    if not (args.oracle_url or args.config or args.control_plane):
        parser.error("one of --oracle-url, --config or --control-plane is required")

    oracle_agents: list[dict[str, Any]] = []
    if args.oracle_url:
        req = urllib.request.Request(
            f"{args.oracle_url.rstrip('/')}/v1/agents", headers={"Accept": "application/json"}
        )
        with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310 - operator-supplied oracle URL
            payload = json.loads(resp.read().decode("utf-8"))
        oracle_agents = payload if isinstance(payload, list) else payload.get("agents", [])

    config: dict[str, Any] = {"tenants": {}}
    if args.control_plane:
        tenants = args.tenant or ([os.environ["SHIELD_TENANT_ID"]] if os.environ.get("SHIELD_TENANT_ID") else [])
        if not tenants:
            parser.error("--tenant (or SHIELD_TENANT_ID) is required with --control-plane")
        entries = load_control_plane(args.control_plane)
        config = control_plane_config(entries, tenants, host=args.host)
    if args.config:
        explicit = json.loads(Path(args.config).read_text(encoding="utf-8"))
        config = merge_configs(config, explicit)

    oracle_erc8004: dict[str, dict[str, Any]] = {}
    if args.oracle_url:
        base = args.oracle_url.rstrip("/")
        dids_to_lookup: set[str] = set()
        for tcfg in (config.get("tenants") or {}).values():
            for ent in (tcfg or {}).get("agents") or []:
                if isinstance(ent, dict) and ent.get("did"):
                    dids_to_lookup.add(str(ent["did"]))
        for did in sorted(dids_to_lookup):
            try:
                ereq = urllib.request.Request(
                    f"{base}/v1/agent/{urllib.parse.quote(did, safe='')}/erc8004",
                    headers={"Accept": "application/json"},
                )
                with urllib.request.urlopen(ereq, timeout=15) as eresp:  # noqa: S310
                    epayload = json.loads(eresp.read().decode("utf-8"))
                if isinstance(epayload, dict) and epayload.get("agent_token_id") is not None:
                    oracle_erc8004[did] = epayload
            except Exception as exc:
                print(f"note: ERC-8004 lookup skipped for {did}: {exc}")

    graph, errors = build_snapshot_graph(
        oracle_agents, config, surface=args.surface, oracle_erc8004=oracle_erc8004
    )
    if errors:
        for error in errors:
            print(f"error: {error}")
        return 1

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(graph.serialize(format="turtle"), encoding="utf-8")
    print(f"wrote {out} ({len(graph)} triples) at {datetime.now(timezone.utc).isoformat()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
