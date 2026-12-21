"""Build the ontology fleet snapshot consumed by /api/shield/agents.

Ops-side generator (the snapshot is a deployment assertion, produced by ops
from the fleet/Oracle projection -- see xibalba-ontology v0.3 and
bcc_middleware's ontology gate, which reads the same TTL shape):

    python -m shield.build_fleet_snapshot \
        --oracle-url https://integrity-oracle... \
        --config fleet-tenants.json \
        --out fleet.ttl

Config declares, per Shield tenant, which agents belong to that account:

    {
      "tenants": {
        "tenant-a": {"agents": [
          {"handle": "shield.cloud.v2", "deployment_scope": "SharedCloud"},
          {"handle": "shield.local.pc", "deployment_scope": "DedicatedLocal",
           "runs_on": "xibalba-workstation"}
        ]},
        "tenant-rachel": {"agents": [
          {"handle": "shield.cloud.v2", "deployment_scope": "SharedCloud"}
        ]}
      }
    }

Every entry resolves by XNS handle or explicit DID against the Oracle's
/v1/agents directory. An unresolvable entry fails the build and writes
nothing: a snapshot that silently drops an agent would make that account's
fleet wrong in the opposite direction. A shared agent listed under two
tenants gets one membership per tenant -- that is how shield.cloud legally
appears in both accounts' fleets while each dedicated local enforcer
(shield.local.pc, and shield.local.rachel once her endpoint enrolls its own
DID) appears only under its endpoint's tenant.
"""

from __future__ import annotations

import argparse
import hashlib
import json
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


def build_snapshot_graph(
    oracle_agents: list[dict[str, Any]],
    config: dict[str, Any],
    *,
    surface: str = "shield",
) -> tuple[Graph, list[str]]:
    """Project (Oracle directory x tenant config) into FleetMembership triples.

    Returns ``(graph, errors)``; callers must not write the graph when
    errors is non-empty.
    """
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
            if oracle is None:
                errors.append(
                    f"tenant {tenant_id!r}: agent {'DID ' + did if did else 'handle ' + handle!r} "
                    "is not in the Oracle directory; refusing to project it"
                )
                continue
            did = str(oracle.get("id") or oracle.get("did") or did)
            agent_node = URIRef(did)
            tail = hashlib.sha256(did.encode("utf-8")).hexdigest()[:16]
            subject_node = XBI[f"subject/{tail}"]
            identity_node = XBI[f"identity/{tail}"]

            graph.add((agent_node, RDF.type, XB.Agent))
            graph.add((subject_node, RDF.type, XB.Subject))
            graph.add((agent_node, XB.hasSubject, subject_node))
            graph.add((identity_node, RDF.type, XB.Identity))
            graph.add((identity_node, XB.hasSubject, subject_node))
            graph.add((identity_node, XB.identityDid, Literal(did, datatype=XSD.string)))
            graph.add((
                identity_node,
                XB.didClass,
                XB.SubjectId if did.startswith("did:integrity:agent:") else XB.LegacyKeyId,
            ))
            graph.add((agent_node, XB.activeIdentity, identity_node))
            graph.add((agent_node, XB.currentDid, Literal(did, datatype=XSD.string)))
            display = entry.get("display_name") or oracle.get("name") or oracle.get("handle")
            if display:
                graph.add((agent_node, XB.displayName, Literal(str(display))))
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
            graph.add((membership, XB.registrationState, XB.Registered))
            graph.add((membership, XB.observedOn, Literal(surface)))
            # v0.5: a roster row without an evidence source is indistinguishable
            # from a hardcoded constant. This snapshot is generated from the
            # Oracle directory, so that is the assertion it may honestly make.
            graph.add((membership, XB.assertedBy, Literal("oracle-directory")))
            created = oracle.get("created_at")
            if created:
                graph.add((membership, XB.enrolledAt, Literal(str(created), datatype=XSD.dateTime)))
    return graph, errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--oracle-url", required=True, help="Base URL of the Integrity Oracle")
    parser.add_argument("--config", required=True, help="Tenant->agents JSON config (see module docstring)")
    parser.add_argument("--out", required=True, help="Destination .ttl path")
    parser.add_argument("--surface", default="shield", help="xb:observedOn value (default: shield)")
    args = parser.parse_args(argv)

    config = json.loads(Path(args.config).read_text(encoding="utf-8"))
    req = urllib.request.Request(
        f"{args.oracle_url.rstrip('/')}/v1/agents", headers={"Accept": "application/json"}
    )
    with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310 - operator-supplied oracle URL
        payload = json.loads(resp.read().decode("utf-8"))
    oracle_agents = payload if isinstance(payload, list) else payload.get("agents", [])

    graph, errors = build_snapshot_graph(oracle_agents, config, surface=args.surface)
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
