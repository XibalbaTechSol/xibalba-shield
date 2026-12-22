"""Account-scoped fleet projection behind ``GET /api/shield/agents``.

One canonical answer to "which agents are associated with my account?" for
every UI (cloud console, device app, Integrity Console), instead of each
surface fetching the public Oracle directory and filtering -- or not -- in
the browser.

Authority sources, in order:

1. **Tenant enrollment** -- this store's ``devices`` + active
   ``device_agent_bindings`` for the session tenant. This is the live,
   per-device binding: a dedicated local enforcer (``shield.local.pc`` here,
   ``shield.local.rachel`` on Nurse Rachel's endpoint once that device
   enrolls with a keypair minted on it) appears exactly when a device under
   the tenant is bound to its DID. Nothing bound, nothing shown.
2. **Ontology fleet snapshot** -- an ``xb:FleetMembership`` TTL snapshot
   (``SHIELD_FLEET_SNAPSHOT_FILE``, or the BCC gate's
   ``BCC_ONTOLOGY_GRANTS_FILE``) produced from the fleet/Oracle projection by
   ops, per the shared ontology (xibalba-ontology v0.3+, v0.7 today). Memberships
   for the tenant contribute software agents that have no Shield device
   enrollment (operators, ``shield.cloud``). A shared agent holds one membership
   per tenant it serves, so it appears in each served tenant's fleet.

The snapshot is read leniently across ontology versions (v0.5 ``xb:did``,
v0.6/v0.7 subject + active credential), then the projected membership graph is
validated against the shared v0.7 SHACL shapes when ``xibalba-ontology`` is
installed. Validation is reported in ``sources.ontology_snapshot.validation``;
it never silently drops a parsed membership.

Enrichment (handle, controller wallet, Oracle registration) is looked up by
DID only for agents already associated above. The Oracle's full agent list
is never returned: an agent the Oracle lists but no source associates with
this tenant is not this account's agent to display. Unknowns stay ``None``;
no status, tier, or liveness is invented.
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

from .store import ShieldStore

XB_NS = "https://ontology.xibalba.solutions/ns#"
SNAPSHOT_ENV_VARS = ("SHIELD_FLEET_SNAPSHOT_FILE", "BCC_ONTOLOGY_GRANTS_FILE")
#: Shapes the projected fleet/registration graph is checked against.
VALIDATED_SHAPES = ("fleet-projection", "agent-registration")


def snapshot_path() -> str | None:
    for name in SNAPSHOT_ENV_VARS:
        value = os.environ.get(name)
        if value:
            return value
    return None


def _tail(value: Any) -> str:
    text = str(value or "")
    return text.rsplit("#", 1)[-1].rsplit("/", 1)[-1]


def _did_class_for(did: str) -> str:
    """v0.7 DID trust model: durable subject vs legacy key pointer.

    ``did:integrity:agent:<26 base32>`` is a subject that survives key
    rotation; ``did:integrity:<64 hex>`` is a key pointer and is never promoted.
    The patterns come from the shared ontology when it is installed, with the
    historical prefix test as the fallback for deployments without it.
    """
    text = str(did or "")
    try:
        from xibalba_ontology.namespaces import LEGACY_KEY_DID_PATTERN, SUBJECT_DID_PATTERN

        if re.match(SUBJECT_DID_PATTERN, text):
            return "SubjectId"
        if re.match(LEGACY_KEY_DID_PATTERN, text):
            return "LegacyKeyId"
    except ImportError:
        pass
    return "SubjectId" if text.startswith("did:integrity:agent:") else "LegacyKeyId"


def load_snapshot_memberships(
    path: str | None, *, validate: bool | None = None
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Parse every ``xb:FleetMembership`` in a TTL snapshot.

    Returns ``(memberships, status)``. An unconfigured snapshot is a reported
    state, not an error: enrollment alone still defines the fleet. A
    configured-but-unparseable snapshot is reported as unavailable so the
    response can say so instead of silently narrowing the fleet.

    ``validate`` runs the projected graph through the shared v0.7 SHACL shapes.
    It defaults to ``SHIELD_FLEET_VALIDATE=1`` because importing pyshacl is
    expensive on a cold process; the request path leaves it off unless a
    deployment opts in.
    """
    if validate is None:
        validate = os.environ.get("SHIELD_FLEET_VALIDATE") == "1"
    if not path:
        return [], {"configured": False, "available": False, "membership_count": 0, "skipped_no_did": 0}
    status: dict[str, Any] = {"configured": True, "available": False, "path": path, "membership_count": 0, "skipped_no_did": 0}
    try:
        from rdflib import Graph
    except ImportError as exc:
        status["error"] = f"rdflib unavailable ({type(exc).__name__})"
        return [], status
    try:
        graph = Graph()
        graph.parse(Path(path))
    except Exception as exc:  # a broken snapshot narrows nothing silently
        status["error"] = f"snapshot does not parse: {type(exc).__name__}: {exc}"
        return [], status

    def term(local: str):  # local helper so the namespace string stays in one place
        from rdflib import URIRef

        return URIRef(f"{XB_NS}{local}")

    memberships: list[dict[str, Any]] = []
    skipped = 0
    for membership in graph.subjects(term("memberAgent"), None):
        agent_ref = graph.value(membership, term("memberAgent"))
        tenant_ref = graph.value(membership, term("memberOf"))
        if agent_ref is None or tenant_ref is None:
            continue
        # v0.6/v0.7: the DID belongs to the active credential; currentDid
        # mirrors it. v0.5 snapshots put xb:did directly on the agent, so every
        # form is read, and a v0.7 subject DID is accepted exactly like a
        # legacy key DID.
        identity_ref = graph.value(agent_ref, term("activeIdentity"))
        did = (
            graph.value(agent_ref, term("currentDid"))
            or graph.value(agent_ref, term("did"))
            or (graph.value(identity_ref, term("identityDid")) if identity_ref is not None else None)
        )
        did_text = str(did) if did else (str(agent_ref) if str(agent_ref).startswith("did:") else None)
        if not did_text:
            skipped += 1
            continue
        state_ref = graph.value(membership, term("registrationState"))
        # v0.6: runsOn/deploymentScope live on AgentInstance, not on the durable agent.
        scope_ref = graph.value(agent_ref, term("deploymentScope"))
        host_refs = []
        for instance in graph.subjects(term("instanceOf"), agent_ref):
            host_refs.extend(graph.objects(instance, term("runsOn")))
            instance_scope = graph.value(instance, term("deploymentScope"))
            if instance_scope and not scope_ref:
                scope_ref = instance_scope
        host_refs.extend(graph.objects(agent_ref, term("runsOn")))  # v0.5 compatibility
        host_refs = list(dict.fromkeys(host_refs))
        host_ref = host_refs[0] if host_refs else None
        host_bindings = [
            {"host": str(ref), "host_name": (str(graph.value(ref, term("hostName")) or "") or None)}
            for ref in host_refs
        ]
        did_class_ref = (
            graph.value(identity_ref, term("didClass")) if identity_ref is not None else None
        ) or graph.value(agent_ref, term("didClass"))
        asserted_by = graph.value(membership, term("assertedBy"))
        observed_on = graph.value(membership, term("observedOn"))
        liveness_ref = graph.value(membership, term("livenessState"))
        handle_ref = graph.value(agent_ref, term("handle"))
        memberships.append(
            {
                "agent_id": did_text,
                "tenant_ref": str(tenant_ref),
                "display_name": (str(graph.value(agent_ref, term("displayName")) or "") or None),
                "handle": str(handle_ref) if handle_ref else None,
                "registration_state": _tail(state_ref) if state_ref else None,
                "enrolled_at": (str(graph.value(membership, term("enrolledAt")) or "") or None),
                "last_seen_at": (str(graph.value(membership, term("lastSeenAt")) or "") or None),
                "host": (str(host_ref) if host_ref else None),
                "host_name": (str(graph.value(host_ref, term("hostName")) or "") or None) if host_ref else None,
                # Every declared host, so a DID claiming two of them is detectable
                # instead of silently collapsed by graph.value().
                "host_bindings": host_bindings,
                "deployment_scope": _tail(scope_ref) if scope_ref else None,
                "did_class": _tail(did_class_ref) if did_class_ref else _did_class_for(did_text),
                "asserted_by": str(asserted_by) if asserted_by else None,
                "observed_on": str(observed_on) if observed_on else None,
                "liveness_state": _tail(liveness_ref) if liveness_ref else None,
            }
        )
    status.update({"available": True, "membership_count": len(memberships), "skipped_no_did": skipped})
    if validate:
        status["validation"] = validate_membership_graph(memberships)
    return memberships, status


def project_membership_graph(memberships: list[dict[str, Any]]) -> Any:
    """Project parsed memberships onto the shared v0.7 fleet graph.

    Uses ``xibalba_ontology.adapters.membership_to_graph`` so the graph the
    shapes judge is the ontology's own projection, not a second hand-written
    interpretation of the same fields. Memberships are grouped by the tenant
    tail and the observed surface, matching how ``_tenant_matches`` scopes a
    snapshot to the signed-in account.

    Raises ``ImportError`` when ``xibalba-ontology`` is unavailable.
    """
    from rdflib import Graph
    from rdflib.namespace import RDF
    from xibalba_ontology.adapters import membership_to_graph, tenant_uri
    from xibalba_ontology.namespaces import XB

    graph = Graph()
    grouped: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for membership in memberships:
        tenant = _tail(membership.get("tenant_ref")) or str(membership.get("tenant_ref") or "")
        surface = str(membership.get("observed_on") or "shield")
        grouped.setdefault((tenant, surface), []).append(membership)

    for (tenant, surface), items in sorted(grouped.items()):
        agents = []
        for item in items:
            scope = item.get("deployment_scope")
            agents.append(
                {
                    "did": item["agent_id"],
                    "display_name": item.get("display_name") or item.get("handle") or item["agent_id"],
                    "registration_state": item.get("registration_state"),
                    "enrolled_at": item.get("enrolled_at"),
                    "last_seen_at": item.get("last_seen_at"),
                    "runs_on": item.get("host_name") or item.get("host"),
                    # The adapter rejects an unreviewed scope; the raw snapshot is
                    # still reported, so only a known scope is projected here.
                    "deployment_scope": scope if scope in ("DedicatedLocal", "SharedCloud") else None,
                }
            )
        part = membership_to_graph(
            agents,
            tenant=tenant,
            surface=surface,
            asserted_by=items[0].get("asserted_by"),
        )
        for triple in part:
            graph.add(triple)
        # memberOf's rdfs:range already entails this under validation's RDFS
        # inference; stating it keeps the projected graph meaningful on its own.
        graph.add((tenant_uri(tenant), RDF.type, XB.Tenant))
    return graph


def validate_membership_graph(memberships: list[dict[str, Any]]) -> dict[str, Any]:
    """Validate the projected membership/registration graph against v0.7 shapes.

    Returns a JSON-able report. When ``xibalba-ontology`` (or its ``[shacl]``
    extra) is unavailable the report says so and callers keep the parsed
    fleet: validation gates what we assert, it never drops evidence.
    """
    try:
        from xibalba_ontology.namespaces import ONTOLOGY_VERSION
        from xibalba_ontology.shapes import validate as validate_shape

        graph = project_membership_graph(memberships)
    except ImportError as exc:
        return {
            "checked": False,
            "reason": f"xibalba-ontology unavailable ({type(exc).__name__}: {exc})",
        }

    report: dict[str, Any] = {
        "checked": True,
        "ontology_version": ONTOLOGY_VERSION,
        "conforms": True,
        "shapes": {},
    }
    for shape in VALIDATED_SHAPES:
        try:
            # The projected graph states its own types (Agent, Tenant, Host),
            # so RDFS closure over the whole ontology buys nothing here.
            result = validate_shape(graph, shape, inference="none")
        except ImportError as exc:  # the [shacl] extra is not installed
            report["checked"] = False
            report["reason"] = f"SHACL validation unavailable ({exc})"
            report["shapes"][shape] = {"conforms": None}
            continue
        except Exception as exc:  # a broken shape must not break the fleet
            report["shapes"][shape] = {
                "conforms": None,
                "error": f"{type(exc).__name__}: {exc}",
            }
            report["conforms"] = False
            continue
        report["shapes"][shape] = {
            "conforms": result.conforms,
            "violations": result.reasons(),
        }
        if not result.conforms:
            report["conforms"] = False
    return report


def _tenant_matches(tenant_ref: str, tenant_id: str) -> bool:
    return tenant_ref == tenant_id or _tail(tenant_ref) == tenant_id


def _host_keys(membership: dict[str, Any]) -> set[str]:
    """Canonical host identities for one membership.

    A host is the same node whether it is named by IRI or by its ``hostName``:
    mixing the two in one set made every agent with an instance look like an
    identity conflict (host/xibalba-workstation vs "xibalba-workstation").
    Prefer the IRI, fall back to the label only when no IRI is known.
    """
    keys: set[str] = set()
    if membership.get("host"):
        keys.add(str(membership["host"]))
    elif membership.get("host_name"):
        keys.add(str(membership["host_name"]))
    for binding in membership.get("host_bindings") or []:
        if binding.get("host"):
            keys.add(str(binding["host"]))
        elif binding.get("host_name"):
            keys.add(str(binding["host_name"]))
    return keys


# v0.5 display classifications. They are derived from producer labels only, grant
# no authority (the ontology says so explicitly), and stay None when unmatched.
_HARNESS_BY_LABEL: tuple[tuple[str, str], ...] = (
    ("antigravity", "AntigravityHarness"),
    ("claude", "ClaudeCodeHarness"),
    ("codex", "CodexHarness"),
    ("hermes", "HermesHarness"),
    ("shield", "DaemonHarness"),
)


def _harness_for_label(label: Any, device_role: Any = "") -> str | None:
    text = f"{label or ''} {device_role or ''}".lower().strip()
    if not text:
        return None
    # A domain harness is more specific than the generic runtime label.
    if "nurse" in text or "rachel" in text:
        return "CustomHarness"
    for fragment, harness in _HARNESS_BY_LABEL:
        if fragment in text:
            return harness
    return "CustomHarness"


def _instance_label(*, handle: Any, agent_id: str, deployment_scope: str, locations: list[str]) -> str:
    """Human-readable instance identity: the handle alone is a product name, not an
    identity. Two ``shield.local`` installs must never render as one agent."""
    base = str(handle or agent_id)
    if deployment_scope == "SharedCloud":
        return f"{base}@shared-cloud"
    if locations:
        return f"{base}@{locations[0]}"
    return base


def _agent_role_for(*, handle: Any, device_role: Any = "") -> str | None:
    handle_text = str(handle or "").lower()
    role_text = str(device_role or "").lower()
    if handle_text.startswith("shield.local") or "endpoint" in role_text:
        return "EndpointEnforcerRole"
    if handle_text.startswith("shield.cloud") or "cloud" in role_text:
        return "CloudReasonerRole"
    if "hermes" in handle_text:
        return "DomainAgentRole"
    if "quant" in handle_text:
        return "QuantAgentRole"
    if "orchestrat" in handle_text or "controller" in handle_text:
        return "OrchestratorRole"
    if any(word in handle_text for word in ("engineer", "developer", "coding")):
        return "EngineeringHarnessRole"
    return None


def _enrolled_agents(store: ShieldStore, tenant_id: str) -> dict[str, dict[str, Any]]:
    """Agents bound to this tenant's enrolled (non-synthetic) devices."""
    agents: dict[str, dict[str, Any]] = {}
    for device in store.list_devices(tenant_id=tenant_id):
        if device.get("synthetic"):
            continue
        device_id = str(device.get("device_id") or "")
        bindings = store.list_device_agent_bindings(tenant_id=tenant_id, device_id=device_id)
        bound_ids = {
            str(b["agent_id"]) for b in bindings if not b.get("unbound_at") and b.get("agent_id")
        }
        canonical = device.get("integrity_agent_id")
        if canonical and not bindings:
            # Legacy enrollments carry only devices.integrity_agent_id. Once
            # binding rows exist they are authoritative: an all-detached
            # history must not resurrect the agent via the stale pointer.
            bound_ids.add(str(canonical))
        for agent_id in sorted(bound_ids):
            entry = agents.setdefault(agent_id, {"devices": [], "sources": []})
            entry["devices"].append(
                {
                    "device_id": device_id,
                    "device_role": device.get("device_role"),
                    "agent_label": device.get("agent_label"),
                    "registration_status": device.get("registration_status"),
                    "memory_scope": device.get("memory_scope"),
                    "last_seen_at": device.get("last_seen_at"),
                }
            )
            if "enrolled_device" not in entry["sources"]:
                entry["sources"].append("enrolled_device")
            if device.get("registration_status") == "registered":
                entry["registration_status"] = "registered"
            elif not entry.get("registration_status"):
                entry["registration_status"] = device.get("registration_status")
            entry["memory_scope"] = device.get("memory_scope")
    return agents


def associated_agent_ids(
    store: ShieldStore, tenant_id: str, memberships: list[dict[str, Any]]
) -> list[str]:
    ids = set(_enrolled_agents(store, tenant_id))
    ids |= {m["agent_id"] for m in memberships if _tenant_matches(m["tenant_ref"], tenant_id)}
    return sorted(ids)


def build_fleet_projection(
    store: ShieldStore,
    *,
    tenant_id: str,
    identities: dict[str, dict[str, Any]] | None = None,
    memberships: list[dict[str, Any]] | None = None,
    snapshot_status: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Project the tenant's fleet; every field traces to a source above."""
    identities = identities or {}
    memberships = memberships or []
    agents: dict[str, dict[str, Any]] = _enrolled_agents(store, tenant_id)

    tenants_by_agent: dict[str, set[str]] = {}
    hosts_by_agent: dict[str, set[str]] = {}
    for m in memberships:
        tenants_by_agent.setdefault(m["agent_id"], set()).add(_tail(m["tenant_ref"]) or m["tenant_ref"])
        hosts_by_agent.setdefault(m["agent_id"], set()).update(_host_keys(m))

    for m in memberships:
        if not _tenant_matches(m["tenant_ref"], tenant_id):
            continue
        entry = agents.setdefault(m["agent_id"], {"devices": [], "sources": []})
        if "ontology_snapshot" not in entry["sources"]:
            entry["sources"].append("ontology_snapshot")
        entry["membership_state"] = m.get("registration_state")
        entry["snapshot_display_name"] = m.get("display_name")
        entry["snapshot_handle"] = m.get("handle")
        entry["enrolled_at"] = m.get("enrolled_at")
        if m.get("host") and not any(d.get("host") == m["host"] for d in entry["devices"]):
            entry.setdefault("hosts", []).append({"host": m["host"], "host_name": m.get("host_name")})
        for binding in m.get("host_bindings") or []:
            if binding.get("host") and not any(item.get("host") == binding["host"] for item in entry.get("hosts") or []):
                entry.setdefault("hosts", []).append({"host": binding["host"], "host_name": binding.get("host_name")})
        if m.get("deployment_scope"):
            entry["snapshot_deployment_scope"] = m["deployment_scope"]
        if m.get("last_seen_at") and not entry.get("snapshot_last_seen_at"):
            entry["snapshot_last_seen_at"] = m["last_seen_at"]
        # v0.5 fleet/control axis: carry the DID trust model and the assertion
        # evidence through the projection instead of dropping them in the parser.
        if m.get("did_class") and not entry.get("did_class"):
            entry["did_class"] = m["did_class"]
        if m.get("asserted_by") and not entry.get("asserted_by"):
            entry["asserted_by"] = m["asserted_by"]
        if m.get("liveness_state") and not entry.get("liveness_state"):
            entry["liveness_state"] = m["liveness_state"]
        if m.get("observed_on"):
            observed = entry.setdefault("observed_on", [])
            if m["observed_on"] not in observed:
                observed.append(m["observed_on"])

    projected: list[dict[str, Any]] = []
    for agent_id in sorted(agents):
        entry = agents[agent_id]
        identity = identities.get(agent_id) or {}
        devices = entry.get("devices") or []
        # Scope: declared in the snapshot wins; multi-tenant membership is a
        # shared cloud by construction; a device-bound agent is dedicated to
        # that endpoint; anything else is a plain tenant software agent.
        scope = entry.get("snapshot_deployment_scope")
        if not scope:
            scope = (
                "SharedCloud"
                if len(tenants_by_agent.get(agent_id, set())) > 1
                else ("DedicatedLocal" if devices else "TenantSoftware")
            )
        available: list[str] = [agent_id]
        for device in devices:
            discovered = store.discover_agent_ids(tenant_id=tenant_id, device_id=str(device["device_id"]))
            for found in discovered:
                found_id = str(found.get("agent_id") or "")
                if found_id and found_id not in available:
                    available.append(found_id)

        locations: list[str] = []
        for item in entry.get("hosts") or []:
            place = str(item.get("host_name") or item.get("host") or "")
            if place and place not in locations:
                locations.append(place)
        for device in devices:
            place = str(device.get("device_id") or "")
            if place and place not in locations:
                locations.append(place)

        # A shared cloud reasoner's scope is the union of the memberships it
        # holds, across tenants -- "all payloads from devices I run agents on".
        reasoning_scope = None
        if scope == "SharedCloud":
            scoped = [m for m in memberships if m.get("agent_id") == agent_id]
            reasoning_scope = {
                "tenants": sorted({_tail(m["tenant_ref"]) or m["tenant_ref"] for m in scoped}),
                "hosts": sorted(
                    {str(m.get("host_name") or m.get("host")) for m in scoped if m.get("host_name") or m.get("host")}
                ),
                "surfaces": sorted({str(m.get("observed_on")) for m in scoped if m.get("observed_on")}),
                "source": "ontology_snapshot",
                "derived": True,
            }

        projected.append(
            {
                "agent_id": agent_id,
                "did": agent_id,
                "handle": identity.get("handle") or entry.get("snapshot_handle"),
                "name": identity.get("name") or entry.get("snapshot_display_name") or entry.get("snapshot_handle") or identity.get("handle"),
                "display_name": identity.get("display_name") or entry.get("snapshot_display_name") or entry.get("snapshot_handle") or identity.get("handle") or agent_id,
                # `shield.local` alone is a product name. The instance label binds it to
                # the host/device it actually runs on; `shield.cloud` is bound to the
                # shared-cloud reasoner. `identity_conflict` is true when one DID claims
                # two hosts, which is an identity defect (runsOn is functional).
                "instance_label": _instance_label(
                    handle=identity.get("handle"), agent_id=agent_id, deployment_scope=scope, locations=locations
                ),
                "identity_conflict": len(hosts_by_agent.get(agent_id, set())) > 1,
                "reasoning_scope": reasoning_scope,
                "wallet_address": identity.get("wallet_address"),
                "controller": identity.get("wallet_address"),
                "oracle_registered": bool(identity.get("on_chain")) if identity else False,
                "seen_unregistered": bool(identity.get("seen")) if identity else False,
                "registration_status": entry.get("registration_status") or entry.get("membership_state") or "unregistered",
                "membership_state": entry.get("membership_state"),
                "deployment_scope": scope,
                "devices": devices,
                "hosts": entry.get("hosts") or [],
                "memory_scope": entry.get("memory_scope"),
                "enrolled_at": entry.get("enrolled_at"),
                "last_seen_at": entry.get("snapshot_last_seen_at"),
                "did_class": entry.get("did_class") or _did_class_for(agent_id),
                "asserted_by": entry.get("asserted_by") or ("shield-store" if devices else None),
                "observed_on": entry.get("observed_on") or [],
                "liveness_state": entry.get("liveness_state"),
                "harness": _harness_for_label(
                    next((d.get("agent_label") for d in devices if d.get("agent_label")), None),
                    next((d.get("device_role") for d in devices if d.get("device_role")), ""),
                ),
                "agent_role": _agent_role_for(
                    handle=identity.get("handle"),
                    device_role=next((d.get("device_role") for d in devices if d.get("device_role")), ""),
                ),
                "available_agents": available,
                "source": entry["sources"][0] if entry["sources"] else "enrolled_device",
                "sources": entry["sources"],
                "synthetic": False,
            }
        )

    return {
        "tenant_id": tenant_id,
        "agents": projected,
        "sources": {
            "enrollment": "shield_store.devices+device_agent_bindings",
            "ontology_snapshot": snapshot_status
            or {"configured": False, "available": False, "membership_count": 0, "skipped_no_did": 0},
            "oracle_lookup": "by_did_only",
        },
    }
