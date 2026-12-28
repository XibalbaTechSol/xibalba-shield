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
   ops, per the shared ontology (xibalba-ontology v0.3+, v0.8 today). Memberships
   for the tenant contribute software agents that have no Shield device
   enrollment (operators, ``shield.cloud``). A shared agent holds one membership
   per tenant it serves, so it appears in each served tenant's fleet.

The snapshot is read leniently across ontology versions (v0.5 ``xb:did``,
v0.6/v0.7 subject + active credential, v0.8 canonical terms), normalizing legacy
labels (``Registered``, ``SubjectId``/``LegacyKeyId``) onto the v0.8 canonical
forms, then the projected membership graph is
validated against the shared v0.8 SHACL shapes when ``xibalba-ontology`` is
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
ONTOLOGY_VERSION = "0.8.0"
SNAPSHOT_ENV_VARS = ("SHIELD_FLEET_SNAPSHOT_FILE", "BCC_ONTOLOGY_GRANTS_FILE")
#: Shapes the projected fleet/registration graph is checked against.
VALIDATED_SHAPES = ("fleet-projection", "agent-registration")

_BINDING_STATE_MAP: dict[str, str] = {
    "verified": "BindingVerified",
    "bindingverified": "BindingVerified",
    "pending": "BindingPending",
    "stale": "BindingPending",
    "bindingpending": "BindingPending",
    "revoked": "BindingRevoked",
    "transfer_conflict": "BindingRevoked",
    "transferconflict": "BindingRevoked",
    "bindingrevoked": "BindingRevoked",
}


def normalize_erc8004_credential(raw: dict[str, Any] | None, *, source: str = "oracle") -> dict[str, Any] | None:
    """Normalize an ERC-8004 passport credential from Oracle or TTL snapshot.

    Composite uniqueness key is ``(registry.lower(), chain_id, token_id)``.
    Non-verified states (pending, revoked) are preserved as evidence, never
    filtered away, and missing fields stay ``None`` rather than invented.
    """
    if not isinstance(raw, dict):
        return None
    registry = str(
        raw.get("registry")
        or raw.get("identity_registry_address")
        or raw.get("registry_address")
        or ""
    ).strip()
    chain_id_raw = raw.get("chain_id")
    token_id_raw = raw.get("token_id")
    if token_id_raw is None:
        token_id_raw = raw.get("agent_token_id")
    if not registry or chain_id_raw is None or token_id_raw is None:
        return None
    try:
        chain_id = int(chain_id_raw)
    except (TypeError, ValueError):
        return None
    token_id = str(token_id_raw).strip()
    if not token_id:
        return None
    raw_state = str(raw.get("binding_state") or raw.get("binding_status") or "").strip().lower()
    binding_state = _BINDING_STATE_MAP.get(_tail(raw_state).lower(), "BindingPending")
    return {
        "registry": registry,
        "chain_id": chain_id,
        "token_id": token_id,
        "binding_state": binding_state,
        "binding_status": str(raw.get("binding_status") or "").strip() or None,
        "verified_at": (str(raw.get("verified_at")).strip() if raw.get("verified_at") else None),
        "last_checked_at": (str(raw.get("last_checked_at")).strip() if raw.get("last_checked_at") else None),
        "nft_owner": (str(raw.get("nft_owner") or raw.get("nft_owner_address") or "").strip() or None),
        "agent_wallet": (str(raw.get("agent_wallet") or raw.get("agent_wallet_address") or "").strip() or None),
        "registration_uri": (str(raw.get("registration_uri") or "").strip() or None),
        "registration_sha256": (str(raw.get("registration_sha256") or "").strip() or None),
        "source": str(raw.get("source") or source),
    }


def merge_erc8004_credentials(*groups: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Merge ERC-8004 credentials by composite key ``(registry.lower(), chain_id, token_id)``."""
    merged: dict[tuple[str, int, str], dict[str, Any]] = {}
    for group in groups:
        for item in group or []:
            key = (item["registry"].lower(), int(item["chain_id"]), str(item["token_id"]))
            if key not in merged:
                merged[key] = dict(item)
            else:
                existing = merged[key]
                for field, value in item.items():
                    if value is not None and (existing.get(field) is None or item.get("source") == "oracle"):
                        existing[field] = value
    return sorted(merged.values(), key=lambda c: (c["chain_id"], int(c["token_id"]) if c["token_id"].isdigit() else 0, c["token_id"]))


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
    """v0.8 DID trust model: durable subject vs legacy key pointer.

    ``did:integrity:agent:<26 base32>`` is a subject that survives key
    rotation; ``did:integrity:<64 hex>`` is a key pointer and is never promoted.
    The patterns come from the shared ontology when it is installed, with the
    historical prefix test as the fallback for deployments without it.
    """
    text = str(did or "")
    try:
        from xibalba_ontology.namespaces import LEGACY_KEY_DID_PATTERN, SUBJECT_DID_PATTERN

        if re.match(SUBJECT_DID_PATTERN, text):
            return "DidClassSubject"
        if re.match(LEGACY_KEY_DID_PATTERN, text):
            return "DidClassKey"
    except ImportError:
        pass
    return "DidClassSubject" if text.startswith("did:integrity:agent:") else "DidClassKey"


_DID_CLASS_CANONICAL = {
    "subjectid": "DidClassSubject",
    "didclasssubject": "DidClassSubject",
    "legacykeyid": "DidClassKey",
    "didclasskey": "DidClassKey",
}
_REGISTRATION_STATE_CANONICAL = {
    "registered": "RegistrationStateRegistered",
    "registrationstateregistered": "RegistrationStateRegistered",
    "pendingverification": "RegistrationStatePendingVerification",
    "registrationstatependingverification": "RegistrationStatePendingVerification",
    "expired": "RegistrationStateExpired",
    "registrationstateexpired": "RegistrationStateExpired",
}


def _canonical_did_class(value: Any, did: str) -> str:
    """Map a snapshot DID-class tail (incl. pre-v0.8 labels) to the v0.8 form."""
    tail = _tail(value).strip().lower().replace("_", "").replace("-", "")
    return _DID_CLASS_CANONICAL.get(tail) or _did_class_for(did)


def _canonical_registration_state(value: Any) -> str | None:
    """Map a snapshot registration-state tail to the v0.8 canonical tail."""
    if value is None:
        return None
    tail = _tail(value).strip().lower().replace("_", "").replace("-", "").replace(" ", "")
    return _REGISTRATION_STATE_CANONICAL.get(tail) or _tail(value) or None


def _canonical_liveness_label(value: Any) -> str | None:
    """Map a Liveness* tail to the bare label the membership adapter accepts."""
    if value is None:
        return None
    tail = _tail(value).strip().lower().removeprefix("liveness")
    return tail or None


def load_snapshot_memberships(
    path: str | None, *, validate: bool | None = None
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Parse every ``xb:FleetMembership`` in a TTL snapshot.

    Returns ``(memberships, status)``. An unconfigured snapshot is a reported
    state, not an error: enrollment alone still defines the fleet. A
    configured-but-unparseable snapshot is reported as unavailable so the
    response can say so instead of silently narrowing the fleet.

    ``validate`` runs the projected graph through the shared v0.8 SHACL shapes.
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
    # Parse xb:Erc8004Identity credentials keyed by xb:hasSubject node (the
    # agent itself in v0.8; a separate subject node in legacy snapshots).
    erc8004_by_subject: dict[str, list[dict[str, Any]]] = {}
    for ident in graph.subjects(term("erc8004TokenId"), None):
        subj = graph.value(ident, term("hasSubject"))
        if subj is None:
            continue
        cred = normalize_erc8004_credential(
            {
                "registry": graph.value(ident, term("erc8004Registry")),
                "chain_id": graph.value(ident, term("chainId")),
                "token_id": graph.value(ident, term("erc8004TokenId")),
                "binding_state": _tail(graph.value(ident, term("bindingState"))) if graph.value(ident, term("bindingState")) else None,
                "verified_at": graph.value(ident, term("verifiedAt")),
                "nft_owner": graph.value(ident, term("nftOwner")),
                "agent_wallet": graph.value(ident, term("agentWallet")),
                "registration_uri": graph.value(ident, term("registrationUri")),
                "registration_sha256": graph.value(ident, term("registrationSha256")),
            },
            source="ontology_snapshot",
        )
        if cred is not None:
            erc8004_by_subject.setdefault(str(subj), []).append(cred)

    for membership in graph.subjects(term("memberAgent"), None):
        agent_ref = graph.value(membership, term("memberAgent"))
        tenant_ref = graph.value(membership, term("memberOf"))
        if agent_ref is None or tenant_ref is None:
            continue
        # v0.6/v0.7/v0.8: the DID belongs to the active credential; currentDid
        # mirrors it. v0.5 snapshots put xb:did directly on the agent, so every
        # legacy form is read, and a subject DID is accepted exactly like a
        # legacy key DID; pre-v0.8 DID-class labels are normalized onto the
        # canonical DidClass* forms below.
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
        # v0.6/v0.7: runsOn/deploymentScope live on AgentInstance, not on the durable agent.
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
        subject_ref = graph.value(agent_ref, term("hasSubject"))
        erc8004_creds = merge_erc8004_credentials(
            erc8004_by_subject.get(str(subject_ref), []) if subject_ref is not None else [],
            erc8004_by_subject.get(str(agent_ref), []),
        )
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
                "registration_state": _canonical_registration_state(state_ref),
                "enrolled_at": (str(graph.value(membership, term("enrolledAt")) or "") or None),
                "last_seen_at": (str(graph.value(membership, term("lastSeenAt")) or "") or None),
                "host": (str(host_ref) if host_ref else None),
                "host_name": (str(graph.value(host_ref, term("hostName")) or "") or None) if host_ref else None,
                # Every declared host, so a DID claiming two of them is detectable
                # instead of silently collapsed by graph.value().
                "host_bindings": host_bindings,
                "deployment_scope": _tail(scope_ref) if scope_ref else None,
                "did_class": _canonical_did_class(did_class_ref, did_text) if did_class_ref else _did_class_for(did_text),
                "asserted_by": str(asserted_by) if asserted_by else None,
                "observed_on": str(observed_on) if observed_on else None,
                "liveness_state": _tail(liveness_ref) if liveness_ref else None,
                "erc8004_identities": erc8004_creds,
            }
        )
    status.update({"available": True, "membership_count": len(memberships), "skipped_no_did": skipped})
    if validate:
        status["validation"] = validate_membership_graph(memberships)
    return memberships, status


def project_membership_graph(memberships: list[dict[str, Any]]) -> Any:
    """Project parsed memberships onto the shared v0.8 fleet graph.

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
                    # Canonicalize legacy bare labels: the adapter maps
                    # RegistrationState* tails but defaults a bare
                    # "PendingVerification" to Registered.
                    "registration_state": _canonical_registration_state(item.get("registration_state")),
                    "liveness_state": _canonical_liveness_label(item.get("liveness_state")),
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
        # Emit xb:Erc8004Identity nodes via the canonical adapter when any
        # membership carries credentials. v0.8: the credential's hasSubject is
        # the agent itself (an Agent IS its Subject), never a separate
        # subject node. The composite seed IRI is passed as ``uri`` so two
        # agents cannot collide on a shared token id within one tenant graph.
        import hashlib

        from xibalba_ontology.adapters import erc8004_to_graph

        for item in items:
            creds = item.get("erc8004_identities") or []
            if not creds:
                continue
            for cred in creds:
                ident_seed = f"{cred['registry'].lower()}:{cred['chain_id']}:{cred['token_id']}:{item['agent_id']}"
                payload = dict(cred)
                payload["uri"] = (
                    "https://ontology.xibalba.solutions/instances#erc8004/"
                    f"{hashlib.sha256(ident_seed.encode('utf-8')).hexdigest()[:16]}"
                )
                for triple in erc8004_to_graph(payload, subject=str(item["agent_id"])):
                    graph.add(triple)
    return graph


def validate_membership_graph(memberships: list[dict[str, Any]]) -> dict[str, Any]:
    """Validate the projected membership/registration graph against v0.8 shapes.

    Validated per tenant because a shared cloud agent holds one membership per
    tenant it serves; tenancy is expressed only by ``xb:FleetMembership``
    (``memberOf``), never a direct agent->tenant edge. Returns a JSON-able report.
    When ``xibalba-ontology`` (or its ``[shacl]`` extra) is unavailable the
    report says so and callers keep the parsed fleet: validation gates what we
    assert, it never drops evidence.
    """
    try:
        from xibalba_ontology.namespaces import ONTOLOGY_VERSION
        from xibalba_ontology.shapes import validate as validate_shape

        by_tenant: dict[str, list[dict[str, Any]]] = {}
        for membership in memberships:
            tenant = _tail(membership.get("tenant_ref")) or str(membership.get("tenant_ref") or "")
            by_tenant.setdefault(tenant, []).append(membership)
        graphs = [(tenant, items, project_membership_graph(items)) for tenant, items in sorted(by_tenant.items())]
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
    shapes_to_check = list(VALIDATED_SHAPES)
    if any(m.get("erc8004_identities") for m in memberships):
        shapes_to_check.append("erc8004-binding")
    for shape in shapes_to_check:
        conforms = True
        violations: list[dict[str, Any]] = []
        error: str | None = None
        unavailable: str | None = None
        for _tenant, items, graph in graphs:
            if shape == "erc8004-binding" and not any(m.get("erc8004_identities") for m in items):
                continue
            try:
                # The projected graph states its own types (Agent, Tenant, Host,
                # Subject, Erc8004Identity, BindingState), so RDFS closure buys nothing.
                result = validate_shape(graph, shape, inference="none")
            except ImportError as exc:  # the [shacl] extra is not installed
                unavailable = str(exc)
                break
            except Exception as exc:  # a broken shape must not break the fleet
                error = f"{type(exc).__name__}: {exc}"
                conforms = False
                break
            if not result.conforms:
                conforms = False
                violations.extend(result.reasons())
        if unavailable is not None:
            report["checked"] = False
            report["reason"] = f"SHACL validation unavailable ({unavailable})"
            report["shapes"][shape] = {"conforms": None}
            continue
        if error is not None:
            report["shapes"][shape] = {"conforms": None, "error": error}
            report["conforms"] = False
            continue
        report["shapes"][shape] = {
            "conforms": conforms,
            "violations": violations,
        }
        if not conforms:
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
    oracle_erc8004: dict[str, list[dict[str, Any]] | dict[str, Any] | None] | None = None,
) -> dict[str, Any]:
    """Project the tenant's fleet; every field traces to a source above."""
    identities = identities or {}
    memberships = memberships or []
    oracle_erc8004 = oracle_erc8004 or {}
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
        if m.get("erc8004_identities"):
            entry["snapshot_erc8004"] = merge_erc8004_credentials(
                entry.get("snapshot_erc8004") or [],
                m["erc8004_identities"],
            )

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

        raw_oracle_creds = oracle_erc8004.get(agent_id)
        oracle_creds_list: list[dict[str, Any]] = []
        if isinstance(raw_oracle_creds, dict):
            norm = normalize_erc8004_credential(raw_oracle_creds, source="oracle")
            if norm is not None:
                oracle_creds_list.append(norm)
        elif isinstance(raw_oracle_creds, list):
            for item in raw_oracle_creds:
                norm = normalize_erc8004_credential(item, source="oracle")
                if norm is not None:
                    oracle_creds_list.append(norm)
        erc8004_identities = merge_erc8004_credentials(
            entry.get("snapshot_erc8004") or [],
            oracle_creds_list,
        )
        primary_erc8004 = next(
            (c for c in erc8004_identities if c["binding_state"] == "BindingVerified"),
            erc8004_identities[0] if erc8004_identities else None,
        )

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
                "ontology_version": ONTOLOGY_VERSION,
                "erc8004_identities": erc8004_identities,
                "erc8004": primary_erc8004,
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
        "ontology_version": ONTOLOGY_VERSION,
        "agents": projected,
        "sources": {
            "enrollment": "shield_store.devices+device_agent_bindings",
            "ontology_snapshot": snapshot_status
            or {"configured": False, "available": False, "membership_count": 0, "skipped_no_did": 0},
            "oracle_lookup": "by_did_only",
            "oracle_erc8004": "by_did_only",
        },
    }
