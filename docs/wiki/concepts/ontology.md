---
title: Ontology
acronyms: [XB, SHACL, DID, BCC, OTel]
created: 2026-12-28
updated: 2026-12-28
type: concept
tags: [infrastructure, compliance]
confidence: high
source_files:
  - pyproject.toml
  - shield/immunity/ontology.py
  - shield/build_fleet_snapshot.py
  - shield/backend/fleet_projection.py
---

# Ontology

The **ontology** is the shared, versioned vocabulary (`xb:` terms, SHACL
shapes, SPARQL preconditions, JSON-LD context, and payload adapters) owned
by the [`xibalba-ontology`](https://github.com/XibalbaTechSol/xibalba-ontology)
package and consumed here as the git dependency `xibalba-ontology[shacl]`
(see `pyproject.toml`). It gives the same agent, membership, memory, span,
and evidence record the same meaning on every Integrity Protocol surface,
so Shield's enforcement, fleet views, and signed evidence stay legible to
the SDK, BCC middleware, oracle, Cortex, Console, and pca-os.

The design maxim is: **probabilistic reasoning on the inside, formal
constraints on the outside.** What crosses a trust boundary must conform
to a shape, be true in the graph, and carry its lineage.

## Table of contents

- [Why Shield has an ontology boundary](#why-shield-has-an-ontology-boundary)
- [Module layout](#module-layout)
- [Core identity model (fleet view)](#core-identity-model-fleet-view)
- [Immunity vocabulary](#immunity-vocabulary)
- [The guardrail stack, as Shield meets it](#the-guardrail-stack-as-shield-meets-it)
- [Versioning and pinning](#versioning-and-pinning)

## Why Shield has an ontology boundary

Shield sits on three ontology seams:

- **Immunity mesh** — signed behavior antibodies, corroboration, and
  expiring bundles are projected onto shared terms; see
  [Immunity Mesh](immunity-mesh.md) and
  [Mesh Privacy and Sharing](mesh-privacy-and-sharing.md).
- **Fleet roster** — `python -m shield.build_fleet_snapshot
  --control-plane ~/.integrity/agents.json --tenant <tenant> --out fleet.ttl`
  emits the deployment-assertion snapshot (`fleet.ttl`) that
  `/api/shield/agents` serves and the BCC ontology gate reads in the same
  TTL shape; `shield/backend/fleet_projection.py` projects it for the
  [Backend Control Plane](backend-control-plane.md).
- **Evidence export** — signed commitments and receipts leave the device
  in ontology-described shapes; see [Integrity Exporter](integrity-exporter.md).

## Module layout

`load_graph()` merges every module in `xibalba_ontology/ontology/`.
Shield loads the whole graph; the modules it touches most are:

| Module | Contents |
|---|---|
| `integrity-core.ttl` | actors, spans/receipts, fleet membership, placement, the action gate |
| `scope.ttl` | subject / identity / principal / instance split, accounts, DID classes, ERC-8004 passports |
| `memory.ttl` | memory sources vs records, the five axes (epistemic, lifecycle, visibility, bitemporal) |
| `immunity.ttl` | Shield mesh: content-free behavior descriptors, antibodies, bundles |
| `compliance.ttl` | frameworks, controls, reason-code mappings, findings (evidence-export Phase B) |
| `clinical.ttl` / `trading.ttl` / `telemetry.ttl` / `imports.ttl` | FHIR-aligned records; quant orders under the action gate; session/OTel spans; external-vocabulary manifest |

## Core identity model (fleet view)

Five different questions, five different nodes:

- **Who is the durable actor?** `xb:Subject`. An `xb:Agent` *is* a subject;
  never mint a separate subject node for an agent.
- **What proves it right now?** `xb:Identity` — a credential
  (`xb:identityDid`, functional) linked by `xb:hasSubject` and activated by
  `xb:activeIdentity`. DID classes: `xb:DidClassSubject` (durable
  `did:integrity:agent:<26 base32>`) and `xb:DidClassKey` (legacy
  key-derived); the class is never silently promoted.
- **Where does it serve?** `xb:FleetMembership` → `xb:Tenant`, with
  `xb:RegistrationStateRegistered` / `PendingVerification` / `Expired`.
  This reified relation is the *only* agent↔tenant edge.
- **Under whose authority?** `xb:Principal` via `xb:controlledBy` and
  delegation via `xb:AuthorityGrant` — independent facts from membership.
- **What is running?** `xb:AgentInstance` on one `xb:Host`. Placement is a
  fact about the instance, never the identity.

Agents prove themselves with `xb:currentDid` mirrored on the agent node;
tenancy is never asserted as a direct agent→tenant edge.

## Immunity vocabulary

`shield/immunity/ontology.py` is the projection boundary between mesh
records and the shared graph. Two hard rules, enforced by the module's
`TERMS` allowlist (`xb:` terms Shield may emit; new terms require a change
in `xibalba-ontology` first):

- Shield must not mint new `xb:` terms. Mesh-specific vocabulary
  (`behavior_class`, capability classes, bundle rules) stays Shield-internal
  until the ontology owner extends the shared model.
- The mesh-side record never asserts a DID for a pseudonymous reporter;
  the DID binding stays endpoint-side.

Antibodies project as episodic memories on the five axes; bundles are
signed, expiring rule sets over content-free behavior descriptors — raw
event content cannot even be expressed in the closed shapes.

## The guardrail stack, as Shield meets it

Four layers, one fail-closed decision envelope (`guard()`):

| Layer | Question | Mechanism |
|---|---|---|
| Shape | Is it well-formed? | SHACL (`shapes/*.shacl.ttl`, 26 shapes) |
| Truth | Is it true in this graph? | SPARQL ASK preconditions (10, in `queries/*.rq`) |
| Policy | What rule applies? | ODRL + signed BCC packs |
| Lineage | Who did it, from what, when? | PROV-O triples on spans/receipts/memory |

Shield's local hooks and export paths meet the same stack from the
endpoint side — see [Guardrail Hooks](guardrail-hooks.md) for the six
semantic hook points and [Event Router](event-router.md) for where the
export paths branch. Evidence is not telemetry: signed `xb:ExecutionSpan`
is disjoint from `xb:OtelSpan`; `xb:correlatesWith` links them without
equating them.

## Versioning and pinning

Releases are Git tags on `XibalbaTechSol/xibalba-ontology` (current release
**v0.8.0**, 2026-12-28); consumers pin the **tag** (`rev = "v0.8.0"` in
`[tool.uv.sources]`), never a raw SHA of an unmerged branch. v0.8.0 was a
breaking cleanup: deprecated aliases (`xb:did`, `xb:withinTenant`,
`xb:controls`, the `xb:Operator` class, bare state names,
`xb:MemoryDocument`, …) were removed in favour of the canonical terms
above. Deprecations must name the release that removes them.

`https://ontology.xibalba.solutions/` (the namespace host) [PLANNED] is
specified in the package repo (`docs/ontology/NAMESPACE.md`) but currently
has no DNS record, so the IRIs are identifiers, not dereferenceable URLs;
distribution is the tagged package and `load_graph()` never fetches
`owl:imports` IRIs at runtime.
