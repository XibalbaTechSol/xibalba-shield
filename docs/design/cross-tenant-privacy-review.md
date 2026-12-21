# Cross-Tenant Sharing: Privacy Review

Status: **blocked on review** -- no cross-tenant or global sharing is enabled.
Owner: the operator (Jacob). Technical prerequisite: differential privacy for
published counts.

This is the decision checklist for moving Shield Mesh beyond tenant-only sharing.
It is not an audit report and it does not grant anything: the server keeps rejecting
`global_anonymized` until every gate below has an answer and a sign-off.

## 1. What would actually be shared

Not raw telemetry -- that is forbidden at every level (`docs/design/immunity-mesh.md`
Section 6). Cross-tenant sharing would widen the audience for derived herd knowledge:

| Artifact | Today | Under review |
|---|---|---|
| Antibody descriptor | tenant-scoped | never leaves its tenant |
| Corroboration counts | tenant-scoped | possibly noised aggregates |
| Promoted bundle / rule | tenant-signed | possibly a global signed bundle |
| Reporter identity | keyed pseudonym | never cross-tenant |
| Tenant id / salt | tenant-scoped | must be stripped from anything global |

The only candidate scope is `global_anonymized`, which is reserved vocabulary and is
rejected server-side today.

## 2. Decision questions

Answer each explicitly; "no answer" means the default (blocked).

1. **Purpose.** Which threat gets better with cross-tenant data that is not already
   covered inside one tenant? (A single compromised tenant fleet can shape its own
   bundles; the question is whether another tenant's evidence should ever move that.)
2. **Minimum crowd.** What is the smallest number of distinct tenants, and distinct
   reporters, that may contribute to one shared rule? Default proposal: at least 3
   tenants and 10 reporters, and never fewer than the local quorum.
3. **Consent.** Is `global_anonymized` opt-in per tenant, default off, with withdrawal
   effective for future bundles? Who can turn it on -- tenant admin or operator only?
4. **Reversibility.** On withdrawal, what happens to bundles already derived? Default
   proposal: expire within one bundle TTL, publish a revocation bundle, keep an audit
   trail.
5. **Visibility.** Can a tenant see which global rules it contributed to (aggregate
   only), or nothing at all?
6. **Legal basis.** Which tenants and workloads are in scope (for example Medicaid /
   PHI tenants may be excluded entirely)? Is a BAA or data-sharing agreement required?
7. **Retention.** How long may a global aggregate live, and what is the deletion
   procedure?
8. **Trust root.** Who holds the global signing key, and is it separate from every
   tenant mesh key and from policy/release signing?

## 3. Technical evidence gates

Each gate needs a test or an artifact attached before sign-off.

- [ ] **k-anonymity.** Every shared aggregate has at least `k_min` (>= 5) contributing
      subjects, enforced server-side, with suppression rather than rounding down.
- [ ] **Differential privacy.** Published counts carry a documented mechanism and an
      epsilon budget per tenant per window; budget exhaustion suppresses rather than
      leaks. The promotion quorum itself is never noised.
- [ ] **Tenant stripping.** The global document contains no tenant id, salt, DID,
      reporter id, timestamp finer than the bundle window, or joinable key.
- [ ] **Consent enforcement.** `global_anonymized` is checked at intake and again when
      a global bundle is compiled; a tenant without it contributes nothing.
- [ ] **Re-identification test.** A test that tries to recover a tenant from the shared
      document (field intersection, salt linkage, count differencing) and fails.
- [ ] **Trust domain.** A global signer key exists only if decision question 8 is
      answered; verification rejects tenant keys for global bundles and vice versa.
- [ ] **Retraction and expiry.** Withdrawal, rule retraction and bundle expiry are
      covered by tests.
- [ ] **Poisoning interaction.** Cross-tenant quorum cannot be reached by one tenant
      multiplying reporters, and trust weights still apply.
- [ ] **Audit.** An operator-visible record of every shared aggregate, without
      exposing contributing tenants to each other.

## 4. Threat cases to sign off

| # | Case | Question for the review |
|---|---|---|
| P1 | Re-identification of a niche workflow from class combinations | Is k-anonymity plus DP plus class-only vocabulary enough, or is a coarser vocabulary required? |
| P2 | Count differencing across two bundles | Does the DP budget cover repeated publication, not just one document? |
| P3 | Salt linkage | Are salts guaranteed unlinkable across tenants, including after rotation? |
| P4 | Consent bypass | Can a bundle be compiled from a tenant that has since withdrawn? |
| P5 | Malicious tenant injecting global rules | Does a global rule need independent tenants, not just reporters? |
| P6 | Legal exposure (PHI, Medicaid) | Are covered tenants excluded, and is there a written basis for those included? |

## 5. Sign-off

| Gate | Status | Evidence |
|---|---|---|
| Decision questions answered | not started | |
| k-anonymity | not implemented | |
| Differential privacy | not implemented | |
| Tenant stripping test | not implemented | |
| Consent enforcement | partial (scope rejected in v1) | |
| Global trust root | not defined | |
| Legal basis | not documented | |

Until this table is complete, the v1 behavior stands: cross-tenant sharing is
rejected, and `global_anonymized` is reserved vocabulary only.

## 6. Out of scope

- Raw telemetry sharing in any form.
- Sharing of reporter identities, DIDs, or tenant identifiers.
- Cross-tenant *read* access (this is only about derived herd knowledge).
- Changing the local corroboration quorum or the operator approval gate.

## 7. References

- `docs/design/immunity-mesh.md` -- Sections 6 (privacy boundary), 7 (trust and
  consent), 8 (threat model T4/T5), 13 (security review checklist).
- `shield/schemas/antibody.py` -- `MIN_K_ANONYMITY`, `PrivacyMarker`.
- `shield/immunity/bundle.py` -- bundle signing and verification.
- `shield/backend/mesh.py` -- corroboration and promotion.
