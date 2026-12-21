# Cross-Tenant Sharing: Privacy Review

Status: **answered** -- global sharing remains disabled by default (`SHIELD_MESH_GLOBAL_SHARING=off`)
until an operator enables it and a tenant opts in. Technical gates are implemented in
`shield/backend/global_sharing.py` and `shield/immunity/keyring.py`.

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

Answered on 2026-12-21. Each answer is enforced in code or explicitly deferred.

1. **Purpose.** Earlier corroboration of **novel behavior**: a shape seen by only one
   tenant's fleet never reaches quorum there, but independent fleets seeing the same
   shape can corroborate it. It is not detection of something no endpoint saw.
2. **Minimum crowd.** **3 distinct tenants, 10 distinct reporters, k >= 5.** Two
   tenants was rejected: one tenant can difference counts to learn the other's
   contribution. Enforced in `GlobalSharingPolicy` and at compile time.
3. **Consent.** **Opt-in, default off.** A tenant admin explicitly enables it
   (`set_global_sharing`, `approved_by` required) and can withdraw; withdrawal stops
   future contributions. Default-on is only possible as an operator-set default for
   non-regulated tenants, after legal review.
4. **Reversibility.** Withdrawal takes effect immediately for new aggregates; existing
   global bundles expire within one bundle TTL (90 days) and a superseding bundle
   (tombstone when no rules remain) is published. An audit record remains, tenant-free.
5. **Visibility.** **Aggregate-only.** A tenant can see its participation count and
   epsilon spend; never which peer received what.
6. **Legal basis.** **PHI/Medicaid and covered tenants are excluded by default.**
   Inclusion requires an operator per-tenant allowlist plus a written basis (BAA or
   data-sharing addendum).
7. **Retention.** Global bundles **90 days** (hard expiry), contribution counts keep
   the 30-day decay window, audit **1 year** and tenant-free.
8. **Trust root.** A **dedicated global key** in the `mesh-global-` namespace, held by
   the operator, offline/HSM-backed, 1-year validity with rotation overlap. It is
   separate from tenant mesh, policy-pack and release signing. Custody (who holds it,
   where) remains an operator action.

## 3. Technical evidence gates

Each gate needs a test or an artifact attached before sign-off.

- [x] **k-anonymity.** Every shared aggregate has at least `k_min` (>= 5) contributing
      subjects, enforced server-side, with suppression rather than rounding down.
- [x] **Differential privacy.** Published counts carry a documented mechanism and an
      epsilon budget per tenant per window; budget exhaustion suppresses rather than
      leaks. The promotion quorum itself is never noised.
- [x] **Tenant stripping.** The global document contains no tenant id, salt, DID,
      reporter id, timestamp finer than the bundle window, or joinable key.
- [x] **Consent enforcement.** Tenant consent is checked when a global aggregate is
      compiled (and re-checked from the store, so withdrawal takes effect), and a
      tenant without it contributes nothing. `global_anonymized` is still rejected
      at antibody intake.
- [x] **Re-identification test.** A test that tries to recover a tenant from the shared
      document (field intersection, salt linkage, count differencing) and fails.
- [x] **Trust domain.** A global signer key exists only if decision question 8 is
      answered; verification rejects tenant keys for global bundles and vice versa.
- [x] **Retraction and expiry.** Withdrawal, rule retraction and bundle expiry are
      covered by tests.
- [x] **Poisoning interaction.** Cross-tenant quorum cannot be reached by one tenant
      multiplying reporters, and trust weights still apply.
- [x] **Audit.** An operator-visible record of every shared aggregate, without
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
| Decision questions answered | done | section 2 |
| k-anonymity | done | `GlobalSharingPolicy` floors + compile-time gate; `tests/test_global_sharing.py` |
| Differential privacy | done | Laplace on published counts, per-tenant budget ledger, suppression on exhaustion |
| Tenant stripping test | done | `assert_tenant_stripped` + the re-identification test |
| Consent enforcement | done | stored opt-in re-checked at compile; withdrawal compiles a tombstone |
| Global trust root | mechanism done | `mesh-global-` namespace + global keyring; **key custody is an operator action** |
| Legal basis | operator | per-tenant allowlist; written basis required before enabling |

Until an operator enables sharing and allows a tenant, the v1 behavior stands:
cross-tenant sharing is off, and `global_anonymized` is not accepted at antibody intake.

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
