# Documentation Archive

Historical records kept for provenance. Nothing in this directory describes the
current architecture — for that, see the [wiki](../wiki/index.md)
([index](../wiki/WIKI_INDEX.md), [change log](../wiki/WIKI_LOG.md)).

## Contents

- `2026-08/` — August 2026 implementation plan and A2A escalation-schema proposal.
- `2026-08-06/` — August 2026 handoff.
- `2026-audits-handoffs/` — dated audit, handoff, and visual-audit records
  (2026-08 through 2026-11).

## Wiki archive review (2026-12-13)

Wiki pages carrying an "Architecture correction (2026-12-13)" banner or section
were reviewed for archiving as removed-architecture pages. Each such page was
found to have been **rewritten to the current architecture** (the banner records
what the page used to claim; the body documents the code as it is), so none was
moved here — they remain in `docs/wiki/`. Examples: A2A Security Mesh (formerly
Agent0), UI Authentication & Device Pairing, Device App & Local Cockpit, Procfs
Network Sensor, and Policy Studio.

Rule going forward: a wiki page that merely banners removed architecture
without a rewritten body moves to this directory, with inbound links,
`WIKI_INDEX.md`, `index.md`, and TOCs updated in the same change. Superseded
claims are also noted in the append-only `docs/wiki/WIKI_LOG.md`.
