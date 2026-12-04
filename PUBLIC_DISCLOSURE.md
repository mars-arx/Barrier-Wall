# Barrier Wall — Formal Defensive Public Technical Disclosure

- **Publication Date:** December 4, 2026
- **Disclosure Type:** Defensive Open Publication (`SOFTWALL_06_IP_TIMING` Locked)
- **Purpose:** Establish clear, public, timestamped prior art for the Barrier Wall containment architecture, wire framing, formal state-machine semantics, deterministic verification methods, and reference software implementations, preventing proprietary patent enclosure while enabling open research, standards discussion (including rolling public venues such as the NIST NCCoE Software and Agentic AI Identity docket), and reproducible engineering.
- **Attribution Posture:** Anonymous public technical disclosure separating human-authored architectural theory and decomposition from AI-assisted formulation, code scaffolding, and finite verification checks.

---

## 1. Statement of Defensive Prior-Art Disclosure

As of **December 4, 2026**, the architectural designs, wire formats, state-machine specifications, formal models, verification harnesses, and reference source code contained in this repository (and cryptographically pinned in `MANIFEST.sha256`) are publicly disclosed as prior art. No patent application is being pursued on these disclosed elements.

---

## 2. Enumerated Technical Disclosures

This publication specifically discloses the following integrated technical mechanisms and their enabling specifications:

### Disclosure 1 — Barrier Wall Non-Fortress Containment & Circular One-Way Ring
- Replacement of perimeter-trusted "fortress" models with isolated physical operational cells connected strictly via unidirectional, non-acknowledging conduits arranged in a forward-only circular ring.
- Enforcement of the **Circular Non-Return Rule**: status and challenge receipts travel forward around the ring as newly minted message identifiers (`MESSAGE_IDENTIFIER`) referencing the prior chunk digest (`PRIOR_CHUNK_DIGEST`); returning an active message instance to its own origin (`ORIGIN_LABEL == LOCAL_CELL_LABEL`) is unconditionally rejected at the border.

### Disclosure 2 — Substrate-Agnostic Atomic Black Box & Disparate Dual-Carrier Contradiction Preservation
- Modeling unidirectional transport hops ("Black Boxes") independently of physical medium—spanning serial/parallel optical diodes, ultrasonic/analog modulated carriers, and non-electronic biological/mechanical relays (printed slips, mechanical tokens, listen-only headsets paired with type-only keyboards)—under a single atomic-chunk framing invariant.
- Pairing physically dissimilar carriers (`PRIMARY_CARRIER` + `SECONDARY_CARRIER`) across `OPERATIONAL_TIER` and `CONSTITUTIONAL_TIER` lanes so any single-byte disagreement preserves **both** unmodified read-only masters in `SEALED_EVIDENCE_ZONE`, emits a compact single-step contradiction proof (`primary_slot`, `secondary_slot`, `first_diverging_byte_offset`, and both digests), and latches `TRUST_CONTRADICTED` / `CELL_HALT`.

### Disclosure 3 — 8-Bit Extended ASCII Bit-7 Partition, 216-Byte Inert Bootstrap Header & Zero-Font-Dependency Icons
- Partitioning the 256-byte space strictly on Bit 7:
  - `0x00–0x1F`, `0x7F`, `0xFF` (34 bytes): **Permanently Banned** at the pre-CPU border gate.
  - `0x20–0x7E` (95 bytes): **Inert Data Plane** carrying zero control semantics and requiring zero escaping.
  - `0x80–0xFE` (127 slots): **`CONTROL_SYMBOL_POOL`** held under a Reserve-All, Allocate-on-Need (`0 / 127` `UNASSIGNED_REJECT`) lock until empirically proven necessary, with future allocations requiring a bound tuple of Hex Byte, Distinct Printable Non-Letter Glyph, Unambiguous Spoken Callout, Owning Sentinel, and Introduction Epoch.
- A non-circular **216-byte fixed-offset inert ASCII bootstrap header** (`PROTOCOL_MARKER = BARRIER_WALL_001`) carrying `EPOCH_IDENTIFIER`, `WALL_EPOCH_DIGEST`, `CELL_LANE_IDENTIFIER`, `MESSAGE_IDENTIFIER`, `ORIGIN_LABEL`, `DESTINATION_LABEL`, `SEQUENCE_NUMBER`, `PRIOR_CHUNK_DIGEST`, `PAYLOAD_LENGTH`, and `HEADER_CHECKSUM` (IEEE 802.3 CRC-32 over bytes `0..207`).
- Cross-platform human inspection backed by a standard disambiguated monospace font stack (`Atkinson Hyperlegible Mono` / `DejaVu Sans Mono`) and 168 pure-vector SVG replacement icons containing zero `<text>` tags (using geometric stroke hex paths with slashed zeroes).

### Disclosure 4 — Two-Zone `RECEIVE_CATCHER` & Four-Sentinel Overlapping Verification Chain
- Physical/memory separation between writable per-lane staging buffers (`INGRESS_STAGING_ZONE`, permitted Erlang-style stateless fail-fast restarts) and immutable read-only evidence masters (`SEALED_EVIDENCE_ZONE`), enforcing a hard forensic ingress-cutoff watermark (`BOUND_FORENSIC_WATERMARK_CUTOFF`) with zero silent deletion of incident masters.
- Four overlapping Sentinels (**Pipeline Sentinel**, **Data Sentinel**, **Programmatic Sentinel**, and **State Engine Sentinel**) where each stage independently re-verifies shared transition edges and feeds strictly one-way epistemic telemetry (`OBSERVATION_BLOCK` vs. `STATEMENT_BLOCK`) to an externalized sidecar.

### Disclosure 5 — Broadcast-Only External `TRUST_PROVIDER` Carousel & Post-Quantum Wire-Budget Split
- External `TRUST_PROVIDER` origins operating strictly outside the ring over one-way broadcast carousels, emitting static read-only `TRUST_REFERENCE` manifests governed by threshold convergence ($2q - n > f$ and $q \le n - f$, e.g., 3-of-4 for 1 arbitrary fault) with zero execution authority (`Root of Trust != Root Authority`).
- **Zero-Grace Causal Lag Cutoff:** Replacing wall-clock TTL grace periods with causal `CAROUSEL_LAG_TICKS <= MAX_CAROUSEL_LAG_TICKS`, failing closed to `STALE_EPOCH` / `SAFETY_HOLD` immediately on ceiling breach.
- **Stateless Post-Quantum Hybrid Carrier Split:** Broadcasting full stateless `SLH-DSA-SHA2-128s` (NIST FIPS 205) threshold manifests over electronic carousels while low-bandwidth human/clockwork `CONSTITUTIONAL_TIER` carriers cross-verify only the pinned 32-byte `MANIFEST_SHA256` + `EPOCH_IDENTIFIER` + `WALL_EPOCH_DIGEST` inside a single 216-byte inert frame.

### Disclosure 6 — Two-Phase Co-Sealed Checkpoints, Monotonic `GROW_ONLY_VETO_SET` & Non-Recursive `m.M.A.R.r.s.s.` Recovery
- Two-phase crash-safe co-sealing (`INTENT_CHECKPOINT` → bounded actuation + disparate Cerberus/Minerva independent `OBSERVED_POST_STATE` → `COMMIT_CHECKPOINT`), where any power loss or exception between intent and commit boots strictly into `POST_RECOVERY_HOLD` while preserving immutable masters, `INTENT_CHECKPOINT`, and active vetoes.
- Modeling active epoch vetoes as a union-only CRDT Grow-Only Set (`GROW_ONLY_VETO_SET`) so out-of-order vetoes across fast optical and slow physical/clockwork carriers converge deterministically without coordination.
- Non-recursive clean-slate golden-image recovery via `m.M.A.R.r.s.s.` (*Machine Mechanical Automatic Reconfiguration and Recovery Sustaining System*), paired with hardware `LOCK#`/GPIO write-protection and single-token physical cutovers, enforcing `RECOVERY_DEPTH <= 1`, non-reclosing veto persistence across reboots and sentinel evictions, and hard termination (`BOUND_RECOVERY_TERMINATED`) if surviving honest origins drop below quorum.

### Disclosure 7 — Narrowing-Only Strategic Sidecar (`NARROWING_SIDECAR`)
- Governing opaque autonomous workloads through an externalized constant-time minimax safety sidecar reading strictly one-way epistemic telemetry (`OBSERVATION_BLOCK` separated by type from `STATEMENT_BLOCK`) against frozen offline-compiled epoch strategy tables.
- Type-level exclusion of any `ALLOW` output: the sidecar emits exclusively `SIDECAR_NO_OBJECTION`, `SIDECAR_TIGHTEN_ENVELOPE`, or `SIDECAR_PROTECTIVE_HOLD` (failing closed to `UNAVAILABLE_FEED -> SAFETY_HOLD` on silence or crash).

### Disclosure 8 — Recursive Sentinel Discipline, Universal Boundedness & Two-Hop Indirect References
- Banning bare booleans, raw `NULL`, and category collapse at internal Sentinel boundaries in favor of closed exhaustive tagged unions using non-zero, Hamming-separated multi-bit discriminants (`0x0000` permanently reserved for `SENTINEL_UNINITIALIZED_TRAP`), orthogonal `EFFECT != CATEGORY` gating, and explicit boundary adapters where external native null (`__MUST_NULL__`) is required.
- Enforcing static zero-heap allocation, zero hot-path recursion (acyclic call graphs), Tier-1 straight-line unrolling and Tier-2 fixed-tile strided unrolling (`MAX_STRIDES`), explicit active-plus-lifetime bounds, and acyclic two-hop generation-tagged handles (`INDIRECT_REFERENCE -> DIRECT_REFERENCE -> Immutable Master`, `INDIRECTION_DEPTH <= 2`) across dissimilar C (`Cerberus`) and C# (`Minerva`) implementations verified via `TLA+`, `CBMC`, Diverse Double-Compiling (`DDC`), and deterministic causal-tick simulation.

---

## 3. Scope & Non-Overclaim Boundary

This disclosure places the architectural specifications, formal `TLA+` model, and Phase 1 simulation-first starter code into public prior art. Publication does **not** claim physical hardware qualification (`SIMULATION_QUALIFIED != PHYSICAL_QUALIFIED`), does **not** certify any production deployment, and does **not** confer operational authority (`PROPOSAL != ADMITTED STATE`). See `PUBLICATION_AND_VALIDATION.md` for the exact verification ledger.
