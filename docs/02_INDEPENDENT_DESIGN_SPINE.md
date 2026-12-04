# 02 — Barrier Wall Independent Design Spine (Layers 0–4)

## 1. Five Mechanical Spine Commitments

1. **Physical Cell Isolation Over Software Blast-Radius Math:** Independent functions execute in separate physical cells and non-intersecting Black Box lanes.
2. **One Fixed 216-Byte Inert Prefix + One Epoch Digest (`0 / 127` Preserved):** Non-circular bootstrap framing uses a fixed-offset header strictly in `0x20–0x7E` inert ASCII (`PROTOCOL_MARKER = BARRIER_WALL_001`) while keeping `CONTROL_SYMBOL_POOL (0x80–0xFE)` at `0 / 127` (`UNASSIGNED_REJECT`).
3. **Two-Zone `RECEIVE_CATCHER` With Hard Watermark Cutoff:** Writable per-lane staging buffers (`INGRESS_STAGING_ZONE`) stay isolated from immutable read-only evidence masters (`SEALED_EVIDENCE_ZONE`); forensic storage enforces a hard ingress-cutoff watermark rather than deleting incident masters.
4. **Dumb Broadcast-Only External `TRUST_PROVIDER`:** Emits static read-only `TRUST_REFERENCE` manifests on fixed one-way carousels (threshold $2q - n > f$ and $q \le n - f$, e.g., 3-of-4 for 1 fault); rotation and veto discharge occur strictly out-of-band via offline static manifest replacement.
5. **Narrowing-Only `NARROWING_SIDECAR`:** Reads strictly one-way epistemic telemetry (`OBSERVATION_BLOCK` vs. `STATEMENT_BLOCK`) against frozen offline-compiled epoch strategy tables; emits exclusively `SIDECAR_NO_OBJECTION`, `SIDECAR_TIGHTEN_ENVELOPE`, or `SIDECAR_PROTECTIVE_HOLD` (zero `ALLOW` variant).

## 2. Layer 0/1 — 216-Byte Fixed Inert Bootstrap Header (`0x20–0x7E` Only)

| Byte Offset | Length | Field Name | Encoding (`0x20–0x7E`) | Ingress Rule |
| :--- | :--- | :--- | :--- | :--- |
| `0..15` | 16 | `PROTOCOL_MARKER` | `BARRIER_WALL_001` | Exact match; mismatch triggers border drop. |
| `16..23` | 8 | `EPOCH_IDENTIFIER` | 8-char uppercase hex | Matches active External `TRUST_PROVIDER` epoch. |
| `24..87` | 64 | `WALL_EPOCH_DIGEST` | 64-char hex (`SHA-256`) | Co-seals `CONTROL_SYMBOL_POOL`, sentinel build manifest, and sidecar strategy table. |
| `88..95` | 8 | `CELL_LANE_IDENTIFIER` | 8-char alphanumeric | Binds chunk strictly to one isolated cell and lane. |
| `96..111` | 16 | `MESSAGE_IDENTIFIER` | 16-char uppercase hex | Unique per emission; forward receipts mint a fresh identifier. |
| `112..119` | 8 | `ORIGIN_LABEL` | 8-char alphanumeric | Enforces non-return (`ORIGIN_LABEL != LOCAL_CELL_LABEL`). |
| `120..127` | 8 | `DESTINATION_LABEL` | 8-char alphanumeric | Enforces directional hop binding. |
| `128..135` | 8 | `SEQUENCE_NUMBER` | 8-char uppercase hex | Strictly monotonic per `(CELL_LANE_IDENTIFIER, EPOCH_IDENTIFIER)`. |
| `136..199` | 64 | `PRIOR_CHUNK_DIGEST` | 64-char hex or explicit origin marker | References prior hop or explicit `INDIRECT_REFERENCE_ORIGIN_NO_PRIOR`. |
| `200..207` | 8 | `PAYLOAD_LENGTH` | 8-char uppercase hex | Exact payload byte length; bounded by lane ceiling. |
| `208..215` | 8 | `HEADER_CHECKSUM` | 8-char uppercase hex (`CRC-32`) | Independently verifies bytes `0..207` prior to body admission. |

## 3. Layer 2 — Three-Layer Artifact Nesting & Two-Phase Co-Sealed Checkpoint

- **Layer A (External One-Way Broadcast):** `TRUST_REFERENCE` static read-only epoch manifest with zero-grace causal lag cutoff (`CAROUSEL_LAG_TICKS > MAX_CAROUSEL_LAG_TICKS -> STALE_EPOCH / SAFETY_HOLD`).
- **Layer B (In-Ring Atomic Cargo):** `TRUST_QUERY` / `TRUST_EVIDENCE` inert `0x20–0x7E` cargo referencing Layer A by digest only.
- **Layer C (Forward Ring Return):** `Witnessed Challenge Receipt` carrying fresh `MESSAGE_IDENTIFIER`, `PRIOR_CHUNK_DIGEST`, Layer A digest, sidecar disposition, `OBSERVED_POST_STATE`, separate survivor/catch/compliance assessments, and unified disposition.
- **Checkpoint Protocol:** `INTENT_CHECKPOINT` (crash here boots strictly into `POST_RECOVERY_HOLD`) → bounded actuation + disparate Cerberus/Minerva `OBSERVED_POST_STATE` → `COMMIT_CHECKPOINT` + forward receipt. Any mismatch or 3-way unilateral `EXPLICIT_VETO` latches `CELL_HALT` / `TRUST_CONTRADICTED` and persists in `GROW_ONLY_VETO_SET` across restarts and evictions.

## 4. Layer 3 — Carriers, Physical Containment & Offline Lifecycle

- **Carriers:** Serial/parallel optical diodes, serial/parallel analog/ultrasonic OFDM, and biological/mechanical clockwork relays paired disparately (`PRIMARY_CARRIER` + `SECONDARY_CARRIER`) across `OPERATIONAL_TIER` and `CONSTITUTIONAL_TIER`.
- **Physical Containment (`HARDWALL_06_PHYSICAL_CONTAINMENT`):** Isolated power domains, constant-rate padded emission, stripped emanations + RF/magnetic shielding, listen-only headset / type-only keyboard fixtures, pre-CPU Bit-7 gate.
- **Offline Provisioning & `m.M.A.R.r.s.s.` Recovery (`HARDWALL_01_BOOTSTRAP`, `HARDWALL_02_CUSTODY`, `HARDWALL_07_RECOVERY`):** Non-sovereign offline initialization, split-knowledge hardware/metal/paper vaults, stateless `SLH-DSA` full electronic manifest + `CONSTITUTIONAL_TIER` pinned 32-byte `MANIFEST_SHA256`, clean-slate golden-image recovery booting into `POST_RECOVERY_HOLD` with `RECOVERY_DEPTH <= 1`, terminating in manual reset if honest origins drop below quorum.

## 5. Layer 4 — Prototype Acceptance Gates (`ACCEPTANCE_01_BORDER_GATE` .. `07`)

- **`ACCEPTANCE_01_BORDER_GATE`:** 100% rejection of all 34 banned bytes, all 127 unallocated `CONTROL_SYMBOL_POOL` bytes, invalid `HEADER_CHECKSUM`, and `ORIGIN_LABEL == LOCAL_CELL_LABEL` return; distinct handling of `PRESENT_EXPLICIT_EMPTY`.
- **`ACCEPTANCE_02_TWO_ZONE_CATCHER`:** Zero partial-chunk visibility downstream; hard forensic watermark cutoff with zero deletion of existing incident masters.
- **`ACCEPTANCE_03_DUAL_CARRIER`:** Single-byte `PRIMARY_CARRIER` vs. `SECONDARY_CARRIER` divergence preserves both unmodified masters and latches `TRUST_CONTRADICTED`.
- **`ACCEPTANCE_04_CRASH_ROLLBACK`:** Power loss between `INTENT_CHECKPOINT` and `COMMIT_CHECKPOINT` boots into `POST_RECOVERY_HOLD`; prior-epoch replay rejected operationally.
- **`ACCEPTANCE_05_CAROUSEL_SILENCE`:** Carousel silence past `MAX_CAROUSEL_LAG_TICKS` transitions immediately to `STALE_EPOCH` / `SAFETY_HOLD` with zero grace executions.
- **`ACCEPTANCE_06_SIDECAR_NARROWING`:** `NARROWING_SIDECAR` never emits `ALLOW`, obeys constant-time bounds, and fails closed to `SAFETY_HOLD` on crash/silence.
- **`ACCEPTANCE_07_VETO_PERSISTENCE`:** Golden-image recovery and sentinel eviction retain `GROW_ONLY_VETO_SET` until discharged by an out-of-band threshold next-epoch manifest; exceeding `MAX_RECOVERY_DEPTH` terminates in `BOUND_RECOVERY_TERMINATED`.
