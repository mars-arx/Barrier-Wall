# 03 — Simulation-First Execution Plan & Qualification Boundary

## 1. Approved Five-Language Stack (Option B — Pure C Hardware Gate Twin)

- **C (`C99/C11`):** Cerberus Primary Sentinel + Pure C Clock-Stepped `HARDWARE_GATE_LOGIC` + `CBMC` + Diverse Double-Compiling (`gcc`/`clang`/`msvc`).
- **C# (`.NET 8`):** Minerva Independent Backup Sentinel & Observer (`#nullable enable`, `checked` arithmetic, `ReadOnlySpan<byte>` static buffers, zero-null `readonly struct` sentinels).
- **Python 3:** Single-process causal-tick `SIMULATION_HARNESS`, fault injector, torn-write simulator, `TLA+` trace validator, offline `NARROWING_SIDECAR` table compiler, and Phase 3 offline `SLH-DSA` signers.
- **JavaScript:** Strictly Read-Only Forensic Evidence Viewer (zero authorization, zero mutation, zero live Sentinel logic).
- **PowerShell:** Master build, `DDC`, `CBMC`/`dotnet`/`TLC`/harness orchestration, and simulated `m.M.A.R.r.s.s.` SHA-256 golden-image verification.

## 2. Four-Phase Simulation-First Track

1. **Phase 0 — Formal Proof & IP Posture:** `SOFTWALL_06_IP_TIMING` **LOCKED (Defensive Open Publication)**. `formal/BarrierWallLayerTwo.tla` / `.cfg` drafted and pre-screened via exhaustive BFS (`78,108` states, `624,488` transitions, `0` violations); local Java `TLC` remains the canonical TLA+ check.
2. **Phase 1 (OPEN) — Core `SIMULATION_HARNESS` + `NARROWING_SIDECAR`:** Build and execute the 5-language stack across `ACCEPTANCE_01_BORDER_GATE`..`07`, `>= 100,000` fault-injected seeds, `CBMC`, `DDC`, Cerberus/Minerva differential checks, and `TLA+` trace validation.
3. **Phase 2 (Fallback — Option B) — Pure C Clock-Stepped `HARDWARE_GATE_LOGIC` & Carrier Bench:** Formally verify the pure C single-tick Dual-Buffer Bit-7 gate with `CBMC` (FPGA Verilog translation deferred strictly to physical hardware build), add disparate simulated `PRIMARY_CARRIER` / `SECONDARY_CARRIER`, de-energize-to-trip shutter, zero-code watchdog, and `Camouflage` cadence leakage checks.
4. **Phase 3 (Fallback) — Offline `SLH-DSA` Custody & `m.M.A.R.r.s.s.` Recovery:** Four isolated offline `SLH-DSA-SHA2-128s` (FIPS 205) origin signers, split-share vaults, single-token manifest write-enable cutovers, and destructive golden-image recovery drills.

## 3. Strict Qualification Split (`SIMULATION_QUALIFIED != PHYSICAL_QUALIFIED`)

- **Clearable to `SIMULATION_QUALIFIED` (Fallback):** `HARDWALL_04_ROLLBACK`, `HARDWALL_05_FRESHNESS`, `HARDWALL_01_BOOTSTRAP` / `HARDWALL_02_CUSTODY` provisioning & split-share math, `HARDWALL_07_RECOVERY` recovery/termination logic, and `ACCEPTANCE_01_BORDER_GATE`..`07`.
- **Explicitly Held OPEN (Physical Hardware Required):** `HARDWALL_03_INDEPENDENCE` (true silicon/physical failure-domain independence), `HARDWALL_06_PHYSICAL_CONTAINMENT` (real optical, RF/EMI, magnetic, acoustic, and power-line containment), and the physical `LOCK#`/GPIO write-protect guarantee of `HARDWALL_07_RECOVERY`.
