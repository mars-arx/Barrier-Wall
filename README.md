# Barrier Wall — Public Technical Disclosure & Reference Architecture

**Disclosure Date:** December 4, 2026  
**Publication Posture:** Defensive Open Publication (`SOFTWALL_06_IP_TIMING` Locked — Public Prior Art)  
**Qualification Status:** Phase 1 Simulation-First Starter (`SIMULATION_QUALIFIED != PHYSICAL_QUALIFIED` | Production Locked)  
**Control Symbol Pool (`0x80–0xFE`):** `0 / 127` Allocated (`UNASSIGNED_REJECT`)  
**Fixed Bootstrap Header:** `216` Bytes (`BARRIER_WALL_001`, Inert ASCII `0x20–0x7E` Only)

---

## Overview

**Barrier Wall** is a high-assurance, air-gapped containment and trust-verification architecture designed to govern sensitive state transitions and autonomous workloads without assuming that any interior or exterior component is inherently trustworthy.

Rather than a traditional perimeter-defense "fortress" (hard outer wall, implicitly trusted interior), Barrier Wall enforces containment through continuous, layered, asymmetric, overlapping, strictly unidirectional, and read-only boundaries.

### Barrier-Maze

A configuration of Barrier Walls with either an accepted or no accepted means of traversal.

### Governing Constitutional Invariants

- **`basic stance root able === disabled`** — Zero ambient root or administrative authority inside operational cells.
- **`Root of Trust != Root Authority`** — External trust anchors provide read-only continuity and revocation references only; they hold zero operational execution rights.
- **`Self-Attestation != Independence`** — No component may validate or attest to its own integrity or state transitions.
- **`Internal Consistency != Authenticity`** — Syntactically valid data never establishes source authenticity.
- **`Valid Signature != Current Identity != Admissible Message != True Observation != Authorized Execution`** — Each epistemic link is verified independently; predicates are never collapsed.
- **`Absence of Veto != Authorization`** — Unilateral refusal is cheap; advancing requires affirmative multi-party convergence.
- **`Recovery != Reinstatement`** — Clean-slate golden-image recovery boots strictly into `POST_RECOVERY_HOLD` and retains all undischarged vetoes.
- **`EFFECT != CATEGORY`** — Stopping a gate (`SAFETY_HOLD`, `CELL_HALT`) never overwrites or flattens the specific failure or epistemic cause category.
- **`SIMULATION_QUALIFIED != PHYSICAL_QUALIFIED`** — Software and deterministic simulation proofs never falsely close physical silicon, RF/EMI, power-line, or hardware write-protect boundaries.

---

## Repository Layout

| Path | Description |
| :--- | :--- |
| `PUBLIC_DISCLOSURE.md` | Formal Defensive Prior-Art Disclosure Statement enumerating all architectural, protocol, and verification disclosures placed into public prior art on December 4, 2026. |
| `PUBLICATION_AND_VALIDATION.md` | Epistemic verification boundary, privacy/anonymization screen results, human vs. AI contribution roles, and explicit limits of what is and is not established. |
| `LICENSE_SELECTION.md` | Selected Apache-2.0 and CC0-1.0 terms and their file coverage. |
| `SECURITY.md` | Scope notice and vulnerability reporting posture for a simulation-first reference repository. |
| `CITATION.cff` | Standard GitHub citation metadata for timestamped prior-art reference. |
| `docs/` | Standalone sanitized architecture specifications (`00_MASTER_DESIGN_CHARTER.md` through `04_PROJECT_PROFILE_BINDING.md`). |
| `formal/` | Phase 0 `TLA+` formal specification (`BarrierWallLayerTwo.tla`) and model-checking configuration (`BarrierWallLayerTwo.cfg`). |
| `cerberus/` | **Cerberus Primary Sentinel (C99)** — zero heap, zero recursion, zero bare `bool`/`NULL` boundary returns, Tier-1/Tier-2 unrolled 216-byte header & Bit-7 border gate, guarded dual-buffer evidence arena, and narrowing-only sidecar. |
| `minerva/` | **Minerva Independent Backup Sentinel (C# .NET 8)** — dissimilar language/compiler/runtime twin using `#nullable enable`, project-wide `checked` arithmetic, `ReadOnlySpan<byte>` static buffers, and zero-null `readonly struct` verdicts. |
| `harness/` | **Python 3 Deterministic `SIMULATION_HARNESS`** (`simulation_harness.py`) bridging into compiled Cerberus C via `ctypes`, plus exhaustive BFS pre-screen (`layer_two_model_check.py`). |
| `viewer/` | **Strictly Read-Only Forensic Evidence Inspector (JavaScript + Offline HTML)** — zero authorization, zero mutation, zero live Sentinel logic. |
| `scripts/` | **PowerShell Master Verification Runner** (`Invoke-BarrierWallVerification.ps1`) orchestrating GCC/Clang Diverse Double-Compiling (`DDC`), optional `CBMC`, `.NET 8` Minerva checks, `TLC`, and `100,000`-seed fault campaigns. |
| `schemas/` | Draft `SOFTWALL_01_SCHEMAS` 216-byte wire header and Layer A / Layer C field definitions. |
| `evidence/` | Sample forensic output bundle (`sample_forensic_bundle.json`) from live deterministic fault injection. |
| `assets/icons/` | Standard monospace font stack (`Atkinson Hyperlegible Mono` / `DejaVu Sans Mono`) and 168 zero-font-dependency pure-vector SVGs replacing unprintable control bytes and OS-dependent emojis. |
| `MANIFEST.sha256` | Deterministic SHA-256 digest manifest covering every file in this public disclosure. |

---

## Quick Start & Verification

### 1. Run Full Local Verification (PowerShell)

```powershell
pwsh ./scripts/Invoke-BarrierWallVerification.ps1 -SeedCount 100000
```

Pass `-TlaToolsJar path/to/tla2tools.jar` to run canonical Java `TLC` model checking against `formal/BarrierWallLayerTwo.tla`.

### 2. Run on Linux / macOS Directly

```bash
# Compile Cerberus C99 with strict zero-VLA and bounded-stack flags
gcc -std=c99 -O2 -fPIC -shared -Wall -Wextra -Werror -Wswitch-enum -Wvla -Wstack-usage=4096 \
    cerberus/barrier_wall_cerberus.c -o cerberus/libbarrier_wall_cerberus.so

# Run Phase 0 Layer 2 exhaustive BFS pre-screen
python3 harness/layer_two_model_check.py

# Run Phase 1 ACCEPTANCE_01..07 + 100,000 deterministic fault-injected seeds
python3 harness/simulation_harness.py --lib cerberus/libbarrier_wall_cerberus.so --seeds 100000

# Build and run Minerva C# (.NET 8) independent backup sentinel
dotnet run --project minerva/BarrierWallMinerva.csproj --configuration Release
```

### 3. Inspect Forensic Evidence & Replacement Icons Offline

- Open `viewer/forensic_viewer.html` in any web browser (no internet required) to view the acceptance results, single-step dual-carrier contradiction proofs, and causal-tick action trace.
- Open `assets/icons/preview.html` to inspect all 168 zero-font-dependency vector replacement icons.
- Verify repository integrity against `MANIFEST.sha256`:

```bash
sha256sum -c MANIFEST.sha256
```

---

## Non-Overclaim Notice

This repository publishes an open technical specification, formal `TLA+` state-machine model, and Phase 1 simulation-first starter implementation. It does **not** certify physical silicon failure-domain independence (`HARDWALL_03_INDEPENDENCE`), physical RF/EMI/optical/power-line containment (`HARDWALL_06_PHYSICAL_CONTAINMENT`), or physical hardware `LOCK#`/GPIO write-protection (`HARDWALL_07_RECOVERY`), all of which remain explicitly **OPEN** pending physical bench hardware qualification.

## License

Code and formal models use **Apache-2.0**. Documentation and icons use **CC0-1.0**. See [LICENSE](LICENSE), [LICENSE-DOCS](LICENSE-DOCS), and [the file-coverage record](LICENSE_SELECTION.md).
