# Publication, Validation & Epistemic Boundary

This document defines what was checked before packaging this public GitHub disclosure, what those checks establish, and what remains explicitly unestablished.

---

## 1. Contribution Roles & Anonymous Presentation

- **Human Contribution:** Governing architectural theory, constitutional invariants, naming and boundedness standards, decomposition requirements, IP posture (`SOFTWALL_06_IP_TIMING`: Defensive Open Publication), and gate approvals.
- **AI-Assisted Contribution:** Scoped formulation, cross-document reconciliation, `TLA+` model drafting, Phase 1 starter code scaffolding, zero-dependency SVG generation, and finite automated checks.
- **Anonymous Presentation Boundary:** Direct personal identifiers, email addresses, private cloud storage locators, internal workspace IDs, private chat histories, and historical source dumps have been excluded from this public repository.

---

## 2. Checks Executed on This Public Disclosure Bundle

The following finite checks were executed directly against the packaged directory tree prior to generating `MANIFEST.sha256`:

1. **Cerberus C99 Strict Compilation:** Compiled `cerberus/barrier_wall_cerberus.c` with `gcc -std=c99 -O2 -fPIC -shared -Wall -Wextra -Werror -Wswitch-enum -Wvla -Wstack-usage=4096` — **0 errors, 0 warnings**.
2. **Phase 0 Layer 2 Exhaustive BFS Pre-Screen:** Executed `harness/layer_two_model_check.py` (bounded mirror of `formal/BarrierWallLayerTwo.tla`) across **`78,108` distinct states** and **`624,488` transitions** — **0 invariant violations, 0 temporal property violations**.
3. **Phase 1 Acceptance & Seeded Fault Campaign:** Executed `harness/simulation_harness.py` against the compiled Cerberus C99 shared library — passed `ACCEPTANCE_01_BORDER_GATE` through `ACCEPTANCE_07_VETO_PERSISTENCE` plus **`10,000` deterministic fault-injected seeds** (`0` invariant violations).
4. **Automated Privacy & Identifier Screen:** Scanned all text, source, JSON, HTML, and SVG files in the public package for personal emails, cloud-drive/notebook URLs, local user paths, and excluded internal codenames — **0 leaks detected**.
5. **Cryptographic Integrity Manifest:** Computed deterministic SHA-256 hashes for every packaged file in `MANIFEST.sha256` and verified readback correspondence.

---

## 3. What Is NOT Established by This Package

In strict accordance with non-overclaim discipline (`SIMULATION_QUALIFIED != PHYSICAL_QUALIFIED`):

- **Not Yet Run in Packaging Sandbox:** Canonical Java `TLC` over `formal/BarrierWallLayerTwo.tla`, `CBMC` formal C verification, multi-compiler Diverse Double-Compiling (`Clang`/`MSVC`), `.NET 8` compilation/execution of `minerva/BarrierWallMinerva.csproj`, and `100,000+` seed local runs. All are wired into `scripts/Invoke-BarrierWallVerification.ps1` for local execution.
- **Physical Hardwalls Remain OPEN:**
  - `HARDWALL_03_INDEPENDENCE` (true physical/silicon/clock/power failure-domain independence)
  - `HARDWALL_06_PHYSICAL_CONTAINMENT` (real optical diodes, RF/EMI/magnetic shielding, AC-DC-AC double-conversion UPS isolation, acoustic/emanation testing)
  - Physical `LOCK#`/GPIO write-protect guarantees of `HARDWALL_07_RECOVERY`
- **No Production Certification or Legal Counsel:** This repository is a defensive prior-art publication and simulation-first reference architecture, not a certified production security appliance or legal opinion.

---

## 4. GitHub Publication Preparation — December 4, 2026

The operator approved publication under `mars-arx/Barrier-Wall` and selected MIT-0 for code and formal models, and CC0-1.0 for documentation and icons. License texts, file coverage, README licensing information, and the citation repository URL were added or updated for publication.

Before these publication-only edits, all 198 original manifest entries matched the supplied archive; there were no unlisted payload files. A bounded screen for email addresses, private user/storage locators, and credential patterns returned no matches. Markdown relative-file links resolved. These finite checks do not establish complete anonymization or source authenticity.

The implementation, architecture specifications, formal model, and harnesses were preserved. The runtime results in section 2 remain the original bundle's reported packaging results; they were not rerun during this publication preparation. The manifest is regenerated for the final publication tree.

---

## 5. Code License Revision — December 4, 2026

Following explicit operator approval, the current code and formal-model license was changed from MIT-0 to Apache-2.0. The existing file coverage was preserved. Documentation and icons retain CC0-1.0, and LICENSE-DOCS is unchanged. The root LICENSE, README licensing information, and LICENSE_SELECTION.md were updated, and MANIFEST.sha256 was regenerated and verified.

This publication-metadata revision does not change implementation, architecture, formal-model, harness, or sample-evidence bytes and does not add runtime verification claims. The original publication history in section 4 is retained as a record of the initial MIT-0 selection.
