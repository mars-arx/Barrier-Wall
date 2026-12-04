# Security & Scope Policy

## Project Stage Notice

Barrier Wall is currently at **Phase 1 (Simulation-First Reference Architecture & Defensive Open Publication)**. Production gates remain **CLOSED**, and physical containment hardwalls (`HARDWALL_03_INDEPENDENCE`, `HARDWALL_06_PHYSICAL_CONTAINMENT`, and physical `LOCK#`/GPIO write-protect under `HARDWALL_07_RECOVERY`) remain **OPEN**.

Do **not** deploy this Phase 1 starter code into safety-critical or high-consequence production environments.

## Reporting Invariant Violations or Counterexamples

We welcome counterexamples, `TLA+` / `TLC` invariant violations, `CBMC` findings, parser differentials between Cerberus (`C99`) and Minerva (`C#`), and side-channel research findings:

- Open a GitHub Issue (or GitHub Security Advisory if enabled on your fork/repository) including:
  1. Exact commit SHA or `MANIFEST.sha256` digest
  2. Reproducible deterministic seed, input frame bytes (hex), or `TLA+` error trace
  3. Target invariant or acceptance gate violated (`ACCEPTANCE_01_BORDER_GATE`..`07`, `HARDWALL_01_BOOTSTRAP`..`07`)
