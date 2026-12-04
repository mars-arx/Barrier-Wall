# Barrier Wall — Standard Font & Replacement Icon Pack (v0.2)

## Standard Monospace Font Stack (Inert Data Plane 0x20–0x7E)
1. **Primary Standard:** `Atkinson Hyperlegible Mono` (SIL Open Font License 1.1) — slashed zero (`0` vs `O`), serifed `1` vs `I` vs `l`, asymmetric `8` vs `B`, fixed grid metrics, freely redistributable for offline/air-gapped bundling and available on Google Fonts.
2. **Offline Linux/BSD Fallback:** `DejaVu Sans Mono` (Bitstream Vera / Public Domain).
3. **Bare-OS Fallback:** `Liberation Mono, Courier New, monospace` (strictly for `0x20–0x7E`).

## Zero-Font-Dependency Vector Icons (168 SVGs)
- `svg/banned/` — 34 SVGs for all Permanently Banned unprintable bytes (`0x00–0x1F`, `0x7F`, `0xFF`).
- `svg/inert_visible/` — 1 SVG for `0x20` (`INERT_VISIBLE_SPACE`) forensic exact-byte display.
- `svg/unassigned_pool/` — 127 SVGs for all reserved `CONTROL_SYMBOL_POOL` bytes (`0x80–0xFE`, `0 / 127` allocated = `UNASSIGNED_REJECT`).
- `svg/status_badges/` — 6 SVGs replacing OS-dependent colored emojis.
- `barrier_wall_glyph_sprite.svg` — Combined single-file `<symbol>` sprite sheet.
- `barrier_wall_glyph_manifest.json` — Complete 256-byte + 6-badge manifest with SHA-256 digests and zero `null` fields.
- `preview.html` — Offline standalone visual preview rendering all 168 icons inline.
