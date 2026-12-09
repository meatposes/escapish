# Style pack: midnight-city (direction B — 16-bit Genesis/FF2)

The **default** style pack (M18). Presentation layer only — this pack changes
colors, fonts, chrome and art. It never touches rules, costs, state or scoring.

## Contents
- `manifest.json` — pack manifest (spec §8.1): `id`, `name`, `palette`
  (semantic keys → `#RRGGBB[AA]`), `fonts` (display/ui/mono), `assets`,
  `portraits` (companion-grid cell map), `chrome` (fx_glow / fx_vignette /
  scanlines / font_size).
- `companion_grid.png` — direction B companion grid (1024×1024, Anima turbo
  V10, seed 112235). 2×2 cells: Noodle [0,0], CVE Gremlin [1,0],
  Env Var Hoarder [0,1], Zombie Process [1,1].
- `title.png` — direction B title screen mockup (1024×1024, seed 112236):
  skyline, rain streaks, party lineup, glowing wordmark. Decorative pack art
  (used as-is, not a UI template).

Swatches and font pairing are documented in the project's asset-repo
`PALETTE.md` (direction B section) — the source of truth for regeneration.

## Mockup-grade art (spec rule 5: AI images are never game-ready)
Known AI-text quirks, documented here rather than hand-edited out of the
pixels: the grid label reads "ENY VAR HOARDER" (Env Var Hoarder) and the
scroll text in the hoarder's satchel is garbled. Character *designs* are the
point; exact glyph spelling gets fixed in the real export/cutting/fitting
pass. Daemon Familiar is not depicted (5th roster name, no grid slot — see
the companion def).

## Swap
In-game: start menu STYLE row. CLI: `--style-pack midnight-city`.
Persisted in the v4 save (`style_pack` key).
