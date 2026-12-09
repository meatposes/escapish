# Style pack: terminal-brutalist (direction C — ANSI 16)

The second shipped style pack (M18). Presentation layer only — this pack
changes colors, fonts, chrome and art. It never touches rules, costs, state
or scoring.

## Contents
- `manifest.json` — pack manifest (spec §8.1): strict 16-color ANSI palette
  (canonical ANSI/VT100 + phosphor extras), monospace font stack
  (VT323 everywhere, Silkscreen block logo), `chrome` with fx_glow /
  fx_vignette / scanlines OFF — phosphor discipline.
- `companion_grid.png` — direction C companion grid (1024×1024,
  Qwen-Image-2.1, seed 112237). 2×2 cells: Noodle [0,0], CVE Gremlin [1,0],
  Env Var Hoarder [0,1], Zombie Process [1,1].
- `hud.png` — direction C HUD mockup (1024×1024, seed 112238): bordered
  terminal panes, green-on-black, block-character isometric board, party
  panel. Decorative pack art (used as-is, not a UI template).

Swatches and font pairing are documented in the project's asset-repo
`PALETTE.md` (direction C section) — the source of truth for regeneration.

## Mockup-grade art (spec rule 5: AI images are never game-ready)
Known AI-text quirks, documented here rather than hand-edited out of the
pixels: the HUD title bar says "v0.6" and one party label reads "ZOMBIE
PROCC" (Zombie Process). The grid caption reads "ENV HOARDER" (Env Var
Hoarder). Character *designs* are the point; exact glyph spelling gets fixed
in the real export/cutting/fitting pass. Daemon Familiar is not depicted
(5th roster name, no grid slot — see the companion def).

## Swap
In-game: start menu STYLE row. CLI: `--style-pack terminal-brutalist`.
Persisted in the v4 save (`style_pack` key).
