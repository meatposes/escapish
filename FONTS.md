# FONTS.md — pinned open fonts

The v1 client uses only **Share Tech Mono** (see the end of this file). The other faces belong to the
v0.9 style packs, which v1 no longer uses; they stay in `game/assets/fonts/` as spares. Pinned by URL + sha256,
following the repo's pinning pattern (see the Godot pin in docs/REFERENCE.md).
All four families are open: OFL (VT323, Pixelify Sans, Silkscreen) and
OFL (Fira Code, via the Adobe/Google release).

| File | Family | Role in packs | URL (google/fonts, main branch) | sha256 |
|---|---|---|---|---|
| `VT323-Regular.ttf` | VT323 | ui (both packs) | https://github.com/google/fonts/raw/main/ofl/vt323/VT323-Regular.ttf | `cf4de751ada78ceac033dbe16a687742939995b77bc2a052ae17a4957958594d` |
| `PixelifySans.ttf` | Pixelify Sans (variable, wght) | display (midnight-city) | https://github.com/google/fonts/raw/main/ofl/pixelifysans/PixelifySans%5Bwght%5D.ttf | `9ba86cd010a4de309d263ceff8e8044092c9db7efda869620cb9ff1c4389e8a5` |
| `Silkscreen-Regular.ttf` | Silkscreen | display (terminal-brutalist) | https://github.com/google/fonts/raw/main/ofl/silkscreen/Silkscreen-Regular.ttf | `c845473330b94c2079ce9af01c51ac8ba2d99c24f4d14c039843bbb8e642ebd8` |
| `Silkscreen-Bold.ttf` | Silkscreen Bold | logo weight (spare) | https://github.com/google/fonts/raw/main/ofl/silkscreen/Silkscreen-Bold.ttf | `768476aa712d4f5c3e18d3bce80f980a8bd3f72b7094d22ec5e768df3acfed61` |
| `ShareTechMono-Regular.ttf` | Share Tech Mono | **v1 blueprint client: the one UI face** (all map labels, rail, cards) | https://github.com/google/fonts/raw/main/ofl/sharetechmono/ShareTechMono-Regular.ttf | `9ceab1f87414829af259c0f537573ae03ef7dd3147c0b27a36a1a0beb6732677` |
| `FiraCode-Regular.ttf` | Fira Code (variable, wght) | mono (both packs) — "real probe output" lines | https://github.com/google/fonts/raw/main/ofl/firacode/FiraCode%5Bwght%5D.ttf | `9335b082b3c7850d98a64b584f3417f65355f3471278bb5eeb8c6c0e8657aeeb` |

Fetched 2026-11-30. All files verified as TTF (magic `00010000`); total
~575 KB, committed to the repo (small enough that a .gitignore exclusion
would save nothing useful; the repo already ships ~3 MB of mockup PNGs).

## Fallback
`StylePack.font(key)` resolves each manifest family to
`game/assets/fonts/<family>.ttf`. When the file is missing or fails to load,
it returns **Godot's built-in fallback font** (`ThemeDB.fallback_font()`)
rather than failing — i.e. the built-in UI face, which is a monospace
default. Terminal (ssh) mode never loads font files at all: it renders
ASCII/box-drawing characters and is font-independent by construction.

## v1 blueprint client
The v1 client (`game/scripts/ui/palette.gd`, `Palette.font()`) uses **Share Tech
Mono** (OFL 1.1, Carrois Type Design; licence text in
`game/assets/fonts/ShareTechMono-OFL.txt`) for every string it draws. All UI text
is plain ASCII (icons such as checks, bugs and chests are drawn procedurally),
so no tofu glyphs can appear. If the file fails to load, it falls back to
`FiraCode-Regular.ttf`, then to `ThemeDB.fallback_font`.
