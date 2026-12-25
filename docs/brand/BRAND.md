# ChaosTerminal Identity — Caliber Design System v2.0

**ChaosTerminal** (*by [Automatest](https://www.automatest.org/)*) uses the **Caliber Design System v2.0** (`data-geometry="caliber-v1"`), synced byte-for-byte with `AutomatestHQ/chaos-engine#1270` and `automatest-brain/brand/automatest/logos/caliber-v1/`.

The **ChaosTerminal** emblem is a pure-symbol `>_` machined prompt mark: an **Anodized Titanium (`#526378`)** upper chevron blade, an air-gapped **Deep Navy (`#00335C`)** lower chevron blade, and a **Cyber Garnet (`#C4162A`)** chamfered `_` live block cursor on a universal **Calm Canvas (`#FFFFFF`)** tile (`0%` `#005596` Sapphire, `0%` legacy hexes, `0` embedded text).

## Color-Partition Law (Binding)

| Token | Hex | Role |
| :--- | :--- | :--- |
| Calm Canvas | `#FFFFFF` | Universal opaque icon tile (`1px #CBD5E1` keyline on light pages) |
| Tile Keyline | `#CBD5E1` | Light-surface tile keyline and subtle stroke |
| Deep Navy | `#00335C` | Lower `>` chevron blade and light-surface wordmark |
| Cyber Garnet | `#C4162A` | Chamfered `_` live block cursor (AI signature) |
| Anodized Titanium | `#526378` | Upper `>` chevron blade |
| Stealth Obsidian | `#0F172A` | Dark lockup and diagram canvas |

Forbidden in all `ChaosTerminal` brand/icon assets: `#005596` (Krypton Sapphire, exclusive to SHAFT/Automatest) and legacy `#06080D`, `#10141C`, `#FF3B4D`.

## Asset Registry

- [`symbol-primary.svg`](symbol-primary.svg) · [`symbol-light.svg`](symbol-light.svg) · [`symbol-dark.svg`](symbol-dark.svg)
- [`lockup-light.svg`](lockup-light.svg) · [`lockup-dark.svg`](lockup-dark.svg)
- [`favicon.svg`](favicon.svg) · [`favicon-dark.svg`](favicon-dark.svg)
- [`play-store-512.png`](play-store-512.png) — opaque `512x512` `#FFFFFF` RGB Play Store raster
- [`brand-manifest.json`](brand-manifest.json) — SHA-256 parity manifest for SVGs, Play Store PNG, and Android drawables
- Android adaptive icon (`android-app/src/main/res/`): `108x108dp` `#FFFFFF` background, `0.0703125` foreground at `(18, 18)` (`r_max = 29.33dp < 33dp`), `#000000` monochrome silhouette, `24dp` `#FFFFFF` status-bar glyph, and `24dp` Calm-Canvas tile for Pairing/Drawer UI.
