# Live Trace Icon Family (`ergondev/*`)

Canonical animated SVG and raster PNG icon assets for the 12 active `ergondev/*` repositories, using the approved **A. Live Trace** visual direction and **arch over crates** mark for `agent-depot`.

## Layout

- `svg/<project>/<state>.svg`: 128×128 standalone self-contained animated SVGs (`idle`, `thinking`, `success`, `error`), with embedded CSS animations and `prefers-reduced-motion: reduce` support.
- `svg/<project>/<state>.small.svg`: 32×32 simplified cut for small UI surfaces (16–32 px).
- `png/<project>-<size>.png`: Transparent raster PNG renders at `16`, `32`, `128`, and `512` px.

## Projects

- `ergon`
- `agent-codemode`
- `agent-compaction`
- `agent-depot`
- `agent-dots`
- `agent-foundry`
- `agent-gateway`
- `agent-guard`
- `agent-resource`
- `agent-router`
- `agent-surfaces`
- `agent-toolset`

## States

- `idle`: Gentle 4.8 s core breathe, soft glow, and ambient lead-trace drift.
- `thinking`: 1.2 s active core beat, running trace pulses, and terminal pings.
- `success`: Green confirmation transition with closing terminal caps and expanding halo.
- `error`: Fault highlight on the broken trace with attention blink and core knock.
