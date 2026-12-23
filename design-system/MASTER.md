# Watchpost design system (master)

Direction: cyber-deck HUD, Real-Time/Operations pattern, cyan-on-navy instead of
matrix green. Everything below is the source of truth for pages in this repo.

## Tokens

| Token | Value | Use |
|---|---|---|
| `--bg` | `#04070d` | page background |
| `--panel` | `#0a111f` | card and panel fill |
| `--line` | `#16324a` | hairline borders, grid |
| `--cyan` | `#35e7ff` | primary accent, active state, live data |
| `--mag` | `#ff3d81` | alert, destructive, hot spikes |
| `--amber` | `#ffb454` | warning, stale |
| `--green` | `#3ff0a8` | healthy, up |
| `--text` | `#c8d6e5` | body text |
| `--dim` | `#5a7186` | labels, metadata |

## Type

- Mono everywhere: `ui-monospace, "SF Mono", "Cascadia Mono", Menlo, Consolas, monospace`.
- Micro labels: 10-11px, uppercase, `letter-spacing:.12em`, color `--dim`.
- Numbers: tabular-nums, numerals not words.
- No webfonts. No CDN. The page must work with no network at all.

## Texture

- Background: 40px grid lines at low alpha, one soft radial glow top-right.
- Scanline overlay at ~6% opacity, `pointer-events:none`.
- One slow scan sweep across the viewport; stop it under `prefers-reduced-motion`.
- Panels: 1px border, cyan corner brackets on the top-left and bottom-right.
- LEDs: 8px dots with a 6px glow; pulse only while live.

## Motion and states

- Transitions 150-250ms. No bounce.
- Hover: background lift, never size change that moves neighbors.
- Focus-visible: 2px cyan outline, offset 2px, always.
- Wall mode: 15s scene carousel, big type, no chrome, `Esc` exits.

## Themes

Four palettes, cycled by the THEME button (top bar) or `?theme=` query param.
The accent variable `--cyan` carries the theme identity; charts read tokens via
`getComputedStyle` at render time, so a theme swap re-renders cleanly. State
persists in `localStorage` key `wp-theme`.

| Theme | Accent | Feel |
|---|---|---|
| deck | cyan `#35e7ff` | default cyber-deck navy |
| phosphor | amber `#ffb454` | warm CRT console |
| arctic | pale blue `#9fd0ff` | cold, calmer |
| nightfire | magenta `#ff3d81` | high alert |

## Interactions (mockup)

- Boot overlay types 5 status lines, ~1.6s. Skips on reduced-motion or
  `?noboot`; `Esc` or a click dismisses it.
- View change fades the content block up 6px; timeline rows rise with a
  staggered delay capped at 250ms.
- Trends chart: dashed grid lines, y-axis counts, per-day column groups that
  dim when the chart is hovered and brighten under the cursor.
- Archive headers sort on click (second click flips direction).
- Actor chips on cards and actor table rows filter the timeline by that actor.
- Clicking the top-bar clock toggles absolute UTC vs relative age.
- Wall mode shows scene-position segments across the bottom; the active scene
  glows. Exit sits bottom-right, clock top-right, they must not overlap.

## v3 operations terminal (2026-12-23)

Files split: web/index.html shell, web/app.css, web/app.js. Still zero network
calls; the world map is an embedded dot grid (Natural Earth land, 140x70, no
tiles, no CDN). Views: OPS DECK (three-panel: live stream, situation map,
THREATCON + priority questions), SITUATION (full map, range rings, category +
domain filters), CHRONOLOGY, TRENDS, ACTORS (+ relationship map), FEEDS
(registry with expandable rows, signal traces), STATUS (KPI strip, incident
strip, telemetry, freshness), ARCHIVE, WALL. THREATCON is a deterministic
0-10 composite; priority questions answer YES / NO / UNKNOWN with evidence.
Domains: cyber, geo, net, sensor - one event model, docs/ARCHITECTURE.md.
Themes: five, nv is night-vision phosphor green.

## Hard rules

- Render all feed text through `textContent` only. Hostile text cannot inject script.
- No emoji as icons; inline SVG only.
- Touch targets 44px minimum; nav becomes a bottom bar under 720px.
- Contrast: body text 7:1 on panel, labels 4.5:1 minimum.
- Reduced motion: kill sweep, pulses, carousel autoplay; show first scene.
