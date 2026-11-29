---
name: homelab-fleet
description: Calm Operate-mode homelab launchpad and schema-driven infrastructure control plane.
colors:
  primary-sky: "#38bdf8"
  primary-sky-light: "#0369a1"
  canvas-dark: "#09090b"
  surface-dark: "#18181b"
  surface-subtle-dark: "#111114"
  border-dark: "#27272a"
  text-dark: "#f4f4f5"
  muted-dark: "#a1a1aa"
  canvas-light: "#f8fafc"
  surface-light: "#ffffff"
  surface-subtle-light: "#f1f5f9"
  border-light: "#e2e8f0"
  text-light: "#0f172a"
  muted-light: "#475569"
  status-good-dark: "#6ee7b7"
  status-good-light: "#065f46"
  status-warn-dark: "#fcd34d"
  status-warn-light: "#92400e"
  status-bad-dark: "#fda4af"
  status-bad-light: "#9f1239"
  status-info-dark: "#7dd3fc"
  status-info-light: "#075985"
typography:
  headline:
    fontFamily: 'ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif'
    fontSize: "1.25rem"
    fontWeight: 600
    lineHeight: 1.4
    letterSpacing: "-0.015em"
  title:
    fontFamily: 'ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif'
    fontSize: "1rem"
    fontWeight: 600
    lineHeight: 1.4
  body:
    fontFamily: 'ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif'
    fontSize: "0.875rem"
    fontWeight: 400
    lineHeight: 1.5
  label:
    fontFamily: 'ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif'
    fontSize: "0.75rem"
    fontWeight: 500
    lineHeight: 1.35
  code:
    fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace'
    fontSize: "0.75rem"
    fontWeight: 400
    lineHeight: 1.45
    fontFeature: '"tnum"'
rounded:
  sm: "4px"
  md: "6px"
  lg: "8px"
  xl: "12px"
  full: "9999px"
spacing:
  xs: "4px"
  sm: "8px"
  md: "12px"
  lg: "16px"
  xl: "24px"
components:
  button-primary:
    backgroundColor: "{colors.primary-sky-light}"
    textColor: "{colors.surface-light}"
    typography: "{typography.label}"
    rounded: "{rounded.md}"
    padding: "6px 12px"
  button-secondary:
    backgroundColor: "{colors.surface-dark}"
    textColor: "{colors.text-dark}"
    typography: "{typography.label}"
    rounded: "{rounded.md}"
    padding: "6px 12px"
  button-confirm:
    backgroundColor: "{colors.status-good-light}"
    textColor: "{colors.surface-light}"
    typography: "{typography.label}"
    rounded: "{rounded.md}"
    padding: "6px 12px"
  card-surface:
    backgroundColor: "{colors.surface-dark}"
    textColor: "{colors.text-dark}"
    rounded: "{rounded.xl}"
    padding: "16px"
  input-field:
    backgroundColor: "{colors.surface-subtle-dark}"
    textColor: "{colors.text-dark}"
    typography: "{typography.body}"
    rounded: "{rounded.md}"
    padding: "6px 10px"
  chip-filter:
    backgroundColor: "{colors.surface-dark}"
    textColor: "{colors.muted-dark}"
    typography: "{typography.label}"
    rounded: "{rounded.full}"
    padding: "4px 12px"
---

# Design System: homelab-fleet

## Overview

**Creative North Star: "The Calm Control Rack"**

`homelab-fleet` is an Operate-mode interface built for daily homelab access and high-consequence infrastructure planning. The landing surface stays quiet and immediate: neutral slate and zinc containers frame crisp service launch cards with real observed status badges, while physical rack geometry, typed node wiring, preflight plans, dead-man rollback controls, and zero-secret USB provisioning stay one keystroke (`[`) away in an expandable operator sidebar.

Every surface trades ornamentation for legibility and predictability. Fixed rem typography, tabular numeric alignment on ports, IPs, U-slots, and countdowns, full-perimeter semantic borders, and flash-free dark/light parity let operators trust every control at a glance without hunting through visual noise.

**Key Characteristics:**
- Neutral layered zinc (dark) and slate (light) surfaces with a single crisp sky-blue accent reserved for selection, links, focus rings, and topology wiring.
- Strictly semantic status tones (emerald, amber, rose, sky, neutral) that always pair tint, border, text contrast (WCAG AA+), and explicit label.
- Flat structural elevation using hairline 1px borders and subtle background stepping rather than ambient drop shadows.
- Schema-driven forms and inspectors generated directly from backend Pydantic JSON Schema (`x-ui`) with zero parallel form definitions.

## Colors

The palette is restrained and dual-theme first, pairing near-black zinc surfaces in dark mode with cool off-white slate surfaces in light mode, unified through `--fleet-*` CSS custom properties.

### Primary
- **Signal Sky** (dark accent / light accent): Active links, topology edge curves, selection highlights, `:focus-visible` outlines, caret color, and primary planning actions.

### Neutral
- **Obsidian Rack / Paper Slate** (`--fleet-bg`): Root page canvas supporting long sessions without glare.
- **Chassis Surface / Crisp Card** (`--fleet-surface`): Primary card, sidebar, header, and modal-free inspector container background.
- **Recessed Bay / Soft Well** (`--fleet-surface-subtle`): Input backgrounds, node canvas viewport, preformatted bundle previews, and unassigned switch port wells.
- **Hairline Divider** (`--fleet-border`): 1px structural boundaries separating cards, table rows, socket strips, and sections.
- **Primary & Secondary Ink** (`--fleet-text`, `--fleet-muted`): High-contrast body copy and subdued operational metadata maintaining >=4.5:1 AA contrast in both themes.

### Semantic Status
- **Verified Emerald** (`--fleet-good-*`): Online observed services, live rack blades, input sockets, confirmed commits, and ready plans.
- **Caution Amber** (`--fleet-warn-*`): Degraded health, high-risk warnings, minted approval receipts, armed dead-man rollback countdowns, and profile overrides.
- **Critical Rose** (`--fleet-bad-*`): Blocked plans, `control_plane_critical` steps, inline validation errors, and destructive rollback/reset actions.
- **Planned Sky** (`--fleet-info-*`): Planned blade bays, active layer filters, output sockets, wired switch ports, and inherited profile layers.

### Named Rules
**The Restrained Signal Rule.** Primary accent and semantic colors appear only on active selections, primary actions, interactive sockets, and live status indicators—never as decorative page backgrounds or inactive chrome.

**The Dual-Theme Parity Rule.** Every surface, border, badge, and browser primitive (`caret-color`, `::selection`, `:focus-visible`) binds to `--fleet-*` custom properties so toggling between dark and light never leaves orphaned contrast failures.

## Typography

**Body & UI Font:** System sans stack (`ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif`)
**Code & Telemetry Font:** System monospace stack (`ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace`) with tabular numerals (`.figures` / `font-variant-numeric: tabular-nums`)

**Character:** Familiar, disciplined, zero-latency system typography sized on a tight fixed rem scale so dense infrastructure tables, rack slots, and field diffs stay calm and scannable at desktop and mobile DPIs.

### Hierarchy
- **Headline** (600, 1.25rem / 20px, 1.4 line-height, -0.015em tracking): Top-of-view page titles (`Services`, `Metrics`, `Physical Rack Map`, `Node Canvas`, `Plan & Apply`, `Profiles, Mixins & USB Provisioning`).
- **Title** (600, 1rem / 16px, 1.4 line-height): Rack container headings and primary card titles.
- **Section Heading** (600, 0.875rem / 14px, 1.4 line-height): Inspector titles, staged draft lists, and panel headers.
- **Body** (400, 0.875rem / 14px, 1.5 line-height, `text-wrap: pretty`): Short operational subtitles, help text, and empty-state guidance constrained to readable prose widths (`max-w-prose`).
- **Label** (500–600, 0.75rem / 12px, 1.35 line-height): Buttons, badges, form labels, filter chips, and uppercase micro-headers (`0.75rem`, `tracking-wider`).
- **Code & Figures** (400–600, 0.75rem / 12px, monospace, `tabular-nums`): Node IDs, IP addresses, ports, VLANs, U-slots, SHA-256 prefixes, diff lines, and live dead-man countdowns.

### Named Rules
**The Honest Monospace Rule.** Monospace is used strictly for real identifiers, addresses, ports, hashes, diffs, and config previews—never as stylistic decoration on ordinary prose or button labels.

**The Tabular Telemetry Rule.** Every numeric counter, port number, U-slot, duration, and countdown uses `.figures` (`tabular-nums`) so live WebSocket updates and countdown ticks never cause horizontal jitter.

## Layout

- **Application Shell:** Full-height flex shell with a slim persistent top bar (`px-4 py-3`, 1px bottom border) and a default-collapsed 240px (`w-60`) left operator sidebar. Below `768px` (`md`), the sidebar renders as a fixed off-canvas drawer with a dismissible dark scrim and auto-closes on view selection.
- **Content Measure:** Standard views center inside `max-w-5xl` (1024px) or `max-w-6xl` (1152px) containers with `24px` (`p-6`) main padding and `16px–24px` vertical section gaps.
- **Grids:** Dashboard service cards use a responsive `1 -> 2 -> 3` column grid (`gap-4`); Rack Map splits U-units and Blade Chassis `1 -> 2` columns at `1024px` (`lg`) with switch faceplates stepping `3 -> 6 -> 12` columns across mobile, tablet, and desktop; Node Canvas pairs a scrollable `min-h-[30rem]` (`72vh`) graph stage with a fixed `22rem` right inspector panel on desktop.

## Elevation & Depth

`homelab-fleet` is flat by default. Spatial separation comes from background stepping (`--fleet-bg` -> `--fleet-surface` -> `--fleet-surface-subtle`) and crisp 1px `--fleet-border` hairlines rather than drop shadows.

### Shadow Vocabulary
- **Active Node Focus** (`shadow-lg`): Applied exclusively to the currently selected node card on the Node Canvas so it lifts subtly above adjacent wire curves.
- **Mobile Drawer Scrim** (`shadow-xl`): Applied only to the fixed mobile navigation drawer over a 40%-opacity black backdrop scrim.

### Named Rules
**The Flat-By-Default Rule.** Cards, forms, panels, and buttons carry zero drop shadow at rest. Elevation appears only for overlay drawers and active canvas selection.

## Shapes

Corners follow a disciplined four-step geometric scale:
- **Compact chips & inline pills (`4px` / `rounded`):** Switch port tiles, socket wire pills, SVG edge label pills, and inline action buttons.
- **Controls & inputs (`6px` / `rounded-md`):** Standard buttons, text inputs, selects, and inline alert/status banners.
- **Nested tiles & canvas nodes (`8px` / `rounded-lg`):** Rack U-unit rows, blade bay cells, node canvas cards, and disclosure panels.
- **Primary containers (`12px` / `rounded-xl`):** Service cards, rack cards, plan review panels, live execution panels, and the canvas stage.
- **Filter pills (`9999px` / `rounded-full`):** Category filter chips and status badges.

## Components

Every interactive component ships complete default, hover, `:focus-visible`, active/pressed (`aria-pressed`), and disabled (`disabled:opacity-50 disabled:cursor-not-allowed`) states with crisp `150ms` transitions that collapse under `prefers-reduced-motion: reduce`.

### Buttons
- **Shape:** Medium rounded rectangle (`6px` radius), `12px` horizontal / `6px` vertical padding, `12px` medium/semibold sans text.
- **Primary Action:** Deep sky fill (`#0369a1`) with white text (`Run fleet plan`, `Save node to draft`, `Preview USB Bundle`).
- **Confirm / Commit Action:** Emerald fill (`#047857`) with white text (`Apply Plan`, `Confirm Reachability & Commit`, `Mint Live USB Bundle`).
- **Secondary / Outline:** Surface background with 1px `--fleet-border`, subtle border darkening on hover (`Menu`, `Probe fleet`, `Clone live blade to planned bays`, `Inspect provenance`).
- **Warning / Danger Outline:** Tinted semantic fill and full border (`--fleet-warn-*` for `Mint Approval Token` / `Revoke Token`; `--fleet-bad-*` for `Rollback Now` / `Remove` / `Reset Enrollment`).

### Chips
- **Style:** Full-pill (`9999px`) category filter buttons (`aria-pressed`) and compact status badges combining semantic background, 1px border, and AA contrast label.

### Cards / Containers
- **Corner Style:** `12px` radius (`rounded-xl`) with 1px full perimeter border (`--fleet-border`) on `--fleet-surface` background and `16px–20px` internal padding.
- **Status Panels:** Live execution runs and dead-man countdown alerts use full perimeter semantic borders (`--fleet-warn-border` / `--fleet-info-border`), never one-sided accent bars on rounded containers.

### Inputs / Fields
- **Style:** `6px` radius, 1px `--fleet-border`, recessed `--fleet-surface-subtle` fill, `2px solid var(--fleet-accent)` `:focus-visible` outline with `2px` offset.
- **SchemaForm Composition:** Renders text, numeric (`.figures`), select (`enum_labels`), checkbox, comma-array (with inline blur sanitization notices), composite `SecretRef` (`provider` select + monospace `ref` input), `visible_if` conditional fields, grouped sections, and collapsible advanced toggles directly from backend JSON Schema.

### Navigation
- **Style:** Top utility bar with Menu toggle (`[` shortcut), workspace slug, live/reconnecting pill, and theme switcher; collapsible left navigation rail highlighting active view with `aria-current="page"` and neutral tinted active pill.

### Node Canvas, Rack Faceplate & Telemetry
- **Node Canvas:** Zoomable (`Fit`, `75%`, `100%`) topology stage with layer lenses (`all`, `physical`, `network`, `apps`), collision-avoiding cubic Bezier edge labels, 20px grid-snapped drag-and-drop node repositioning on active drafts, and interactive socket-to-socket click-to-wire pills (`out:*` -> highlighted compatible `in:*`) paired with a schema-driven edge inspector (including `cloudflare_route` public DNS edges).
- **Rack Faceplate:** Semantic ARIA lists (`role="list"`) for U-units, blade chassis grids (`truenas-r{row}-c{col}` with dashed borders for planned bays and emerald borders for live blades), and responsive 24-port UniFi switch port grids annotating shared host+BMC NC-SI links (`+ BMC (shared)` / `+ BMC (failover)`).
- **Metrics, Specs & Sparklines:** Versioned, dated neofetch-style `NodeSpecsPanel` cards at the top of `MetricsView` (canonical SHA-256 hardware/OS specs with live Memory/Disk/Uptime readouts and an expandable inline revision history drawer with field diffs and click-to-inspect historical snapshots persisted in `node_specs_history`), paired with a responsive `1 -> 2` column Grafana-style SVG chart grid for dynamic telemetry (`15m`/`1h`/`6h`/`24h` windows, node and metric filters, dashed horizontal gridlines, Y-axis units, hover crosshair readout, and `.figures` `Last / Avg / Min / Max` summary strip backed by `metrics.sqlite` and `GET /metrics`), plus restrained inline sparklines, dual `Local` / `Public` launch buttons, and an expandable inline `Capabilities` drawer on `DashboardView` service cards.

## Do's and Don'ts

### Do:
- **Do** derive every new configuration, node, and edge form from backend Pydantic JSON Schema via `<SchemaForm>` rather than hand-coding parallel inputs.
- **Do** apply `--fleet-*` CSS custom properties on all text, borders, surfaces, and status banners so both dark and light themes preserve >=4.5:1 AA contrast.
- **Do** keep tabular numerals (`.figures`) on all IP addresses, ports, VLANs, U-slots, and live execution timers.
- **Do** use semantic HTML landmarks, native `<button>` controls (never nested interactive buttons), and `role="alert"` / `role="status"` live feedback regions.

### Don't:
- **Don't** add eyebrow/kicker labels above headings, gradient text, decorative glow shadows, or one-sided accent bars on rounded boxes.
- **Don't** expose operator power tools on the default landing screen before the user toggles the sidebar (`Menu` or `[`).
- **Don't** render modal dialogs for routine inline workflows (draft creation, USB minting, or edge wiring) when inline panels or `<details>` disclosures work cleanly.
- **Don't** render raw URLs without `safeHttpUrl()` validation or display resolved secret material anywhere in the DOM.
