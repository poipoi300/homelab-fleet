# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users

- **Primary operator:** A technical homelab owner managing a personal multi-machine home network (`192.168.2.0/24`) from their Arch Linux workstation (`workstation-1.home.arpa`), a local LAN browser, or remote SSO behind Caddy and Authelia.
- **Secondary workflow (assisted automation):** Local CLI commands (`homelab-fleet plan|approve|apply`) and policy-gated MCP agents operating under strict capability tiers (`read_only`, `plan_only`, `apply_safe`, `full_operator`).

## Product Purpose

`homelab-fleet` unifies daily homelab access and safe infrastructure management in one API-first control plane. For everyday use, it opens to a calm service card launchpad with real status badges and direct links. Behind a default-hidden operator sidebar, it provides a physical rack map, a layered typed node canvas, a deterministic `fleet plan` simulator with control-plane reachability safety, layered profile inheritance with provenance, and zero-secret USB provisioning.

Success means the operator can launch everyday apps in one click without visual clutter, clone blade profiles across rack slots safely, and review or approve risky network changes without risking accidental LAN lockout.

## Positioning

Unlike standalone bookmark dashboards (no real infrastructure graph), static IaC scripts (no live visual topology or rack awareness), or direct hardware tweaks (no reachability guardrails), `homelab-fleet` derives its WebUI forms, validation, OpenAPI client, and MCP tool catalog from one self-describing typed service registry. Every infrastructure change passes through a staged draft, physical underlay reachability analysis, and explicit human approval for high-risk or spine changes.

## Operating Context

- **Real LAN layout:** `.1` gateway, `.2` lightweight Ubuntu brain (Docker Compose for Caddy, Authelia, Bitwarden; bare-metal WireGuard for low-latency game streaming), `.3` Raspberry Pi running Pi-hole DNS, `.4`/`.5` live TrueNAS SCALE blade (`truenas-r1-c1`) plus IPMI, planned clones `truenas-r1-c2`, `r2-c1`, `r2-c2` with paired BMCs (`.6`–`.11`), `.20` UniFi managed switch, and `.50` `workstation-1.home.arpa` workstation (SillyTavern, ComfyUI, `forge-dashboard`, T3 Code `manual_only`).
- **Companion tools:** `forge` / `forge-dashboard` own repo quality gates and project manifests; `arcus` owns Arch (`pacman`) and Phase 3 Ubuntu/Debian (`apt`) package/dotfile convergence (never TrueNAS SCALE immutable host roots); T3 Code owns coding/agent threads and compute worker load balancing.
- **Surface mode:** Operate mode. Precision, scanability, predictable controls, restrained color semantics, and fast task completion outrank marketing ornamentation.

## Capabilities and Constraints

- Default landing screen is the Service Card Grid; the operator sidebar starts hidden and toggles via Menu or `[`.
- Schema-driven UI components (`SchemaForm`, `SchemaView`) follow `forge-dashboard`'s `x-ui` JSON Schema pattern with zero parallel frontend form definitions.
- Plaintext credentials are forbidden across topology graphs, drafts, WebSocket patches, audit logs, and USB media; credentials use `SecretRef` pointers or single-use enrollment tickets.
- Phase 1 commits desired state (`desired_state_commit_only`); Phase 2 adds live hardware drivers and dead-man rollback execution.
- UI polish, visual tokens, and future `DESIGN.md` capture follow the `impeccable` Operate-mode workflow (`PRODUCT.md` -> `DESIGN.md` -> `/impeccable polish`, `/impeccable audit`, and `impeccable detect`).

## Product Principles

1. **Calm launchpad first, power tools on demand.** Keep the default landing view uncluttered and immediate; reveal rack, canvas, planning, and provisioning tools inside the expandable sidebar.
2. **Never strand the control plane.** Model real physical underlay connectivity and refuse edits that cut off the hub, switch, DNS, or operator workstation.
3. **One typed schema drives UI, API, and MCP.** Generate forms, TypeScript types, and MCP tool schemas directly from backend Pydantic descriptors.
4. **Zero inline secrets everywhere.** Reject credential strings at model boundaries and emit zero-secret USB bootstrap bundles.
5. **Restrained Operate-mode craft.** Favor crisp alignment, tabular numerals, clear focus states, dark and light parity, and consistent affordances over decorative effects.

## Accessibility & Inclusion

- Semantic HTML landmarks, ARIA lists for rack bays and switch faceplates, `role="alert"` / `role="status"` feedback regions, keyboard shortcuts (`[`) that yield to focused form inputs, visible `:focus-visible` outlines, and WCAG AA contrast across both light and dark themes.
