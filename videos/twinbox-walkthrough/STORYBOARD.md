---
title: "TwinBox — Full Product Walkthrough"
workflow: product-launch-video
mode: autonomous
format: 1920x1080
duration: 64
music: none
---

## Video direction

- Ground: `#090d14` obsidian solid canvas with subtle emerald/sky localized radial glows and drifting 64px architectural grid.
- Typography: High-contrast system sans display (64–96px) + monospace terminal/metadata accents (20–26px), zero missing font faces, WCAG AA contrast across every element.
- Pacing: 8 focused chapters (7–9s each), alternating kinetic statements with real retina TwinBox Studio UI captures and live animated callout highlights.

## Frames

1. `00-hook` (0–7s, `animated`): The Agent QA Wall — static mocks lie, live accounts blow up; introduce TwinBox (Local-First • Apache-2.0 • Dual Edition).
2. `01-sandbox` (7–15s, `animated`): One command (`twinbox up --studio`) boots stateful GitHub, Slack, Stripe & Linear twins over REST + MCP (`assets/screens/studio-traces-ts.png`).
3. `02-chaos-injection` (15–24s, `animated`): Live chaos & indirect prompt-injection defense — `429 INJECTED`, `PROMPT INJECTION`, and `MCP stripe_create_refund DENY 403` (`assets/screens/studio-traces-ts.png`).
4. `03-policy-guard` (24–33s, `animated`): Test once, enforce everywhere — unified `finance-guard.yaml` grades offline scenarios and powers live `twinbox guard` MCP proxy (`assets/screens/studio-policy.png`).
5. `04-sqlite-diff` (33–41s, `animated`): Sub-5ms SQLite snapshot, row-level State Diff Explorer, and instant baseline rollback (`assets/screens/studio-state-diff.png`).
6. `05-spec-compiler` (41–49s, `animated`): Spec-to-Twin Compiler turns any OpenAPI 3.x or MCP manifest into a live SQLite-backed twin (`assets/screens/studio-compiler.png`).
7. `06-dual-edition` (49–57s, `animated`): Edition 1 (TypeScript/Node) vs Edition 3 (12MB Go Single Binary) side-by-side with 12/12 conformance parity (`assets/screens/studio-traces-ts.png`, `assets/screens/studio-traces-go.png`).
8. `07-open-core-cta` (57–64s, `animated`): Open-Core Apache-2.0 locally forever, TwinBox Cloud for 50+ enterprise twins & 100x CI fleets (`assets/screens/studio-cloud.png`).
