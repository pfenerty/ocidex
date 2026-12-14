# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users

Platform and security engineers who triage vulnerabilities, compare image versions, and check what their clusters run, during reviews and incidents. Secondary audiences (developers, compliance) are not confirmed.

## Product Purpose

OCIDex keeps every SBOM of an organization's container images and software, and tells them what is in them, what changed between versions, what is vulnerable today, and what is running in their clusters. Success: an engineer answers "what do we ship, and what do we run?" without rescanning or stitching tools together.

## Positioning

Two claims together: (1) every SBOM version is kept and diffable, and vulnerabilities are re-matched daily so a new CVE appears on an image scanned months ago with no rescan; (2) cluster-reported running state is joined to that history, showing how much of what runs is assessed. It is also self-hostable and open, with API, CLI and MCP (for agents) access.

## Operating Context

Self-hosted on Kubernetes (Helm, operator). SBOMs come from registry scanning, CI, the CLI or the API (CycloneDX JSON). Workflows: browse artifacts, changelog and diff between versions as a dependency tree, vulnerability views (grype database), cluster coverage, package/version/license search. Access is by namespaces, five roles, GitHub or any OIDC provider, and scoped API keys.

## Capabilities and Constraints

- Frontend is SolidJS + Vite + Tailwind; UI changes must pass the repo's design contract tests (badges, buttons, cards, color semantics, contrast, focus rings, fonts).
- Terminology: artifact, SBOM, enrichment, diff, namespace, cluster coverage.
- Docs site (`site/`) is a separate surface from the app UI.

## Brand Commitments

Tagline: "Know what you ship, and what you run." Existing brand assets are guarded by `web/src/brandAssets.test.ts`.

Personality: mostly function, with a quiet Pokémon motif (user confirmed). The app already carries Pokédex-style entry numbers ("Artifact № 001") and a "shiny" token for clean results. The motif stays present but quiet and never competes with data. Dark theme is primary; light is secondary. The current look is the incumbent identity to evolve, not an anti-reference. Wanted: a comprehensive overhaul, with the artifact page, vulnerabilities and clusters first. Version deltas (changelog) must not dominate the app outside the changelog itself.

Anti-goals: generic dark SaaS (neon accent, glow, gradients on near-black); losing density or scannability.

## Evidence on Hand

Real screenshots in `site/src/assets/screenshots/`; a runnable demo (`make demo`, user `demo-admin`). No testimonials or benchmarks exist; do not fabricate.

## Product Principles

- Truth over polish: show what is known, what is assessed, and what is not.
- Posture first, change second: what an image is and whether it is safe leads; version deltas live in the changelog and never dominate other surfaces.
- Dense, scannable data for expert users; no marketing in the app.
- Every claim is traceable to a source (SBOM, data source, attribution).

## Accessibility & Inclusion

WCAG 2.1 AA.
