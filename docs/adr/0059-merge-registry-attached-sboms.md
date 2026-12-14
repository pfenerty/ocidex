---
status: "accepted"
date: 2026-12-06
decision-makers: Patrick Fenerty
---

# Merge registry-attached SBOMs into image scans

## Context and Problem Statement

A registry scan runs syft's image catalogers over the image filesystem (`engine.SyftScanner`).
Those catalogers find packages through what is left on disk: package databases (apk, dpkg,
rpm), manifests and lockfiles (`node_modules/*/package.json`), and metadata the linker embeds
in a binary (Go buildinfo). An image whose dependencies were compiled into its artifacts and
whose metadata was discarded looks empty.

`ghcr.io/pfenerty/ocidex-web` shows this. Its SBOMs list the 23 apk packages of the nginx base
and nothing else. The SolidJS app and its six runtime npm packages are one 514 KB Vite chunk
(`/srv/assets/index-*.js`). Measured on a fresh build:

* The chunk holds no version string for any of the six packages and no license banners.
  Bundling erased both.
* A source map (not shipped by default) names the packages through `sources` paths such as
  `../../node_modules/solid-js/dist/solid.js`, but carries no versions.

So nothing in the image identifies the npm dependencies. Any frontend built with Vite,
webpack, esbuild or rollup and served as static files has the same gap, and the result looks
like a correct empty one. Vulnerability matching (ADR-049) never sees those packages.

The build knew them. BuildKit can attach an SBOM attestation to the image it pushes
(`--attest type=sbom`). Docker Official Images publish these attestations, and so do many
other projects. `cosign attest --type spdxjson|cyclonedx` and
OCI 1.1 referrers (`oras attach`) carry SBOMs the same way. OCIDex skips all of them today:
the catalog walk drops attestation manifests (`internal/scanner/catalog.go`), and the
provenance enricher (ADR-0032) reads attestations only for signing and SLSA provenance.

How should OCIDex find dependencies that an image no longer shows on disk, without each
image having to declare them in a form OCIDex specifically reads?

## Decision Drivers

* No per-image work. A workaround each image has to carry (one was tried in this repo and
  reverted) does not help with third-party images, which make up most of what OCIDex scans.
* Report what ships, not what was installed to build it. devDependencies, compilers and
  builder-image OS packages must not show up as shipped components.
* One CycloneDX document per image digest stays the scan's output, so ingest, vulnerability
  matching and diff/changelog (ADRs 0019–0021) don't change.
* A scan that can't see some dependencies must not look like one that found none.
* Best-effort. A missing, malformed or oversized attestation never fails a scan.
* Bounded cost. Attestations are controlled by the registry and get size caps, like the
  provenance enricher's `WithMaxLayerBytes`.

## Considered Options

* Merge registry-attached SBOMs into the scan
* Fingerprint bundles against a corpus of published npm packages
* Read source maps and license banners
* Enable syft's `sbom-cataloger` for SBOM files embedded in the image
* Per-image manifests: one `package.json` per bundled package, written at build time

## Decision Outcome

Chosen option: "Merge registry-attached SBOMs into the scan". It is the only option that
recovers versions, which a bundle no longer contains, and it needs nothing image-specific.
It works for every image whose builder attached an SBOM, using a convention BuildKit,
cosign and the Docker Official Images already follow. Images without an attestation still
get a coverage flag (rule M6) instead of a silent gap.

### Rule M1: discovery

For a scan of platform manifest `D` (expanded from index `I`, `ScanRequest.IndexDigest`),
the scanner gathers SBOM documents from:

1. **BuildKit attestation manifests.** These are entries of `I` annotated
   `vnd.docker.reference.type: attestation-manifest` with
   `vnd.docker.reference.digest: D`. Their layers are in-toto statements, and a layer is
   used when its `in-toto.io/predicate-type` is SPDX (`https://spdx.dev/Document`) or
   CycloneDX (`https://cyclonedx.org/bom`).
2. **Referrers of `D`, then of `I`.** The scanner uses the OCI 1.1 referrers API, falling
   back to the cosign tag `sha256-<hex>.att`. It takes DSSE/in-toto attestations with an
   SPDX or CycloneDX predicate, and plain SBOM artifacts (`application/spdx+json`,
   `application/vnd.cyclonedx+json`).

Sources are tried in this order, and every document found is used. Referrer lookup reuses
the provenance enricher's discovery code, moved to a package both can import (`internal/oci`),
because `internal/scanner` must not import `internal/enrichment`.

### Rule M2: decode with syft

Documents are decoded with syft's own format decoders (`syft/format`: SPDX JSON, CycloneDX
JSON) into syft packages. OCIDex adds no SBOM parser of its own. A document in any other
format is skipped and recorded (M7).

### Rule M3: merge, and the scan wins

Attestation packages are merged into the syft result before it is encoded, so the scan still
produces one document. A package is added only when the scan has no package with the same
purl type, namespace, name and version, ignoring qualifiers. When both have it, the scan's
copy is kept, because it carries layer and file evidence (ADR-0034) and the attestation's
copy does not. Packages without a purl are not merged, nor are `pkg:github` purls with a
subpath: those name a file in a repository (a Chainguard base image's melange recipes, such as
`brotli.yaml`), not a package.

### Rule M4: build-stage documents are never merged

A BuildKit final-stage document (SPDX name `sbom`) describes the image. All of its packages
are eligible.

A build-stage document (from `BUILDKIT_SBOM_SCAN_STAGE`, SPDX name `sbom-<stage>`) is never
merged. It is an installed-package scan of a filesystem that does not ship: it lists
devDependencies, the builder image's own tools and OS packages, and no lockfile view (see
"Spike findings"). Nothing in it says which packages a bundle kept, so no filter on it can
meet the "report what ships" driver. The scanner recognises such documents and skips them
without recording an error.

Referrer and cosign documents carry no stage information and are treated as final-stage
documents. A producer that bundles dependencies declares them by attaching an SBOM of its
production lockfile (for npm, `syft scan file:package-lock.json`, which omits
devDependencies) with `cosign attest` or `oras attach`. ocidex-web does this.

### Rule M5: provenance of merged components

Every merged package gets `syft:package:foundBy = attestation:<source>`, where `<source>` is
`buildkit`, `cosign` or `referrer`. It also gets
`ocidex:attestation:digest`, the digest of the manifest or layer it came from. `found_by`
is already stored and shown (ADR-0034, cataloger confidence), so components the producer
declared stay distinguishable from components OCIDex observed, without a schema change.

### Rule M6: coverage flag for unidentified JavaScript

After cataloging, the scanner looks at JavaScript files (`*.js`, `*.mjs`, `*.cjs`) of at
least 16 KiB that lie outside every directory a cataloged npm package came from. If any
exist and the final document has no npm component, the SBOM gets the property
`ocidex:coverage:unidentified-javascript` (file count and total bytes). The SBOM page and
the artifact list show it as "bundled JavaScript, dependencies unknown". It is a property,
not a component, so it never takes part in vulnerability matching.

### Rule M7: limits and failure

Each document is capped at 64 MiB (configurable) and fetched through the scanner's egress
policy and registry credentials. A fetch error, decode error, unsupported format or cap
overrun is logged, counted in a metric (`ocidex_scan_attestation_errors_total{reason}`) and
recorded as the SBOM property `ocidex:attestation:error`. The scan itself still succeeds with
whatever syft found.

### Rule M8: trust

Merged packages are the producer's claim. An unsigned attestation carries the same trust as
the image: attaching one to an index, or as a referrer, needs push access to the repository,
which already controls the image contents. Signature verification stays the provenance
enricher's job (ADRs 0032, 0037) and is not a precondition for merging. M5 keeps declared
components visible as declared.

### Consequences

* Good, because bundled frontend dependencies of any image with an SBOM attestation become
  components, and vulnerability matching covers them with no change to ingest or ADR-049.
* Good, because it works for third-party images. Docker Official Images already publish
  attestations.
* Good, because the remaining gap is visible (M6) instead of looking like a clean result.
* Bad, because coverage depends on producers. An image built without an attestation still
  shows no npm components, only the M6 flag.
* Bad, because BuildKit's stage scanning, the one producer-side mechanism that needs no
  extra build step, is unusable (M4). A bundling producer has to attach a lockfile SBOM.
* Bad, because a production lockfile lists declared dependencies, not what the bundler
  kept after tree-shaking. A package that is declared but never imported shows up anyway.
  This errs toward over-reporting, which is the safer side for vulnerability matching.
* Bad, because each scan makes extra registry requests: one index read (usually cached
  already) and one referrers call per digest, and more when documents exist.
* Neutral: SBOMs ingested before this change are not backfilled. Digests are immutable and
  their scan jobs have succeeded, so they pick up attestation components only through a
  forced rescan.

### Confirmation

* Unit tests per rule: M3 dedupe (the scan's copy wins and qualifiers are ignored), M4
  build-stage documents skipped, M5 properties, M6 thresholds, M7 each failure reason.
* An integration test (testcontainers, zot) pushes an index with a BuildKit-style
  attestation manifest and a cosign `.att`, scans it, and asserts the merged npm components
  and their `found_by`.
* A live check, as the registry gotcha in CLAUDE.md requires: `ghcr.io/pfenerty/ocidex-web`,
  with its lockfile SBOM attached, shows its bundled npm packages, and one Docker Official
  Image with attestations is scanned and compared against `docker buildx imagetools inspect`.

## Pros and Cons of the Options

### Merge registry-attached SBOMs into the scan

* Good, because the build-time view still has versions, which no image-side analysis can
  recover.
* Good, because it relies on an existing ecosystem convention rather than one made up for
  OCIDex.
* Bad, because it depends on the producer and their lockfile precision (see
  Consequences).

### Fingerprint bundles against a corpus of published npm packages

* Good, because it would work on any image, attested or not.
* Bad, because tree-shaking and minification rewrite modules into one chunk, so file and
  function hashes of published packages don't match. Identifying versions would need
  fuzzy matching against every version of every package ever published: a research
  project with a corpus to maintain and unknown recall.
* Bad, because retire.js-style signatures only work for libraries that embed their own
  version string. None of ocidex-web's six do.

### Read source maps and license banners

* Good, because it is cheap and local to the image.
* Bad, because source maps are usually not shipped, and when they are they give names
  without versions. Banners are stripped by default and rarely include a version.

### Enable syft's `sbom-cataloger` for SBOM files embedded in the image

* Good, because it is one cataloger switch, with no registry work.
* Bad, because Wolfi and Chainguard images ship one SPDX file per apk package under
  `/var/lib/db/sbom/`, so every such image would list its apk packages twice under a
  second set of purls.
* Bad, because it still needs the producer to embed a file, which is rarer than attaching
  an attestation.

### Per-image manifests

* Good, because syft's existing `javascript-package-cataloger` picks them up unchanged.
* Bad, because every image has to adopt an OCIDex-specific build step. It does nothing for
  third-party images and fails the first driver. It was tried on ocidex-web and reverted.

## Spike findings (ocidex-q2kk.1)

Measured 2026-12-06 with buildx (BuildKit v0.35.1, syft v1.57.2 scanner), building
`docker/web/Dockerfile` with `--attest type=sbom` and `ARG BUILDKIT_SBOM_SCAN_STAGE=true` in the
build stage, exported as an OCI layout:

* **M1 holds.** The index has the platform manifest plus one entry annotated
  `vnd.docker.reference.type: attestation-manifest`, `vnd.docker.reference.digest: <D>`,
  platform `unknown/unknown`. That manifest has `artifactType:
  application/vnd.docker.attestation.manifest.v1+json`, an OCI `subject` pointing at `D`, and
  one `application/vnd.in-toto+json` layer per document, annotated
  `in-toto.io/predicate-type`. `docker.io/library/redis:7-alpine` has the same shape, without
  `artifactType`, and one SPDX layer (no stage document) plus SLSA provenance v0.2.
* **The in-toto `subject` is empty** (`[]`) in BuildKit statements. The link to `D` lives only
  in the index annotation and the manifest's OCI `subject`, so discovery must not rely on the
  statement subject.
* **Final vs stage documents differ only inside the predicate.** Both layers carry identical
  annotations. The final document is named `sbom` (namespace
  `https://anchore.com/syft/dir/sbom-<uuid>`, creators include `Tool: buildkit-v…`); a stage
  document is named `sbom-<stage>` (here `sbom-build`). SPDX 2.3 JSON in both cases.
* **M4's premise is wrong.** The stage document is not built from the lockfile. syft catalogs
  the stage filesystem with installed-package catalogers, so it lists every package in
  `/app/node_modules` (292 npm packages, including devDependencies such as `vite`), the
  builder image's own npm and node-gyp under `/usr/lib/node_modules` (163 more npm packages,
  also reported through Wolfi's `/var/lib/db/sbom` files), plus cargo, apk and other builder
  contents (2068 packages in all). `package-lock.json` is never read. Merging "npm packages
  from build-stage documents" would report ~455 npm components for ocidex-web, against the
  10 production packages (`syft scan file:web/package-lock.json` lists exactly those) that
  the bundle can contain. The final-stage document has no npm packages, as expected.

Decided in ocidex-q2kk.9: build-stage documents are never merged (M4), and ocidex-web
attaches a production-lockfile SBOM instead.

## More Information

* ADR-0032, ADR-0037: provenance and signature discovery (referrers, cosign tags).
* ADR-0034: component provenance, where `found_by` and cataloger confidence come from.
* ADR-049: vulnerability matching, which merged components feed into unchanged.
* BuildKit SBOM attestations: `--attest type=sbom`, `BUILDKIT_SBOM_SCAN_STAGE`, and the
  attestation-manifest annotations `vnd.docker.reference.type` / `vnd.docker.reference.digest`.
