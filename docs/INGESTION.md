# SBOM Ingestion Pipeline

Reference document for the full ingest lifecycle: entry paths, service internals, async enrichment, and query-time metadata resolution.

---

## 1. Overview

```
Direct API Upload ──────────────────────────────┐
                                                │
Registry Catalog Scan ──► ScanRequest ──► Dispatcher.process() ──► service.Ingest()
                                         ▲                                │
Registry Webhook ────────► ScanRequest ──┘                          tx.Commit()
                                         ▲                                │
NATS Worker ────────────► ScanRequest ──┘                     event.SBOMIngested
                                                                          │
                                                               async OCI enricher
                                                                          │
                                                              enrichment[oci-metadata]
                                                                          │
                                                              Query (COALESCE)
                                                         oci-metadata > user fallback
```

---

## 2. Entry Paths

### Path A: Direct API Upload

**Endpoint:** `POST /api/v1/sbom?version=&architecture=&buildDate=`

**Handler:** `internal/api/sbom.go` → `IngestSBOM()`
**Input type:** `internal/api/types.go` → `IngestSBOMInput`

Flow:
1. Decode CycloneDX JSON body.
2. `validateBOM()` — checks `bomFormat`, `specVersion`, and at least one component present.
3. Construct `service.IngestParams{Version, Architecture, BuildDate}` from query params.
4. Call `service.Ingest()`.

Query params take priority over anything extracted from the BOM (see §3 for the full resolution chain).

---

### Path B: Registry Catalog Scan

**Trigger:** `POST /api/v1/registries/{id}/scan` (`trigger_scan`), or the registry poller. An ad-hoc walk answers 202 and runs in the background under `scanner.AdhocWalks`. That allows one walk per registry (a second request gets 409) and two across registries, with a 5-minute deadline, and the walk is cancelled on shutdown (ocidex-89c9.2).

**Code:** `internal/api/registry.go` → `ScanRegistry()` → `scanner.AdhocWalks.Run` → `scanner.WalkRegistryStats()`

Walk sequence:
1. `ociListCatalog()` — `GET /v2/_catalog` → list of repository names.
2. Filter by `reg.MatchesRepository(repo)`.
3. `ociListTags()` — `GET /v2/{repo}/tags/list`.
4. Filter by `reg.MatchesTag(tag)`.
5. `ociHeadManifest()` — `HEAD /v2/{repo}/manifests/{tag}` → digest + mediaType.

**Single-arch image** (`mediaType` is a plain manifest):
- `ociGetImageMetadata()`:
  - `GET /v2/{repo}/manifests/{digest}` → parse `annotations["org.opencontainers.image.created"]` for build date.
  - `GET /v2/{repo}/blobs/{config.digest}` → parse `architecture` and `created` (fallback when annotation absent).
- Submit `ScanRequest{RegistryURL, Insecure, Repository, Digest, Tag, Architecture, BuildDate}`.

**Multi-arch image** (`mediaType` is an OCI index or Docker manifest list):
- `ociExpandIndex()` — `GET /v2/{repo}/manifests/{indexDigest}` → parse `manifests[]`.
  - Skip entries where `platform.os` is empty or `"unknown"` (attestations, provenance records).
- Per platform entry: `ociGetImageMetadata()` as above.
  - `arch` comes from the index entry (`platform.architecture`); index entry is authoritative. Falls back to config blob only if the index entry is empty.
- Submit one `ScanRequest` per platform, each with its own digest, arch, and build date.

---

### Path C: Registry Webhook

**Endpoint:** `POST /api/v1/webhooks/{registryID}` (public — no auth middleware; matched by prefix in router)

**Handler:** `internal/api/webhook.go` → `HandleRegistryWebhook()`

Flow:
1. Look up registry by `registryID`. Return 404 if not found; 503 if disabled.
2. Validate `Authorization: Bearer <secret>` if `reg.WebhookSecret` is set.
3. Check `in.Body.MediaType` — only `application/vnd.oci.image.manifest.v1+json` and `application/vnd.docker.distribution.manifest.v2+json` are scannable. Index types and unknown types are silently ignored.
4. `reg.MatchesImage(name, reference)` — apply repository/tag filter patterns.
5. Submit `ScanRequest{RegistryURL, Insecure, Repository: name, Digest: digest, Tag: reference}`.

**Note:** `Architecture` and `BuildDate` are **not set** on the webhook path. The webhook payload does not include them. They will be resolved at `service.Ingest()` time from Syft BOM properties (e.g., `syft:image:config.Architecture`, `syft:image:labels:org.opencontainers.image.created`). If those properties are also absent, the container SBOM will be rejected with 422.

---

### Path D: Dispatcher (scan execution)

**Code:** `internal/scanner/dispatcher.go` → `Dispatcher.process()`

The dispatcher is an in-process worker pool. Paths B, C, and E all funnel `ScanRequest`s through it.

Flow:
1. `scanner.Scan(ctx, req)` — invokes Syft library against `{registryURL}/{repository}@{digest}`; returns raw CycloneDX JSON.
2. Decode CycloneDX JSON into `*cdx.BOM`.
3. Call `service.Ingest(bom, raw, service.IngestParams{Version: req.Tag, Architecture: req.Architecture, BuildDate: req.BuildDate})`.

`Architecture` and `BuildDate` from the `ScanRequest` are passed directly as `IngestParams`. If they are empty (webhook path), the service falls through to BOM property extraction.

#### Registry-attached SBOMs (ADR-0059)

Step 1 is more than the syft run. `SyftScanner.Scan` (`internal/scanner/engine/syft.go`) also reads the SBOMs attached to the image and merges their packages into syft's result before encoding, so the scan still produces one document:

- **Discovery** (`attestation.go`): BuildKit attestation manifests in the index whose `vnd.docker.reference.digest` is the scanned digest (needs `IndexDigest`), then OCI referrers or the cosign `.att` tag of both the digest and the index. Build-stage BuildKit documents (SPDX name `sbom-<stage>`) are skipped (M4).
- **Merge** (`merge.go`): a package is added only when the scan has no package with the same purl type/namespace/name/version, qualifiers ignored; the scan's copy wins. Packages without a purl are dropped. Merged packages get `syft:package:foundBy = attestation:<buildkit|cosign|referrer>` and `ocidex:attestation:digest`, so they ingest with `component.found_by` set and read back as **declared** (`component_is_declared()`, `service.declaredBy`).
- **Coverage flag** (`coverage.go`): after the merge, JavaScript files of 16 KiB or more outside every npm package, in a result with no npm package, become the metadata property `ocidex:coverage:unidentified-javascript` = `{"files":N,"bytes":B}`. Ingest copies it into `sbom.unidentified_js_files` / `unidentified_js_bytes`.
- **Failures**: a fetch, decode, size (64 MiB, `SCANNER_ATTESTATION_MAX_BYTES`) or format failure is logged, counted in `ocidex_scan_attestation_errors_total{reason}` and recorded as the property `ocidex:attestation:error`. It never fails the scan.

---

### Path E: Outbox-pattern scan pipeline (Postgres-as-queue)

**Publish:** `internal/scanner/nats_submitter.go`
**Consume:** `internal/scanner/nats_hint.go`
**ADR:** `docs/adr/0024-outbox-pattern-for-scan-queue.md`

The `scan_jobs` row is the single source of truth for queued work. NATS carries only `{id}` hints for fast worker wakeup, and is never load-bearing for durability or retry.

**Producer (`NATSSubmitter.Submit`).**

1. `jobSvc.Enqueue` inserts a `scan_jobs` row with `state='queued'` and `nats_msg_id=registry_id@digest` (a row-level idempotency key under its legacy column name — same `(registry, digest)` pair publishing twice collapses to one row via the column's UNIQUE constraint).
2. Best-effort `JS.Publish` of `{"id":"<uuid>"}` to `ocidex.scan.hint`. Publish failure is logged but not fatal; the worker's DB poll loop will pick the row up.

**Consumer (`NATSHintExtension`).**

- Durable JetStream consumer `scanner-hint` on `ocidex.scan.hint`, `AckPolicy=AckExplicit`, `MaxDeliver=1` (NATS does not retry — the DB owns retry).
- `handleHint`: ack immediately on receipt, decode `{id}`, push id to a bounded `hints` channel.
- N worker goroutines (`N = SCANNER_MAX_CONCURRENCY`) each loop on `select { hint | pollTicker }`. On hint: `ClaimByID(id)`; on poll: `ClaimNext()`. Either path returns the job with registry credentials joined in (a single `UPDATE … RETURNING` with `FOR UPDATE SKIP LOCKED`).
- On `ProcessOne` success: `FinishByID(id, sbomID)` — `state → succeeded`.
- On `ProcessOne` failure: `FailOrRequeueByID(id, err, SCANNER_MAX_ATTEMPTS)` — increments `attempts`; transitions `→ queued` for retry or `→ failed` when the budget is exhausted.

**Stuck-running sweep.** `runStuckRunningSweep` calls `RequeueStuckRunning` every `SCANNER_STUCK_THRESHOLD/3`. Any `running` row whose `last_attempt_at` is older than the threshold goes back to `queued` (or `failed` if retries are exhausted). This replaces the orphan reconciler — under the outbox model there is no NATS-aware reconciliation.

Both sweep branches write `last_error`. A worker that dies without returning — OOMKilled, evicted, SIGKILLed — never reaches `FailOrRequeueByID`, so the only trace it leaves is the sweep's. A row showing `attempts=N` with no error at all means the worker is being killed rather than failing, and that is what `SCANNER_MAX_IMAGE_BYTES` exists to prevent.

**Terminal rows are not re-enqueued by a walk.** `InsertScanJob`'s `ON CONFLICT` resets a `succeeded` row to `queued` so a re-scan works, but leaves a `failed` row alone. A catalog walk calls it for every image it sees on every poll, so resetting `failed` meant a deterministically-broken image got a fresh attempts budget every poll interval and re-ran forever, never staying failed long enough to be read. Requeueing a failed row is now an explicit operator action: `RetryScanJob` (the Retry button) or `RetryAllFailedScanJobs`.

#### Knobs

| Var | Default | Purpose |
|---|---|---|
| `SCANNER_MAX_CONCURRENCY` | 10 (prod: 1) | Number of worker goroutines per pod. Bounds memory: Syft is the heavyweight. |
| `SCANNER_POLL_INTERVAL` | 30s | DB poll cadence for the queue-drain fallback. Lower = lower latency when NATS hints fail; higher = lower DB load. |
| `SCANNER_STUCK_THRESHOLD` | 15m | A `running` row idle longer than this is presumed dead and requeued. |
| `SCANNER_MAX_ATTEMPTS` | 3 | Retry budget per row. Beyond this, `FailOrRequeueByID` marks `failed`. |
| `SCANNER_MAX_IMAGE_BYTES` | 2GiB | Largest image handed to Syft, as total *compressed* layer bytes from its manifest. Over this the job fails permanently without pulling. Must stay under what the pod's memory limit can catalogue. `0` disables. |

`SCANNER_MAX_ACK_PENDING`, `SCANNER_WORKERS`, `SCANNER_QUEUE_SIZE` are gone — they existed only to coordinate the dual-write design.

#### Failure modes

| Event | Recovery |
|---|---|
| NATS pod down | Poll loop drains the queue at `SCANNER_POLL_INTERVAL` latency. |
| NATS PVC lost | Same as above. No work loss — rows are in Postgres. |
| Publish fails after row insert | Poll loop picks up within `SCANNER_POLL_INTERVAL`. |
| Worker crashes mid-scan | Stuck-running sweep requeues the row after `SCANNER_STUCK_THRESHOLD`, recording `stuck: …` as `last_error`. |
| Image too large for the worker's memory | Rejected from its manifest before the pull, permanently, with `image too large to scan: …`. Without this the container is OOMKilled: no error is recorded, any concurrent scan dies with it, and the sweep requeues the row into the same crash on a loop. |
| Two workers race the same hint | One `ClaimByID` claim succeeds, the other returns no row and no-ops. |
| Duplicate enqueue (same registry@digest) | `nats_msg_id` UNIQUE → producer's `Enqueue` errors with PG `23505`; submitter treats as no-op. |

#### Layer-cache (future work)

Each scan re-pulls all image layers — Stereoscope keeps a per-job tmpdir but there is no cross-job cache. For the Pi4 deployment this is acceptable; for higher-throughput targets, a shared volume mount (or registry mirror in front of the scanner) would amortise layer pulls. Not implemented; the redesign is significant and the current bottleneck is Syft CPU, not registry bandwidth.

---

## 3. `service.Ingest()` Internals

**File:** `internal/service/sbom.go`

### Pre-transaction: digest validation

If a `DigestValidator` is configured, container SBOMs are validated against the registry before the transaction begins. A declared `?digest=` wins over the BOM's digest and is the one validated. Rejects a digest the registry does not serve, or one that points to a manifest list (image index) rather than a single image manifest.

### Idempotency check

`extractDigestFromBOM()` pulls the digest from the BOM:
- `metadata.component.name` suffix `@sha256:...`
- `metadata.component.version` prefix `sha256:`

If a digest is found, `GetSBOMByNamespaceDigest()` is called with the ingesting namespace. On hit → return the existing SBOM ID. On miss (or error other than `pgx.ErrNoRows`) → proceed. The UNIQUE index on `sbom (namespace_id, digest)` is the final backstop (a violation answers 409).

Dedupe is per namespace (`00093`): two namespaces ingesting the same digest each keep their own SBOM, and ingest never returns another namespace's SBOM ID. Cluster workloads match by digest only against SBOMs in the cluster's own namespace or a public one, preferring the cluster's own (`cluster_sbom_namespace_ids`).

### `resolveArtifact()`

- Strips the `@sha256:...` digest suffix from `metadata.component.name` so that the same image (with different digests) resolves to one artifact row.
- Captures the digest for indexing.
- Container SBOMs without any digest → immediate 400 (`ValidationError`).
- `UpsertArtifact()` by `(type, name, group_name)`.

### Metadata resolution

Called in order; first non-empty value wins:

| Field | 1st priority | 2nd priority | 3rd priority | 4th priority |
|---|---|---|---|---|
| `subject_version` | `params.Version` | `mc.Version` (if not a `sha256:` digest) | `syft:image:labels:org.opencontainers.image.version` | `syft:image:labels:org.label-schema.version` |
| `architecture` | `params.Architecture` | `syft:image:config.Architecture` | `syft:image:labels:org.opencontainers.image.architecture` | — |
| `build_date` | `params.BuildDate` | `syft:image:labels:org.opencontainers.image.created` | `syft:image:labels:org.label-schema.build-date` | — |

Properties are searched in `metadata.component.properties` first, then `metadata.properties`.

**Syft note:** `syft:image:config.Architecture` is emitted from the image config blob's `architecture` field. `syft:image:labels:*` properties come from image **config labels** (not OCI manifest annotations). For images that only set version/created in manifest annotations (not config labels), `params.*` from the registry walk is the reliable source.

**Trivy note:** Trivy emits `aquasecurity:trivy:Labels:org.opencontainers.image.version` — this is also checked for `subject_version`.

### Mandatory validation — container SBOMs (`validateContainerRequired`)

After resolution, all three fields must be non-empty:
- `subject_version`
- `architecture`
- `build_date`

Missing fields → 400 listing which fields are absent.

### Mandatory validation — uploaded SBOMs (`validateUploadRequired`)

A non-container subject can only have arrived through the upload path (the registry scanner
produces container subjects exclusively), so it must carry the identity its caller declared at
upload time (ADR-040):
- `subject_type` — must be *declared*, not merely present in the BOM
- `subject_name` — likewise
- `subject_version`
- `digest` — the sha256 of the artifact file

Missing fields → 400 listing which fields are absent.

### Status codes: 400 vs 422

Every validation gate inside `service.Ingest()` returns `*service.ValidationError`, which
`mapServiceError` (`internal/api/errors.go`) renders as **400**; anything else from the service
(DB, registry) falls through to 500. The only **422** in the ingest path is
`validateBOM()` (`internal/api/sbom.go`), raised in the handler before the service is called, for
missing `bomFormat` / `specVersion` / an empty `components` array.

### Transaction contents

Namespace resolution (`resolveIngestNamespace`), registry digest validation, and the digest
idempotency check all run *before* `Begin`. Within the transaction:
1. `InsertSBOM()` — raw BOM JSON, `subject_version`, digest, artifact link, `flavor` (ADR-020), `namespace_id` / `source_id` (ADR-039), `index_digest`.
2. `linkArtifactNamespace()` — `UpsertArtifactNamespace` junction row.
3. `insertBOMContent()` — `insertComponentsBatch()` (recursive, handles nested components, `COPY`-based) then `insertDependencies()`.
4. Commit.

### Post-commit: event publish

Before commit, the ingest transaction writes an `enrichment_jobs` row for each **root enricher** — `user`, `oci-metadata`, `provenance` (`names.Roots()` in `internal/enrichment/names`) — so an SBOM never commits without its follow-up work (ocidex-n1z4.1). After commit, `event.SBOMIngested` is published, detached from the request context, with `{SBOMID, ArtifactType, ArtifactName, Digest, SubjectVersion, Architecture, BuildDate}`. `enrichment.NATSSubmitter` consumes it and publishes a best-effort `enrich.hint`; if the hint is lost, the workers' poll loop picks the rows up. The `user` enricher is what writes the caller-supplied `{architecture, created, imageVersion}` payload; it runs async, after the ingest transaction.

---

## 4. Async OCI Enrichment

**File:** `internal/enrichment/oci/oci.go`

Triggered by `event.SBOMIngested`. Runs in a separate goroutine/worker pool.

This enricher **does not read the Syft BOM**. It contacts the OCI registry directly using `google/go-containerregistry`, pulling the config blob and manifest for the stored `artifactName@digest`. It is an independent second opinion on the same image, and its output supersedes the Syft-derived "user" enrichment at query time.

### `CanEnrich()`

Only processes artifacts with `type == "container"` and a non-empty digest.

### `Enrich()` flow

1. Construct image ref as `artifactName@digest`.
2. `remote.Get()` via `google/go-containerregistry`.
3. Reject if `desc.MediaType.IsIndex()` — ingest-time validation should have prevented this.
4. Fetch:
   - `img.ConfigFile()` → `architecture`, `os`, `created`, `Labels`
   - `img.Manifest()` → `annotations`
   - `fetchParentIndexAnnotations()` (best-effort, 5s timeout) — looks up the tag as an image index to retrieve index-level annotations. Returns nil on any error.

### `extractMetadata()` priority

For each field, the priority across sources is: **manifest annotations > config labels > index annotations**.

| Field | Source |
|---|---|
| `architecture` | Config blob `architecture` only (not in annotations) |
| `os` | Config blob `os` only |
| `created` | Config blob `created` (if non-zero); else `org.label-schema.build-date` across all sources |
| `imageVersion` | `org.opencontainers.image.version`, then `org.label-schema.version`, then `labels["version"]` |
| `sourceUrl` | `org.opencontainers.image.source`, then `org.label-schema.vcs-url` |
| `revision` | `org.opencontainers.image.revision`, then `org.label-schema.vcs-ref` |
| `description`, `url`, `documentation`, `vendor`, `title` | OCI standard annotations > label-schema equivalents |

Result is stored as `enricher_name="oci-metadata"`, `status="success"`. The richer set of fields (source URL, VCS revision, description, OS, etc.) supplements what the "user" enricher stores.

---

## 5. Query-time COALESCE

Both `ListSBOMsByArtifact` (`db/queries/artifact.sql`) and `GetComponentVersions` (`db/queries/search.sql`) join two enrichment rows:

```sql
LEFT JOIN enrichment e ON e.sbom_id = s.id AND e.enricher_name = 'oci-metadata' AND e.status = 'success'
LEFT JOIN enrichment u ON u.sbom_id = s.id AND u.enricher_name = 'user'          AND u.status = 'success'
```

Selected as:

```sql
COALESCE(e.data->>'architecture', u.data->>'architecture') AS architecture
COALESCE(e.data->>'imageVersion', u.data->>'imageVersion') AS image_version
(COALESCE(e.data->>'created',     u.data->>'created'))::timestamptz AS build_date
```

`oci-metadata` is authoritative. `user` is the fallback: it is written by the async `user` enricher, enqueued at commit alongside `oci-metadata`, and needs no registry round-trip — so it typically lands first and keeps queries from returning empty metadata while `oci-metadata` is still pending.

---

## 6. Metadata Authority Hierarchy (end-to-end)

```
Ingest time:
  params.* (from query params or ScanRequest)
    > BOM properties (syft:image:config.*, syft:image:labels:*)
    > (absent → 400 for container SBOMs)

Written to:
  sbom.subject_version

Async (after commit):
  user enricher → enrichment[user].{architecture, imageVersion, created}
  OCI enricher  → enrichment[oci-metadata].{architecture, created, imageVersion, ...}

Query time:
  enrichment[oci-metadata] > enrichment[user]
```

---

## 7. Key Files

| Area | File |
|---|---|
| Direct API handler | `internal/api/sbom.go` |
| API input types | `internal/api/types.go` |
| Service logic | `internal/service/sbom.go` |
| Registry walk + OCI helpers | `internal/api/registry.go` |
| Webhook handler | `internal/api/webhook.go` |
| Dispatcher (worker pool) | `internal/scanner/dispatcher.go` |
| Scanner + ScanRequest struct | `internal/scanner/scanner.go` |
| NATS publish | `internal/scanner/nats_submitter.go` |
| NATS consume | `internal/scanner/nats_extension.go` |
| OCI enricher | `internal/enrichment/oci/oci.go` |
| COALESCE queries | `db/queries/artifact.sql`, `db/queries/search.sql` |
