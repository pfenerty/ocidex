-- name: GetSBOMByNamespaceDigest :one
-- Ingest's idempotency check. Scoped to the ingesting namespace: another
-- namespace's SBOM for the same digest is never returned or reused.
SELECT id FROM sbom WHERE namespace_id = @namespace_id::uuid AND digest = @digest::text;

-- name: GetSBOM :one
-- source_kind comes from the owning source so enrichers can tell an OCI-backed
-- SBOM from an uploaded one without a second round-trip (ADR-039). It is '' for
-- an SBOM with no source.
SELECT s.id, s.serial_number, s.spec_version, s.version, s.artifact_id, s.subject_version,
       s.digest, s.created_at, s.namespace_id, s.source_id, s.index_digest,
       s.unidentified_js_files, s.unidentified_js_bytes,
       COALESCE(src.kind, '')::text AS source_kind
FROM sbom s
LEFT JOIN source src ON src.id = s.source_id
WHERE s.id = $1;

-- name: GetSBOMRef :one
-- Lightweight SBOM lookup for building a SBOMRef: joins enrichments to get
-- architecture and build_date without fetching the raw BOM.
SELECT s.id, s.subject_version, s.created_at,
       COALESCE(e.data->>'architecture', u.data->>'architecture') AS architecture,
       COALESCE(
           (e.data->>'created')::timestamptz,
           (u.data->>'created')::timestamptz
       ) AS build_date
FROM sbom s
LEFT JOIN enrichment e ON e.sbom_id = s.id AND e.enricher_name = 'oci-metadata' AND e.status = 'success'
LEFT JOIN enrichment u ON u.sbom_id = s.id AND u.enricher_name = 'user' AND u.status = 'success'
WHERE s.id = $1;

-- name: GetSBOMRaw :one
SELECT raw_bom
FROM sbom
WHERE id = $1;

-- name: IsSBOMVisible :one
SELECT sbom_visible(s.namespace_id, sqlc.narg('user_id')::uuid, sqlc.narg('is_admin')::boolean, sqlc.narg('key_namespaces')::uuid[]) AS visible
FROM sbom s WHERE s.id = $1;

-- name: IsArtifactVisible :one
SELECT artifact_visible($1, sqlc.narg('user_id')::uuid, sqlc.narg('is_admin')::boolean, sqlc.narg('key_namespaces')::uuid[]) AS visible;

-- name: ListSBOMs :many
-- Keyset pagination on (created_at DESC, id DESC); backed by idx_sbom_created_at_id.
-- The caller fetches row_limit+1 to detect whether a further page exists.
SELECT s.id, s.serial_number, s.spec_version, s.version, s.artifact_id, s.subject_version, s.digest, s.created_at
FROM sbom s
WHERE (sqlc.narg('serial_number')::text IS NULL OR s.serial_number = sqlc.narg('serial_number'))
  AND (sqlc.narg('digest')::text IS NULL OR s.digest = sqlc.narg('digest'))
  AND s.namespace_id IN (SELECT visible_namespace_ids(sqlc.narg('user_id')::uuid, sqlc.narg('is_admin')::boolean, sqlc.narg('key_namespaces')::uuid[]))
  AND (
    NOT sqlc.narg('has_cursor')::boolean
    OR (s.created_at, s.id) < (sqlc.narg('cursor_created_at')::timestamptz, sqlc.narg('cursor_id')::uuid)
  )
ORDER BY s.created_at DESC, s.id DESC
LIMIT @row_limit;

-- name: ListOwnedActivity :many
-- "Recent activity" for a user workspace is the ingest stream: every SBOM that
-- landed in a namespace this user owns, newest first.
--
-- This is the ownership path, not the visibility path — an SBOM ingested into
-- somebody else's public namespace is not the caller's activity. Unlike the
-- other me-scoped collections there is no visibility-path twin to share, so no
-- owned_only switch: membership is the only rule this query has.
--
-- Rows are appended at the head of an immutable ordering, so pagination is
-- keyset on (created_at DESC, id DESC) per ADR-043 rule 2. The caller fetches
-- row_limit+1 to detect whether a further page exists.
SELECT s.id, s.digest, s.subject_version, s.created_at,
       n.id AS namespace_id,
       n.name AS namespace_name,
       src.id AS source_id,
       src.name AS source_name,
       src.kind AS source_kind,
       a.id AS artifact_id,
       a.name AS artifact_name,
       a.type AS artifact_type
FROM sbom s
JOIN namespace n ON n.id = s.namespace_id
LEFT JOIN source src ON src.id = s.source_id
LEFT JOIN artifact a ON a.id = s.artifact_id
WHERE n.id IN (SELECT owned_namespace_ids(sqlc.arg('viewer_id')::uuid, sqlc.narg('key_namespaces')::uuid[]))
  AND (
    NOT sqlc.narg('has_cursor')::boolean
    OR (s.created_at, s.id) < (sqlc.narg('cursor_created_at')::timestamptz, sqlc.narg('cursor_id')::uuid)
  )
ORDER BY s.created_at DESC, s.id DESC
LIMIT @row_limit;

-- name: ListSBOMsByDigest :many
SELECT s.id, s.serial_number, s.spec_version, s.version, s.artifact_id, s.subject_version, s.digest, s.created_at,
       COUNT(*) OVER() AS total_count
FROM sbom s
WHERE s.digest = $1
  AND s.namespace_id IN (SELECT visible_namespace_ids(sqlc.narg('user_id')::uuid, sqlc.narg('is_admin')::boolean, sqlc.narg('key_namespaces')::uuid[]))
ORDER BY s.created_at DESC, s.id DESC
LIMIT @row_limit OFFSET @row_offset;

-- name: SearchComponents :many
SELECT c.id, c.sbom_id, c.type, c.name, c.group_name, c.version, c.purl,
       COUNT(*) OVER() AS total_count
FROM component c
-- ADR-042 R6: purl is the cross-SBOM key for a component, since a component row
-- is SBOM-scoped and has no stable identity of its own. It is matched exactly,
-- not by prefix, so a link built from one row's purl returns every SBOM
-- carrying that same package version. The API requires name or purl, so the
-- pair of NULLs that would scan the whole table never reaches here.
WHERE (sqlc.narg('name')::text IS NULL OR c.name = sqlc.narg('name'))
  AND (sqlc.narg('purl')::text IS NULL OR c.purl = sqlc.narg('purl'))
  AND (sqlc.narg('group_name')::text IS NULL OR c.group_name = sqlc.narg('group_name'))
  AND (sqlc.narg('version')::text IS NULL OR c.version = sqlc.narg('version'))
  AND EXISTS (
    SELECT 1 FROM sbom s WHERE s.id = c.sbom_id
      AND s.namespace_id IN (SELECT visible_namespace_ids(sqlc.narg('user_id')::uuid, sqlc.narg('is_admin')::boolean, sqlc.narg('key_namespaces')::uuid[]))
  )
-- Version parts alone tie constantly (every unparseable version is all-NULL),
-- and OFFSET over a tied ordering lets rows slide between pages: one page
-- repeats a row, another never shows it. The trailing keys make the order total.
ORDER BY c.version_major DESC NULLS LAST,
         c.version_minor DESC NULLS LAST,
         c.version_patch DESC NULLS LAST,
         c.name, c.group_name, c.version, c.id
LIMIT @row_limit OFFSET @row_offset;

-- name: GetComponent :one
SELECT id, sbom_id, parent_id, bom_ref, type, name, group_name,
       version, purl, cpe, description, scope, publisher, copyright, found_by,
       source_purl, source_package, layer_id, COALESCE(go_symbol_set_id, 0)::bigint AS go_symbol_set_id
FROM component
WHERE id = $1;

-- name: ListComponentHashes :many
SELECT algorithm, value
FROM component_hash
WHERE component_id = $1;

-- name: ListComponentLicenses :many
SELECT l.id, l.spdx_id, l.name, l.url
FROM license l
JOIN component_license cl ON cl.license_id = l.id
WHERE cl.component_id = $1;

-- name: ListComponentExtRefs :many
SELECT type, url, comment
FROM external_reference
WHERE component_id = $1;

-- name: ListLicenses :many
-- Reads license_rollup rather than joining component_license to component: the
-- old plan did 266k random heap lookups on component_pkey per request
-- (ocidex-ckv.2). identity_key is the same (name, group, version, type) tuple
-- the old COUNT(DISTINCT (...)) built, pre-joined into one text column.
-- The visibility test lives in the JOIN condition, not the WHERE clause, so a
-- license whose only components sit in namespaces the viewer cannot see still
-- appears rather than vanishing from the list.
--
-- Such a license now counts 0, where the old query counted 1. That is a fix,
-- not a regression: COUNT(DISTINCT (c.name, COALESCE(c.group_name,''), ...))
-- over a non-matching LEFT JOIN row yielded the composite (NULL,'','',NULL),
-- which is not the NULL row, so COUNT counted it. Every license with no
-- visible components reported exactly one. 14 licenses in dev were affected.
SELECT l.id, l.spdx_id, l.name, l.url,
       COUNT(DISTINCT lr.identity_key) AS component_count,
       COUNT(*) OVER() AS total_count
FROM license l
LEFT JOIN license_rollup lr ON lr.license_id = l.id
  AND (lr.namespace_id IN (
        SELECT visible_namespace_ids(sqlc.narg('user_id')::uuid, sqlc.narg('is_admin')::boolean, sqlc.narg('key_namespaces')::uuid[])))
-- Substring matches, both of them. These were an exact `=` on spdx_id and a
-- wildcard-free ILIKE on name, so "Filter by name…" only ever matched a reader
-- who typed the whole license name — every prefix on the way to "Apache-2.0"
-- reported that no such license exists. Tolerable behind a submit button;
-- actively misleading now that the box filters as you type.
WHERE (sqlc.narg('spdx_id')::text IS NULL OR l.spdx_id ILIKE like_contains(sqlc.narg('spdx_id')::text))
  AND (sqlc.narg('name')::text IS NULL OR l.name ILIKE like_contains(sqlc.narg('name')::text))
  AND (sqlc.narg('category')::text IS NULL OR license_category(l.spdx_id) = sqlc.narg('category')::text)
GROUP BY l.id, l.spdx_id, l.name, l.url
ORDER BY component_count DESC, l.name, l.id
LIMIT @row_limit OFFSET @row_offset;

-- name: ListComponentsByLicense :many
-- Reads license_component_rollup: one row per distinct component
-- per namespace, so the cost follows the license's distinct components, not
-- every component row carrying it. Visible namespaces are merged by keeping
-- the lowest representative id, which is the lowest across them all.
WITH visible AS (
    SELECT DISTINCT ON (r.name, COALESCE(r.group_name, ''), COALESCE(r.version, ''), r.type)
           r.component_id, r.sbom_id, r.type, r.name, r.group_name, r.version, r.purl,
           r.version_major, r.version_minor, r.version_patch
    FROM license_component_rollup r
    WHERE r.license_id = @license_id
      AND r.namespace_id IN (SELECT visible_namespace_ids(sqlc.narg('user_id')::uuid, sqlc.narg('is_admin')::boolean, sqlc.narg('key_namespaces')::uuid[]))
    ORDER BY r.name, COALESCE(r.group_name, ''), COALESCE(r.version, ''), r.type, r.component_id
)
SELECT component_id AS id, sbom_id, type, name, group_name, version, purl,
       COUNT(*) OVER() AS total_count
FROM visible
ORDER BY name,
         version_major DESC NULLS LAST,
         version_minor DESC NULLS LAST,
         version_patch DESC NULLS LAST,
         group_name, version, type, id
LIMIT @row_limit OFFSET @row_offset;

-- name: GetLatestSBOMRef :one
-- The SBOM LicenseSummaryByArtifact counts, so the tab can say which build it
-- describes. Same ordering as that query's subselect.
SELECT id, subject_version, created_at
FROM sbom
WHERE artifact_id = @artifact_id
ORDER BY created_at DESC
LIMIT 1;

-- name: LicenseSummaryByArtifact :many
SELECT l.id, l.spdx_id, l.name, l.url, COUNT(DISTINCT cl.component_id) AS component_count
FROM sbom s
JOIN component c ON c.sbom_id = s.id
JOIN component_license cl ON cl.component_id = c.id
JOIN license l ON l.id = cl.license_id
WHERE s.artifact_id = @artifact_id
  AND s.id = (
    SELECT id FROM sbom WHERE artifact_id = @artifact_id ORDER BY created_at DESC LIMIT 1
  )
GROUP BY l.id, l.spdx_id, l.name, l.url
ORDER BY component_count DESC, l.name;

-- name: ListDependenciesBySBOM :many
SELECT ref, depends_on
FROM dependency
WHERE sbom_id = $1
ORDER BY ref, depends_on;

-- name: GetSBOMMetadataBomRef :one
-- Returns metadata.component.bom-ref from the raw CycloneDX BOM, or NULL if absent.
SELECT raw_bom->'metadata'->'component'->>'bom-ref' AS bom_ref
FROM sbom
WHERE id = $1;

-- name: CountSBOMComponents :one
SELECT COUNT(*) FROM component WHERE sbom_id = $1;

-- name: CountSBOMPackages :one
-- Counts package components (excludes file entries), matching what the packages
-- tab displays.
SELECT COUNT(*) FROM component WHERE sbom_id = $1 AND type != 'file';

-- name: ListSBOMComponents :many
SELECT id, bom_ref, type, name, group_name, version, purl
FROM component
WHERE sbom_id = $1
ORDER BY name, group_name;

-- name: ListSBOMComponentsPage :many
-- Keyset variant of ListSBOMComponents for the HTTP endpoint. Files are
-- excluded: the packages tab (the only consumer) shows packages only, and
-- including file components — which can vastly outnumber packages — would fill
-- whole pages with rows the client then filters out, leaving the list empty.
-- Ordered by (name, group_name, id) with NULL group_name folded to '' so the
-- cursor tuple comparison matches the ORDER BY. Access is gated by the service
-- before this runs. The caller fetches row_limit+1 to detect a further page.
--
-- Dual-mode pagination: the default ordering is keyset, and
-- sort_severity swaps it for offset. That is ADR-043's rule being applied, not
-- an exception to it — rule (1) says a mutable column in the ORDER BY makes a
-- keyset cursor ill-defined, and the severity keys below are computed from
-- package_vulnerability, which the feed rewrites underneath a reader. The two
-- styles hide behind one opaque cursor at the API boundary, whose arity differs
-- so a cursor issued under one sort is rejected rather than silently misread.
--
-- The severity CTEs are a live join, not a rollup: the grain is one SBOM, a few
-- hundred rows, not the 10.9M-row scan that forced component_rollup to exist.
-- scope is copied verbatim from ListSBOMComponentVulns (bar its $1) so the
-- ordering cannot disagree with the counts decorateComponentVulns puts in the
-- badges — TestSBOMComponentSeverityScopeMatchesTheVulnQuery holds them equal.
-- The canonical_id fallback to v.id likewise mirrors decorateComponentVulns:
-- two aliased records dedupe to one finding, but two rows with no canonical id
-- at all stay two.
WITH scope AS (
    SELECT DISTINCT c1.purl::text AS purl, c1.purl::text AS match_purl, COALESCE(c1.go_symbol_set_id, 0) AS go_symbol_set_id
    FROM component c1 WHERE c1.sbom_id = @sbom_id AND c1.purl IS NOT NULL
    UNION
    SELECT DISTINCT c2.purl::text AS purl, c2.source_purl::text AS match_purl, 0::bigint AS go_symbol_set_id
    FROM component c2 WHERE c2.sbom_id = @sbom_id AND c2.purl IS NOT NULL AND c2.source_purl IS NOT NULL
), findings AS (
    SELECT DISTINCT s.purl,
           COALESCE(NULLIF(v.canonical_id, ''), v.id::text) AS finding_id,
           upper(v.severity) AS severity
    FROM scope s
    JOIN package_vulnerability pv ON pv.purl = s.match_purl AND pv.go_symbol_set_id = s.go_symbol_set_id
    JOIN vulnerability v ON v.id = pv.vulnerability_id
), sev AS (
    SELECT f.purl,
           count(*) FILTER (WHERE f.severity = 'CRITICAL')::bigint AS critical,
           count(*) FILTER (WHERE f.severity = 'HIGH')::bigint     AS high,
           count(*) FILTER (WHERE f.severity = 'MEDIUM')::bigint   AS medium,
           count(*) FILTER (WHERE f.severity = 'LOW')::bigint      AS low,
           count(*) FILTER (WHERE f.severity IS NULL
                               OR f.severity NOT IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW'))::bigint AS unknown
    FROM findings f
    GROUP BY f.purl
)
SELECT c.id, c.bom_ref, c.type, c.name, c.group_name, c.version, c.purl, c.found_by
FROM component c
LEFT JOIN sev ON sev.purl = c.purl
WHERE c.sbom_id = @sbom_id
  AND c.type != 'file'
  AND (
    NOT sqlc.narg('has_cursor')::boolean
    OR (c.name, COALESCE(c.group_name, ''), c.id) > (sqlc.narg('cursor_name')::text, sqlc.narg('cursor_group')::text, sqlc.narg('cursor_id')::uuid)
  )
-- Ranked severity by severity rather than by a total: one critical outranks
-- forty lows. sort_dir is 1 or -1 and multiplies the non-negative counts, which
-- flips the whole ladder without a second set of keys. Under the default sort
-- every key is NULL, so all rows tie and (name, group, id) alone decides — the
-- keyset ordering is unchanged byte for byte.
ORDER BY
    CASE WHEN @sort_severity::boolean THEN COALESCE(sev.critical, 0) * @sort_dir::int END DESC,
    CASE WHEN @sort_severity::boolean THEN COALESCE(sev.high,     0) * @sort_dir::int END DESC,
    CASE WHEN @sort_severity::boolean THEN COALESCE(sev.medium,   0) * @sort_dir::int END DESC,
    CASE WHEN @sort_severity::boolean THEN COALESCE(sev.low,      0) * @sort_dir::int END DESC,
    CASE WHEN @sort_severity::boolean THEN COALESCE(sev.unknown,  0) * @sort_dir::int END DESC,
    c.name, COALESCE(c.group_name, ''), c.id
LIMIT @row_limit OFFSET @row_offset;

-- name: ListSBOMPackages :many
SELECT id, bom_ref, type, name, group_name, version, purl
FROM component
WHERE sbom_id = $1 AND type != 'file'
ORDER BY name, group_name;

-- name: ListSBOMPackagesBySBOMIDs :many
-- Batched variant of ListSBOMPackages: fetches packages for many SBOMs in one
-- round-trip (avoids the per-version N+1 in changelog generation). The caller
-- groups the rows by sbom_id.
SELECT sbom_id, id, bom_ref, type, name, group_name, version, purl
FROM component
WHERE sbom_id = ANY(@sbom_ids::uuid[]) AND type != 'file'
ORDER BY sbom_id, name, group_name;

-- name: ListComponentPurlTypes :many
-- Reads component_rollup (ocidex-ckv.2). This populates the filter dropdown on
-- the same page as SearchDistinctComponents, so leaving it scanning all 10.9M
-- component rows for a DISTINCT would have kept that page slow regardless.
-- The rollup already stores the split_part result per identity.
SELECT DISTINCT p.purl_type::text AS purl_type
FROM component_rollup r
CROSS JOIN LATERAL unnest(r.purl_types) AS p(purl_type)
WHERE (r.namespace_id IN (
        SELECT visible_namespace_ids(sqlc.narg('user_id')::uuid, sqlc.narg('is_admin')::boolean, sqlc.narg('key_namespaces')::uuid[])))
ORDER BY 1
-- Safety cap: purl types are a small, fixed vocabulary; bound the scan.
LIMIT 200;

-- name: SearchDistinctComponents :many
-- Reads component_rollup rather than the component table: aggregating 10.9M raw
-- rows per request took ~53s against a 30s HTTP timeout (ocidex-ckv.2).
--
-- The rollup is per-namespace, so a row set restricted by visibility must be
-- re-aggregated here. version_count and purl_types use COUNT/string_agg
-- DISTINCT and so are immune to the row multiplication the two unnests cause.
-- SUM is not, hence the ordinality filter: it charges each rollup row's
-- sbom_count exactly once, on the single expanded row where both unnests are at
-- their first element. COALESCE covers an empty array, where the LEFT JOIN
-- yields one row with a NULL ordinal.
SELECT r.name, r.group_name, r.type,
       COALESCE(string_agg(DISTINCT p.purl_type, ',' ORDER BY p.purl_type), '') AS purl_types,
       COUNT(DISTINCT v.version) AS version_count,
       COALESCE(SUM(r.sbom_count) FILTER (WHERE COALESCE(v.ord, 1) = 1 AND COALESCE(p.ord, 1) = 1), 0)::bigint AS sbom_count,
       -- Severity counts come out of the rollup for the same
       -- ~53s reason as sbom_count. MAX, not SUM, across the visible namespaces:
       -- a CVE affecting this package is a property of the package, so summing
       -- the per-namespace rows would report it once per namespace that happens
       -- to hold the package. MAX reports the worst any one namespace sees --
       -- a lower bound when two namespaces hold disjoint version sets, which is
       -- the safe direction to be wrong in for an ordering key. It is also
       -- immune to the unnest row multiplication, so it needs no ordinality
       -- filter.
       --
       -- Zero is a real zero here, unlike the artifact and version lists:
       -- component_rollup has a row for every package identity, so there is no
       -- "never scanned" state to confuse it with (ADR-044 does not apply).
       MAX(r.critical)::bigint AS critical,
       MAX(r.high)::bigint     AS high,
       MAX(r.medium)::bigint   AS medium,
       MAX(r.low)::bigint      AS low,
       MAX(r.unknown)::bigint  AS unknown,
       COUNT(*) OVER() AS total_count
FROM component_rollup r
LEFT JOIN LATERAL unnest(r.versions) WITH ORDINALITY AS v(version, ord) ON true
LEFT JOIN LATERAL unnest(r.purl_types) WITH ORDINALITY AS p(purl_type, ord) ON true
WHERE (sqlc.narg('name')::text IS NULL OR r.name ILIKE like_contains(sqlc.narg('name')::text))
  AND (sqlc.narg('group_name')::text IS NULL OR r.group_name = sqlc.narg('group_name'))
  AND (sqlc.narg('type')::text IS NULL OR r.type = sqlc.narg('type'))
  AND (sqlc.narg('purl_type')::text IS NULL OR sqlc.narg('purl_type')::text = ANY(r.purl_types))
  AND (r.namespace_id IN (
        SELECT visible_namespace_ids(sqlc.narg('user_id')::uuid, sqlc.narg('is_admin')::boolean, sqlc.narg('key_namespaces')::uuid[])))
GROUP BY r.name, r.group_name, r.type
ORDER BY
  -- 'severity' needs five keys rather than one: a single total would rank a
  -- package with 40 lows above one with a critical. Ranked lexicographically,
  -- worst severity first, the way the /artifacts list orders. The keys collapse
  -- to NULL under any other sort, so every row ties and the CASE below decides.
  CASE WHEN @sort_by::text = 'severity' THEN MAX(r.critical) END * CASE @sort_dir::text WHEN 'asc' THEN 1 ELSE -1 END ASC NULLS LAST,
  CASE WHEN @sort_by::text = 'severity' THEN MAX(r.high)     END * CASE @sort_dir::text WHEN 'asc' THEN 1 ELSE -1 END ASC NULLS LAST,
  CASE WHEN @sort_by::text = 'severity' THEN MAX(r.medium)   END * CASE @sort_dir::text WHEN 'asc' THEN 1 ELSE -1 END ASC NULLS LAST,
  CASE WHEN @sort_by::text = 'severity' THEN MAX(r.low)      END * CASE @sort_dir::text WHEN 'asc' THEN 1 ELSE -1 END ASC NULLS LAST,
  CASE WHEN @sort_by::text = 'severity' THEN MAX(r.unknown)  END * CASE @sort_dir::text WHEN 'asc' THEN 1 ELSE -1 END ASC NULLS LAST,
  CASE @sort_by::text
    WHEN 'version_count' THEN COUNT(DISTINCT v.version)
    WHEN 'sbom_count' THEN COALESCE(SUM(r.sbom_count) FILTER (WHERE COALESCE(v.ord, 1) = 1 AND COALESCE(p.ord, 1) = 1), 0)
  END * CASE @sort_dir::text WHEN 'asc' THEN 1 ELSE -1 END ASC NULLS LAST,
  r.name, r.group_name, r.type
LIMIT @row_limit OFFSET @row_offset;

-- name: GetComponentVersions :many
SELECT c.id, c.sbom_id, c.type, c.name, c.group_name, c.version, c.purl,
       s.artifact_id, s.subject_version, s.digest AS sbom_digest,
       a.name AS artifact_name,
       s.created_at AS sbom_created_at,
       COALESCE(e.data->>'architecture', u.data->>'architecture') AS architecture
FROM component c
JOIN sbom s ON s.id = c.sbom_id
LEFT JOIN artifact a ON a.id = s.artifact_id
LEFT JOIN enrichment e ON e.sbom_id = s.id AND e.enricher_name = 'oci-metadata' AND e.status = 'success'
LEFT JOIN enrichment u ON u.sbom_id = s.id AND u.enricher_name = 'user' AND u.status = 'success'
WHERE c.name = @name
  AND (sqlc.narg('group_name')::text IS NULL OR c.group_name = sqlc.narg('group_name'))
  AND (sqlc.narg('version')::text IS NULL OR c.version = sqlc.narg('version'))
  AND (sqlc.narg('type')::text IS NULL OR c.type = sqlc.narg('type'))
  AND s.namespace_id IN (SELECT visible_namespace_ids(sqlc.narg('user_id')::uuid, sqlc.narg('is_admin')::boolean, sqlc.narg('key_namespaces')::uuid[]))
-- c.id last makes the order total. Without it, every row of one SBOM (stdlib
-- appears many times per Go image) and every version that does not parse tied,
-- and OFFSET paging over a tie skipped some rows and repeated others -- the
-- "component is missing versions" report.
ORDER BY c.version_major DESC NULLS LAST,
         c.version_minor DESC NULLS LAST,
         c.version_patch DESC NULLS LAST,
         s.created_at DESC,
         c.id
LIMIT @row_limit OFFSET @row_offset;

-- name: CountComponentVersions :one
-- The total for GetComponentVersions, deliberately NOT a COUNT(*) OVER() inside
-- that query. The window function is the convention elsewhere in this file, but
-- it only pays where the page and the count cost the same scan. Here the page
-- query carries three LEFT JOINs (artifact plus two enrichment lookups) and a
-- four-key sort purely to shape the rows it returns; a window count would drag
-- every matching row through all of that just to discard it. The most-used
-- component names have thousands of rows, which is what made the unpaginated
-- version time out at 30s.
--
-- Counting needs only the visibility join, so it stays on
-- idx_component_name_group.
--
-- It also carries the two corpus-wide figures a summary band needs, because
-- both are answers about the whole result set and the page query only ever sees
-- one window of it. Deriving them client-side from a page
-- would report "3 versions" for a component with 300 — worse than saying
-- nothing. They ride along here rather than in a third query: the scan and the
-- filters are identical, so the only added cost is the DISTINCT aggregation.
--
-- The CTE is MATERIALIZED to pin the join order. Written as a
-- plain two-table join this query timed out: sbom_visible(), which this used
-- per row, is opaque to the
-- planner, so it underestimated the sbom side, drove a nested loop from a seq
-- scan of all 14,208 visible SBOMs, and probed the component index once per row
-- -- 17.2s against name='stdlib', under a 30s HTTP ceiling. The component-side
-- filter is by far the more selective of the two, so matching components first
-- and hash-joining sbom to them returns the identical result in 146ms. The page
-- query below already gets this plan on its own; only the count needs telling.
WITH matched AS MATERIALIZED (
    SELECT c.sbom_id, c.version
    FROM component c
    WHERE c.name = @name
      AND (sqlc.narg('group_name')::text IS NULL OR c.group_name = sqlc.narg('group_name'))
      AND (sqlc.narg('version')::text IS NULL OR c.version = sqlc.narg('version'))
      AND (sqlc.narg('type')::text IS NULL OR c.type = sqlc.narg('type'))
)
SELECT COUNT(*) AS total,
       COUNT(DISTINCT m.version) AS version_count,
       COUNT(DISTINCT s.artifact_id) AS artifact_count,
       -- total counts occurrences: stdlib appears many times in one Go image's
       -- SBOM. "Found in N SBOMs" is this figure, not that one.
       COUNT(DISTINCT m.sbom_id) AS sbom_count
FROM matched m
JOIN sbom s ON s.id = m.sbom_id
WHERE s.namespace_id IN (SELECT visible_namespace_ids(sqlc.narg('user_id')::uuid, sqlc.narg('is_admin')::boolean, sqlc.narg('key_namespaces')::uuid[]));

-- name: ListComponentVersionSummaries :many
-- One row per distinct version of a component, for /components/overview.
-- GetComponentVersions returns one row per (version, SBOM) occurrence, so a page
-- of 20 occurrences grouped by version showed one or two versions of stdlib and
-- a pager of 375. Paging here is by version; the total is
-- CountComponentVersions' version_count over the same filters.
--
-- MATERIALIZED for the same join-order reason as CountComponentVersions. The
-- version_* columns are a function of the version string, so MAX just names
-- the one value each group has.
WITH matched AS MATERIALIZED (
    SELECT c.sbom_id, c.type, c.version, c.purl, c.version_major, c.version_minor, c.version_patch
    FROM component c
    WHERE c.name = @name
      AND (sqlc.narg('group_name')::text IS NULL OR c.group_name = sqlc.narg('group_name'))
      AND (sqlc.narg('type')::text IS NULL OR c.type = sqlc.narg('type'))
)
SELECT m.version,
       MIN(m.type)::text AS type,
       COALESCE(MIN(m.purl), '')::text AS purl,
       COUNT(DISTINCT m.sbom_id) AS sbom_count,
       COUNT(DISTINCT s.artifact_id) AS artifact_count
FROM matched m
JOIN sbom s ON s.id = m.sbom_id
WHERE s.namespace_id IN (SELECT visible_namespace_ids(sqlc.narg('user_id')::uuid, sqlc.narg('is_admin')::boolean, sqlc.narg('key_namespaces')::uuid[]))
GROUP BY m.version
ORDER BY MAX(m.version_major) DESC NULLS LAST,
         MAX(m.version_minor) DESC NULLS LAST,
         MAX(m.version_patch) DESC NULLS LAST,
         m.version DESC NULLS LAST
LIMIT @row_limit OFFSET @row_offset;
