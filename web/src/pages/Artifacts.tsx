import { createMemo, For, Show } from "solid-js";
import { RunPosture } from "~/components/RunPosture";
import { Sprite } from "~/components/Sprite";
import { ArtifactGrid } from "~/components/ArtifactGrid";
import { A, useSearchParams } from "@solidjs/router";
import { useArtifacts, useArtifactsInfinite, useMyClusters, useMySeenOnlyImages } from "~/api/queries";
import { useAuth } from "~/context/auth";
import DataTable from "~/components/DataTable";
import type { Column, SortDir } from "~/components/DataTable";
import { VulnCountBadges } from "~/components/VulnBadge";
import { artifactDisplayName, plural } from "~/utils/format";
import { SigningBadge, TypeBadge } from "~/components/cells";
import { DEFAULT_PAGE_SIZE, type ArtifactSummary } from "~/api/client";
import { PageHeader, Segmented, TitleWithPrefix, Toolbar } from "~/components/ui";
import LoadMore from "~/components/LoadMore";
import type { ToolbarField } from "~/components/ui";
import { StatusChip } from "~/components/ui";
import { VULN_DATA_STATUS } from "~/utils/status";
import { countedLabel } from "~/utils/vuln";
import { historyPoints } from "~/utils/versionDelta";
import { UnidentifiedJsNote } from "~/components/UnidentifiedJsNote";

const ARTIFACT_TYPES = [
    "application",
    "container",
    "cryptographic-asset",
    "data",
    "device",
    "device-driver",
    "file",
    "firmware",
    "framework",
    "library",
    "machine-learning-model",
    "operating-system",
    "platform",
];

const FILTERS: ToolbarField[] = [
    { kind: "text", key: "name", placeholder: "Filter by name…", label: "Filter by name" },
    {
        kind: "select",
        key: "type",
        options: ARTIFACT_TYPES,
        allLabel: "All types",
        label: "Artifact type",
    },
];

/** Severity floors the list API accepts for `minSeverity`. */
const SEVERITY_CHIPS = [{ id: "critical" }, { id: "high" }, { id: "medium" }] as const;

/**
 * The posture row above the filters: one-tap views of the list the API can
 * filter exactly (server-side, so the count is the whole catalog and not the
 * loaded page). Each is a URL param, so a view is a link.
 */
const POSTURE_CHIPS = [
    { param: "minSeverity", value: "critical", label: "Critical findings", tone: "critical" },
    { param: "minSeverity", value: "high", label: "High or worse", tone: "high" },
    { param: "signing", value: "verification_failed", label: "Verification failed", tone: "critical" },
    { param: "signing", value: "unsigned", label: "Unsigned", tone: "none" },
    { param: "running", value: "1", label: "Running in a cluster", tone: "track" },
] as const;

/** How a group of artifacts got its heading, which decides how it renders. */
type GroupKind = "path" | "group" | "type";

interface ArtifactGroup {
    key: string;
    kind: GroupKind;
    items: ArtifactSummary[];
}

// Grouping used to parse *every* artifact name as an OCI repository path. That
// is only meaningful for containers: a library named "mylib" became a group of
// one called "mylib", and a binary with no slash in its name got a heading that
// just repeated the row beneath it. Now that ADR-040 admits non-container
// artifacts, the heading follows the identity the type actually has —
// registry path for containers, purl group where there is one, type otherwise.
function groupOf(a: ArtifactSummary): { key: string; kind: GroupKind } {
    if (a.type === "container") {
        const parts = a.name.split("/");
        return {
            key: parts.length >= 2 ? `${parts[0]}/${parts[1]}` : parts[0],
            kind: "path",
        };
    }
    if (a.group !== undefined && a.group !== "") {
        return { key: a.group, kind: "group" };
    }
    return { key: a.type, kind: "type" };
}

// The grouping key travels through DataTable as a single string, so kind rides
// along in a prefix rather than in a parallel lookup. `key` may itself contain
// a colon (a purl group can), so only the first one separates.
const groupKey = (a: ArtifactSummary): string => {
    const { key, kind } = groupOf(a);
    return `${kind}:${key}`;
};

const columns: Column<ArtifactSummary>[] = [
    {
        header: "Artifact",
        render: (a) => (
            <span class="with-sprite">
                <Sprite
                    points={historyPoints(a.criticalHistory)}
                />
                <A href={`/artifacts/${a.id}`}>
                    {/* The registry path is muted, as on the detail title, so
                        the name is what the eye lands on; grouped or flat, the
                        full identity is still there to read. */}
                    <TitleWithPrefix name={artifactDisplayName(a)} />
                </A>
            </span>
        ),
    },
    {
        header: "Type",
        render: (a) => <TypeBadge type={a.type} />,
    },
    {
        // Where it runs, as the teal track chips the artifact page uses. Only
        // clusters the caller can see are named; an empty cell says nothing
        // about clusters they cannot.
        header: "Running",
        mobileLabel: "Running",
        render: (a) => (
            <Show when={(a.runningIn ?? []).length > 0} fallback={<span class="text-muted">—</span>}>
                <span class="run-chips">
                    <For each={a.runningIn ?? []}>{(c) => <span class="run-chip">{c}</span>}</For>
                </span>
            </Show>
        ),
    },
    {
        // The two count columns have different scopes and had no way to say so
        // (ocidex-7gf7.7). Signing is a ladder across every SBOM the artifact
        // has, worst rung first, because a signature that failed anywhere is a
        // fact about the artifact that a passing sibling does not cancel.
        header: (
            <>
                Signing
                <span
                    class="col-scope"
                    title="Worst status across every SBOM of this artifact — a verification that failed anywhere is not cancelled by a sibling that passed"
                >
                    any SBOM
                </span>
            </>
        ),
        mobileLabel: "Signing",
        render: (a) => <SigningBadge status={a.signingStatus} />,
    },
    {
        // Vulnerabilities are the opposite: scoped to the latest version
        // (ocidex-7gf7.2), because a finding only an old release carries has
        // already been superseded and is not a live gap.
        header: (
            <>
                Vulnerabilities
                <span
                    class="col-scope"
                    title="Counted over one SBOM of the artifact's latest stable version (amd64 first, then arm64) — a finding that only an older release carries has already been superseded. Hover a row to see which."
                >
                    latest version
                </span>
            </>
        ),
        mobileLabel: "Vulnerabilities",
        sortKey: "severity",
        sortType: "numeric",
        render: (a) => {
            // The column header can only name the rule; which version and
            // architecture a row was counted over is per row.
            const counted = countedLabel(a.countedSbom);
            return (
                <span title={counted !== undefined ? `Counted over ${counted}` : undefined}>
                    {/* `vulns` is absent when the counted SBOM has no findings
                        recorded; `vulnMatched` says whether that is "scanned,
                        none known" or "never scanned". Only the first may read
                        as clean (ADR-044). */}
                    <Show
                        when={a.vulns}
                        fallback={
                            <StatusChip
                                status={a.vulnMatched === true ? VULN_DATA_STATUS.clean : VULN_DATA_STATUS.unscanned}
                            />
                        }
                    >
                        {(v) => (
                            <>
                                <VulnCountBadges
                                    criticalCount={v().critical}
                                    highCount={v().high}
                                    mediumCount={v().medium}
                                    lowCount={v().low}
                                    unknownCount={v().unknown}
                                />
                                {/* Zero fixable is worth saying: nothing here can be
                                    fixed by upgrading. Absent means not counted. */}
                                <Show when={v().fixable !== undefined}>
                                    <span class="block text-xs text-muted">
                                        {(v().fixable ?? 0).toLocaleString()} fixable
                                    </span>
                                </Show>
                            </>
                        )}
                    </Show>
                    {/* The counted SBOM's bundled JavaScript was not
                        identified, so these counts miss its dependencies
                        (ADR-0059 M6). */}
                    <UnidentifiedJsNote value={a.unidentifiedJavaScript} />
                </span>
            );
        },
    },
    {
        header: "SBOMs",
        render: (a) => (
            <>
                {plural(a.sbomCount, "SBOM")}
                {/* What the "Show all" checkbox used to hide (ocidex-7gf7.8).
                    An artifact whose SBOMs are all too thin to enrich is worth
                    knowing about — it is usually the sign of a failed or
                    missing enrichment run — but hiding it behind an unchecked
                    box meant the reader had to already suspect it existed. */}
                <Show when={a.sbomCount > 0 && a.sufficientSbomCount === 0}>
                    <span
                        class="text-muted row-note"
                        title="No SBOM of this artifact carries enough enrichment to report provenance or image metadata"
                    >
                        unenriched
                    </span>
                </Show>
            </>
        ),
    },
];

const VIEWS = [
    { id: "table", label: "Table", title: "Every artifact as a sortable table" },
    { id: "grid", label: "Grid", title: "Every artifact as a numbered slot with its sprite" },
] as const;

/** Grid page size: divisible by the common column counts. */
const GRID_PAGE_SIZE = 24;

export default function Artifacts() {
    // Every filter lives in the URL, not just the type. Home's breakdown chips
    // already linked into `?type=`; name was a local signal, so the one view a
    // reader would actually want to send someone — "these artifacts, filtered
    // this way" — was the one that could not be linked to or survive a reload.
    const [searchParams, setSearchParams] = useSearchParams();
    const param = (key: string): string => {
        const v = searchParams[key];
        return (Array.isArray(v) ? v[0] : v) ?? "";
    };

    // The sort lives in the URL for the same reason the filters do: "the worst
    // artifacts we have, worst first" is precisely the view someone wants to
    // send to someone else.
    const sortBy = () => (param("sort") === "severity" ? "severity" : undefined);
    const sortDir = (): SortDir => (param("dir") === "asc" ? "asc" : "desc");

    // Table or the numbered grid, kept in the URL so a link opens the same view.
    const view = (): "table" | "grid" => (param("view") === "grid" ? "grid" : "table");

    const minSeverity = () => SEVERITY_CHIPS.find((c) => c.id === param("minSeverity"))?.id;

    const query = useArtifactsInfinite(() => ({
        name: param("name"),
        type: param("type"),
        // The grid's column count follows the width; 24 divides evenly by
        // more of them (2, 3, 4, 6, 8, 12) than 20 does, so full pages end on
        // a full row more often.
        limit: view() === "grid" ? GRID_PAGE_SIZE : DEFAULT_PAGE_SIZE,
        // Always every artifact (ocidex-7gf7.8). This used to be a "Show all"
        // checkbox, defaulted off, hiding artifacts with no sufficiently
        // enriched SBOM. Migration 00056 flipped enrichment_sufficient true for
        // every non-container SBOM carrying a subject version, which dissolved
        // most of what the box filtered — it hid 1 artifact of 52 — so what was
        // left was a control that mostly did nothing and, in the one case where
        // it did something, hid the row a reader most needed to see. The state
        // it filtered on is now a note on the row instead. The API parameter
        // stays; only the control is gone.
        sufficient: false,
        // Sorting is server-side: the list is paged, so a client-side sort
        // would only reorder the rows fetched so far.
        sort: sortBy(),
        dir: sortBy() === undefined ? undefined : sortDir(),
        minSeverity: minSeverity(),
        signing: param("signing"),
        running: param("running") === "1",
    }));

    // The images in clusters the caller can see, for the posture header. Signed
    // in only: inventory is never public.
    const runningQuery = useArtifacts(() => ({ running: true, limit: 100, sufficient: false }));

    const rawArtifacts = () => query.data?.pages.flatMap((p) => p.data ?? []) ?? [];

    // Grouping is dropped under the severity sort. The two are incompatible by
    // construction: DataTable only labels runs of equal keys, so grouping means
    // re-collecting rows by name, which would undo the ordering the server just
    // applied. A flat worst-first list is what the sort was asked for anyway.
    const artifacts = () => (sortBy() === undefined ? grouped().flatMap((g) => g.items) : rawArtifacts());

    // Still grouped here rather than in DataTable: the table only labels runs of
    // equal keys, it does not reorder, so the rows have to arrive grouped.
    const grouped = createMemo((): ArtifactGroup[] => {
        const map = new Map<string, ArtifactGroup>();
        for (const a of rawArtifacts()) {
            const { key, kind } = groupOf(a);
            // Key on kind too: a purl group could legitimately be called
            // "library" and must not silently merge into the type bucket.
            const mapKey = `${kind}:${key}`;
            const bucket = map.get(mapKey);
            if (bucket) {
                bucket.items.push(a);
            } else {
                map.set(mapKey, { key, kind, items: [a] });
            }
        }
        // Sorted by heading, so a group's place does not depend on which of
        // its rows happened to load first (ocidex-nps9.18).
        return [...map.values()].sort((a, b) => a.key.localeCompare(b.key));
    });

    // The group holding the last loaded row may continue on the next page, so
    // its count is marked as partial rather than read as a total.
    const partialGroup = (): string | undefined => {
        if (query.hasNextPage !== true) return undefined;
        const rows = rawArtifacts();
        const last = rows.length > 0 ? rows[rows.length - 1] : undefined;
        return last === undefined ? undefined : groupKey(last);
    };

    // A single heading spanning the whole table is noise — it repeats what the
    // filters already say. Headings earn their row only once there is more than
    // one thing to tell apart.
    const showGroupHeadings = () => sortBy() === undefined && grouped().length > 1;

    // Changing the sort re-orders the whole result set server-side, so every
    // page already loaded is stale — dropping the cursor restarts from page one.

    // For a signed-in caller, the grid also shows what runs on their clusters
    // with no SBOM. Only fetched while the grid is on screen.
    const { user } = useAuth();
    const gridSignedIn = () => user() !== undefined && view() === "grid";
    const myClusters = useMyClusters({ enabled: gridSignedIn });
    const seenOnly = useMySeenOnlyImages(() => (myClusters.data?.data ?? []).map((c) => c.id), { enabled: gridSignedIn });

    const sortArtifacts = (key: string, dir: SortDir) => {
        setSearchParams({
            sort: key === "severity" ? "severity" : undefined,
            dir: key === "severity" ? dir : undefined,
        });
    };

    return (
        <>
            <PageHeader
                title="Artifacts"
                subtitle="Software artifacts (container images, libraries, applications) tracked by OCIDex"
            />

            <Show when={user() !== undefined && view() === "table"}>
                <RunPosture rows={runningQuery.data?.data ?? []} />
            </Show>

            <div class="fleet-chips" role="group" aria-label="Filter by posture">
                <For each={POSTURE_CHIPS}>
                    {(chip) => {
                        const on = () => param(chip.param) === chip.value;
                        return (
                            <button
                                type="button"
                                class="fleet-chip"
                                data-tone={chip.tone}
                                aria-pressed={on()}
                                onClick={() => setSearchParams({ [chip.param]: on() ? undefined : chip.value })}
                            >
                                {chip.label}
                            </button>
                        );
                    }}
                </For>
            </div>

            <div class="artifacts-toolbar">
                <Toolbar fields={FILTERS} />
                <Segmented
                    label="Artifact view"
                    options={VIEWS}
                    value={view()}
                    onChange={(v) => setSearchParams({ view: v === "grid" ? "grid" : undefined })}
                />
            </div>

            <Show when={view() === "grid"}>
                <ArtifactGrid artifacts={rawArtifacts()} seenOnly={seenOnly.data} />
                <Show when={query.hasNextPage}>
                    <LoadMore
                        loaded={rawArtifacts().length}
                        hasMore={query.hasNextPage}
                        loading={query.isFetchingNextPage}
                        onClick={() => void query.fetchNextPage()}
                        total={query.data?.pages[0]?.total}
                    />
                </Show>
            </Show>

            <Show when={view() === "table"}>
            <DataTable
                columns={columns}
                rows={query.data === undefined ? undefined : artifacts()}
                sortBy={sortBy()}
                sortDir={sortDir()}
                onSort={sortArtifacts}
                loading={query.isFetching}
                isError={query.isError}
                error={query.error}
                emptyTitle="No artifacts found"
                emptyMessage="Ingest an SBOM to get started."
                groupBy={
                    showGroupHeadings()
                        ? {
                              key: groupKey,
                              header: (key, count) => {
                                  const sep = key.indexOf(":");
                                  const kind = key.slice(0, sep);
                                  const label = key.slice(sep + 1);
                                  return (
                                      <>
                                          {kind === "type" ? <TypeBadge type={label} /> : label}{" "}
                                          <span
                                              class="group-header-count"
                                              title={key === partialGroup() ? "More may load" : undefined}
                                          >
                                              {count}
                                              {key === partialGroup() ? "+" : ""}
                                          </span>
                                      </>
                                  );
                              },
                          }
                        : undefined
                }
                loadMore={{
                    hasMore: query.hasNextPage,
                    loading: query.isFetchingNextPage,
                    onClick: () => void query.fetchNextPage(),
                    total: query.data?.pages[0]?.total,
                }}
            />
            </Show>
        </>
    );
}
