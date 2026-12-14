import type { components } from "~/types/openapi";
import type { LineTrack, LineVersion } from "~/components/VersionLine";
import { formatDate } from "~/utils/format";
import { signingStatusLabel } from "~/utils/trust";
import { plural } from "~/utils/format";

type Summary = components["schemas"]["ArtifactVersionSummary"];
type Workload = components["schemas"]["RunningWorkloadResponse"];

/**
 * The version line's inputs from what the page already fetched.
 *
 * `newestFirst` is the versions query's own order (highest version first); the
 * line reads oldest to newest, so it is reversed here. A version is "running"
 * when a workload names its SBOM or its version key (one version can have an
 * SBOM per platform, and a workload names only the one its digest matched).
 * Clusters become tracks hung at the newest version they run; `behind` counts
 * the versions between that and the newest one on the line.
 */
export function buildVersionLine(
    newestFirst: readonly Summary[],
    workloads: readonly Workload[],
): { versions: LineVersion[]; tracks: LineTrack[] } {
    const runsVersion = (s: Summary, w: Workload) =>
        w.sbomId === s.sbomId || (w.subjectVersion !== undefined && w.subjectVersion === s.versionKey);

    const versions: LineVersion[] = [...newestFirst].reverse().map((s) => ({
        key: s.versionKey,
        when: formatDate(s.createdAt),
        vulns: s.vulns,
        matched: s.vulnMatched,
        signing: signingStatusLabel(s.signingStatus),
        running: workloads.some((w) => runsVersion(s, w)),
    }));

    const byCluster = new Map<string, Workload[]>();
    for (const w of workloads) byCluster.set(w.clusterName, [...(byCluster.get(w.clusterName) ?? []), w]);

    const tracks: LineTrack[] = [];
    for (const [cluster, rows] of [...byCluster].sort(([a], [b]) => a.localeCompare(b))) {
        // Position in newest-first order: 0 is the newest, so it is also "behind".
        const idx = newestFirst.findIndex((s) => rows.some((w) => runsVersion(s, w)));
        if (idx < 0) continue; // runs a version this page of versions does not hold
        const pods = rows.reduce((n, w) => n + w.podCount, 0);
        tracks.push({
            cluster,
            at: newestFirst[idx].versionKey,
            detail: plural(pods, "pod"),
            behind: idx,
        });
    }
    return { versions, tracks };
}
