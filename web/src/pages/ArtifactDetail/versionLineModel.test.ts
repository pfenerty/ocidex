import { describe, it, expect } from "vitest";
import { buildVersionLine } from "./versionLineModel";

const ver = (key: string, sbomId: string) =>
    ({ versionKey: key, sbomId, createdAt: "2026-12-01T00:00:00Z", vulnMatched: true, sbomCount: 1, sufficient: true }) as never;
const wl = (cluster: string, subjectVersion: string, pods: number) =>
    ({ clusterName: cluster, subjectVersion, sbomId: "x", podCount: pods }) as never;

describe("buildVersionLine", () => {
    const newestFirst = [ver("v3", "s3"), ver("v2", "s2"), ver("v1", "s1")];

    it("reads oldest to newest", () => {
        expect(buildVersionLine(newestFirst, []).versions.map((v) => v.key)).toEqual(["v1", "v2", "v3"]);
    });

    it("marks running versions and counts how far behind a cluster is", () => {
        const { versions, tracks } = buildVersionLine(newestFirst, [wl("prod", "v3", 3), wl("dev", "v1", 1), wl("dev", "v1", 2)]);
        expect(versions.map((v) => v.running)).toEqual([true, false, true]);
        expect(tracks).toEqual([
            { cluster: "dev", at: "v1", detail: "3 pods", behind: 2 },
            { cluster: "prod", at: "v3", detail: "3 pods", behind: 0 },
        ]);
    });

    it("skips a cluster running a version outside the loaded page", () => {
        expect(buildVersionLine(newestFirst, [wl("old", "v0", 1)]).tracks).toEqual([]);
    });
});
