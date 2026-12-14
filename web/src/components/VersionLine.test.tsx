// @vitest-environment happy-dom
import { describe, it, expect, afterEach } from "vitest";
import { render, cleanup } from "@solidjs/testing-library";
import { VersionLine, posture, windowVersions, type LineVersion } from "./VersionLine";

const v = (key: string, critical = 0, extra: Partial<LineVersion> = {}): LineVersion => ({
    key,
    vulns: { critical, high: 0, medium: 0, low: 0, unknown: 0, total: critical, fixable: 0 },
    matched: true,
    ...extra,
});

describe("posture", () => {
    it.each([
        ["critical wins", { vulns: { critical: 1, high: 3, medium: 0, low: 0, unknown: 0, total: 4, fixable: 0 }, matched: true }, "critical"],
        ["high", { vulns: { critical: 0, high: 2, medium: 0, low: 0, unknown: 0, total: 2, fixable: 0 }, matched: true }, "high"],
        ["clean", { vulns: { critical: 0, high: 0, medium: 0, low: 0, unknown: 0, total: 0, fixable: 0 }, matched: true }, "clean"],
        ["unmatched is not clean", { vulns: { critical: 0, high: 0, medium: 0, low: 0, unknown: 0, total: 0, fixable: 0 }, matched: false }, "unscanned"],
        ["findings on record beat an unset matched flag", { vulns: { critical: 1, high: 0, medium: 0, low: 0, unknown: 0, total: 1, fixable: 0 }, matched: false }, "critical"],
        ["no summary", { matched: true }, "unscanned"],
    ] as const)("%s", (_n, input, want) => {
        expect(posture(input)).toBe(want);
    });
});

describe("windowVersions", () => {
    it("keeps the newest and counts the rest", () => {
        const w = windowVersions([1, 2, 3, 4, 5], 3);
        expect(w.shown).toEqual([3, 4, 5]);
        expect(w.hidden).toBe(2);
    });
    it("shows everything when it fits", () => {
        expect(windowVersions([1, 2], 3)).toEqual({ shown: [1, 2], hidden: 0 });
    });
});

describe("VersionLine", () => {
    afterEach(cleanup);
    it("renders one list item per version with text for every fact", () => {
        const { container } = render(() => (
            <VersionLine versions={[v("v1.0"), v("v1.1", 2, { running: true, signing: "Verified" })]} />
        ));
        const items = container.querySelectorAll("li.vline-station");
        expect(items.length).toBe(2);
        expect(items[1].textContent).toContain("critical findings, running");
        expect(items[1].textContent).toContain("Verified");
    });

    it("collapses older versions into a marker and places tracks by column", () => {
        const versions = ["a", "b", "c", "d"].map((k) => v(k));
        const { container } = render(() => (
            <VersionLine versions={versions} max={2} tracks={[{ cluster: "prod", at: "d", detail: "3 pods", behind: 0 }]} />
        ));
        expect(container.querySelector(".vline-break")?.textContent).toContain("+2 older");
        const track = container.querySelector<HTMLElement>(".vline-track");
        // break marker is column 1, c is 2, d is 3
        expect(track?.style.gridColumn).toContain("3");
    });

    it("says how far behind a track is, in words", () => {
        const { container } = render(() => (
            <VersionLine versions={[v("a"), v("b")]} tracks={[{ cluster: "dev", at: "a", detail: "1 pod", behind: 1 }]} />
        ));
        expect(container.querySelector(".vline-behind")?.textContent).toBe("1 behind");
    });
});
