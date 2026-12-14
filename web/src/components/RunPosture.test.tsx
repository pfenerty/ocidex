// @vitest-environment happy-dom
import { describe, it, expect, afterEach } from "vitest";
import { render, cleanup } from "@solidjs/testing-library";
import { RunPosture, runPostureCounts } from "./RunPosture";

const v = (critical: number, high = 0) => ({ critical, high, medium: 0, low: 0, unknown: 0, total: critical + high, fixable: 0 });

describe("runPostureCounts", () => {
    it("buckets by worst finding and keeps unmatched zero as not scanned", () => {
        const c = runPostureCounts([
            { vulns: v(1), vulnMatched: false },
            { vulns: v(0, 2), vulnMatched: true },
            { vulns: v(0), vulnMatched: true },
            { vulns: v(0), vulnMatched: false },
            {},
        ]);
        expect(c).toEqual({ critical: 1, high: 1, medium: 0, low: 0, clean: 1, unscanned: 2 });
    });
});

describe("RunPosture", () => {
    afterEach(cleanup);

    it("renders nothing when nothing runs", () => {
        const { container } = render(() => <RunPosture rows={[]} />);
        expect(container.querySelector(".run-posture")).toBeNull();
    });

    it("names every segment in text", () => {
        const rows = [{ vulns: v(2), vulnMatched: true }, { vulns: v(0), vulnMatched: true }] as never;
        const { container } = render(() => <RunPosture rows={rows} />);
        expect(container.textContent).toContain("2 images");
        expect(container.textContent).toContain("1 with criticals");
        expect(container.textContent).toContain("1 scanned, nothing matched");
    });
});
