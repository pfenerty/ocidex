import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { join } from "node:path";

/**
 * The one-job-per-hue split documented in index.css.
 *
 *   brand     (--color-brand)      the mark only
 *   ink       (--color-ink)        the one primary action
 *   secondary (--color-secondary)  navigation and state
 *   severity  (--color-severity-*) findings, and nothing else
 *
 * Nothing in the type system or the linter can tell those apart, and the
 * failure mode this guards against is tokens drifting into interchangeable
 * use. So the rule is asserted here: any new use of the brand outside the
 * mark, or of the brand for state, fails the build.
 */

const SRC = __dirname;

function read(rel: string): string {
    return readFileSync(join(SRC, rel), "utf-8");
}

// Brand gold fills the primary action and the mark. It is never a status
// colour: severity, success and danger each have their own tokens, so gold
// cannot be mistaken for a finding.
describe("brand gold is the primary action", () => {
    it.each([".btn-primary {", ".btn-primary:hover {"])("index.css: %s", (selector) => {
        const css = read("index.css");
        const at = css.indexOf(selector);
        expect(at, `no rule ${selector}`).toBeGreaterThan(-1);
        const body = css.slice(at, css.indexOf("}", at));
        expect(body).toContain("--color-brand");
        expect(body).not.toContain("--color-ink");
    });

    it("is not borrowed by severity or job-state vocabularies", () => {
        for (const f of ["components/VulnBadge.css", "pages/admin/jobs/jobCells.tsx"]) {
            expect(read(f), f).not.toContain("--color-brand");
        }
    });
});

describe("navigation and state use the secondary token", () => {
    // Each of these once shipped brand red, so red marked "where you are" with
    // exactly the same colour as "this deletes something". Now they share the
    // secondary token (gold), which has no overlap with the severity ramp.
    it.each([
        ["index.css", ".tab-bar button.active"],
        ["components/TileBand.css", ".tile.active"],
        ["components/Layout.css", ".topbar nav a.active"],
        ["components/ThemeToggle.css", ".theme-icon.active"],
    ])("%s: %s", (file, selector) => {
        const css = read(file);
        const escaped = selector.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
        // The selector may be one of several in a comma-separated list — the
        // tab strip styles `button` and `a` together — so anything up to the
        // opening brace that is still part of the same selector list counts.
        const m = new RegExp(`${escaped}[^{}]*\\{([^}]*)\\}`).exec(css);
        if (m === null) throw new Error(`no rule for ${selector} in ${file}`);
        expect(m[1]).toContain("--color-secondary");
        expect(m[1]).not.toContain("--color-brand");
    });
});

describe("status vocabularies do not borrow the brand", () => {
    it("gives critical severity its own token", () => {
        // Otherwise restyling the brand silently restyles the top of the
        // severity scale, which is a different thing that happens to be red.
        expect(read("components/VulnBadge.css")).toContain("--color-severity-critical");
        expect(read("index.css")).toMatch(/--color-severity-critical:\s*#[0-9A-Fa-f]{6}/);
    });

    it("names every job state with a semantic token", () => {
        const cells = read("pages/admin/jobs/jobCells.tsx");
        const states = /JOB_STATE_COLORS[^}]*}/.exec(cells)?.[0] ?? "";
        expect(states).not.toContain("--color-brand");
        // --color-error has never been defined; it was falling through to a
        // hardcoded hex fallback that no theme could override.
        expect(states).not.toContain("--color-error");
    });
});

describe("--color-info", () => {
    it("aliases --color-secondary rather than repeating its hex", () => {
        // Two names for one colour is how they end up as two colours.
        const matches = [...read("index.css").matchAll(/--color-info:\s*([^;]+);/g)].map(
            (m) => m[1].trim(),
        );
        expect(matches.length).toBeGreaterThan(0);
        expect(matches.every((v) => v === "var(--color-secondary)")).toBe(true);
    });
});
