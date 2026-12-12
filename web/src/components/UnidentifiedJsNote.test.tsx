// @vitest-environment happy-dom
import { describe, it, expect } from "vitest";
import { render } from "@solidjs/testing-library";
import { UnidentifiedJsNote, unidentifiedJsTitle } from "./UnidentifiedJsNote";

describe("UnidentifiedJsNote", () => {
    it("renders nothing when the SBOM is not flagged", () => {
        const { container } = render(() => <UnidentifiedJsNote value={undefined} />);
        expect(container.textContent).toBe("");
    });

    it("names the gap and explains it on hover", () => {
        const { container } = render(() => <UnidentifiedJsNote value={{ files: 2, bytes: 3 << 20 }} />);
        const pill = container.querySelector(".badge-warning");
        expect(pill?.textContent).toBe("bundled JavaScript, dependencies unknown");
        expect(pill?.getAttribute("title")).toContain("2 JavaScript files (3.0 MiB)");
    });

    it("sizes small bundles in KiB", () => {
        expect(unidentifiedJsTitle({ files: 1, bytes: 20480 })).toMatch(/^1 JavaScript file \(20 KiB\)/);
    });
});
