// @vitest-environment happy-dom
import { describe, it, expect } from "vitest";
import { render } from "@solidjs/testing-library";
import { DeclaredBadge, declaredTitle } from "./DeclaredBadge";

describe("DeclaredBadge", () => {
    it("renders nothing for an observed package", () => {
        const { container } = render(() => <DeclaredBadge source={undefined} />);
        expect(container.textContent).toBe("");
    });

    it("labels a declared package and names its source on hover", () => {
        const { container } = render(() => <DeclaredBadge source="cosign" />);
        const pill = container.querySelector(".badge");
        expect(pill?.textContent).toBe("declared");
        expect(pill?.getAttribute("title")).toContain("a cosign SBOM attestation");
    });

    it("falls back to the raw source name", () => {
        expect(declaredTitle("sigstore-bundle")).toContain("an attached SBOM (sigstore-bundle)");
    });
});
