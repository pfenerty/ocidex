import type { JSX } from "solid-js";
import { Show } from "solid-js";
import { StatusPill } from "~/components/ui/Badge";

const SOURCES: Record<string, string> = {
    buildkit: "the image's BuildKit SBOM attestation",
    cosign: "a cosign SBOM attestation",
    referrer: "an SBOM attached to the image as an OCI referrer",
};

/** Hover text for a declared package: who claimed it, and what that means. */
export function declaredTitle(source: string): string {
    return (
        `Declared by ${SOURCES[source] ?? `an attached SBOM (${source})`}, not observed by OCIDex's scan. ` +
        "It is the producer's claim about what the image contains."
    );
}

/**
 * ADR-0059 M5: a package merged from a registry-attached SBOM. OCIDex's own
 * scan did not find it, so it is labelled rather than shown as an observation.
 * Renders nothing for an observed package.
 */
export function DeclaredBadge(props: { source: string | undefined }): JSX.Element {
    return (
        <Show when={props.source}>
            {(src) => (
                <span class="ml-2">
                    <StatusPill variant="default" title={declaredTitle(src())}>
                        declared
                    </StatusPill>
                </span>
            )}
        </Show>
    );
}
