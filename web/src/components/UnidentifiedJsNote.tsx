import "./UnidentifiedJsNote.css";
import type { JSX } from "solid-js";
import { Show } from "solid-js";
import type { components } from "~/types/openapi";
import { StatusPill } from "~/components/ui/Badge";
import { plural } from "~/utils/format";

export type UnidentifiedJavaScript = components["schemas"]["UnidentifiedJavaScript"];

function size(bytes: number): string {
    if (bytes >= 1 << 20) return `${(bytes / (1 << 20)).toFixed(1)} MiB`;
    return `${Math.max(1, Math.round(bytes / 1024))} KiB`;
}

/** The hover text: what was found, and what it means for the counts. */
export function unidentifiedJsTitle(u: UnidentifiedJavaScript): string {
    return (
        `${plural(u.files, "JavaScript file")} (${size(u.bytes)}) belong to no identified npm package. ` +
        "The dependencies bundled into them are not listed, and not matched against vulnerabilities."
    );
}

/**
 * ADR-0059 M6: the scan found bundled JavaScript but no npm component, so the
 * image's JavaScript dependencies are unknown. Renders nothing when not flagged.
 */
export function UnidentifiedJsNote(props: { value: UnidentifiedJavaScript | undefined }): JSX.Element {
    return (
        <Show when={props.value}>
            {(u) => (
                <span class="unidentified-js">
                    <StatusPill variant="warning" title={unidentifiedJsTitle(u())}>
                        bundled JavaScript, dependencies unknown
                    </StatusPill>
                </span>
            )}
        </Show>
    );
}
