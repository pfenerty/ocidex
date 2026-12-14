import "./VersionLine.css";
import { For, Show } from "solid-js";
import type { VulnSummary } from "~/api/client";
import { VULN_DATA_STATUS } from "~/utils/status";

/** One version on the line, oldest to newest. */
export interface LineVersion {
    key: string;
    /** Short date shown under the label, already formatted. */
    when?: string;
    vulns?: VulnSummary;
    /** The version's SBOM has been matched against the vulnerability store. */
    matched?: boolean;
    /** Already-localised signing label; shown as text, never colour alone. */
    signing?: string;
    running?: boolean;
}

/** A cluster hanging off the line at the version it runs. */
export interface LineTrack {
    cluster: string;
    /** The version key it runs; a key outside the window sits on the break marker. */
    at: string;
    detail: string;
    /** Versions between what it runs and the newest. */
    behind?: number;
}

export type Posture = "critical" | "high" | "medium" | "low" | "clean" | "unscanned";

/**
 * Worst finding in a version. Findings on record decide the posture whatever
 * the matched flag says; zero findings only count as clean when the version was
 * actually matched, because "none recorded" and "never scanned" look the same.
 */
export function posture(v: Pick<LineVersion, "vulns" | "matched">): Posture {
    if (v.vulns === undefined) return "unscanned";
    if (v.vulns.critical > 0) return "critical";
    if (v.vulns.high > 0) return "high";
    if (v.vulns.medium > 0) return "medium";
    if (v.vulns.low > 0 || v.vulns.unknown > 0) return "low";
    return v.matched === true ? "clean" : "unscanned";
}

const POSTURE_LABEL: Record<Posture, string> = {
    critical: "critical findings",
    high: "high findings",
    medium: "medium findings",
    low: "low findings",
    clean: VULN_DATA_STATUS.clean.label,
    unscanned: VULN_DATA_STATUS.unscanned.label,
};

/**
 * The newest `max` versions, oldest first, and how many older ones were left
 * out. A long history is windowed rather than squeezed: every station keeps room
 * for its label.
 */
export function windowVersions<T>(oldestFirst: readonly T[], max: number): { shown: T[]; hidden: number } {
    if (oldestFirst.length <= max) return { shown: [...oldestFirst], hidden: 0 };
    return { shown: oldestFirst.slice(oldestFirst.length - max), hidden: oldestFirst.length - max };
}

/**
 * Versions over time as a line, with the clusters that run them as tracks.
 *
 * The markup is an ordered list; the line is drawn behind it. Everything the
 * drawing says is also text (worst severity, counts, running, signing), so the
 * line adds nothing a screen reader or a greyscale display loses.
 */
export function VersionLine(props: {
    /** Oldest first. */
    versions: readonly LineVersion[];
    tracks?: readonly LineTrack[];
    /** Most stations shown; older ones collapse into a marker. Default 8. */
    max?: number;
}) {
    const win = () => windowVersions(props.versions, props.max ?? 8);
    const col = (key: string): number => {
        const i = win().shown.findIndex((v) => v.key === key);
        // Column 1 is the break marker when present, so stations start after it.
        return i < 0 ? 1 : i + 1 + (win().hidden > 0 ? 1 : 0);
    };
    const cols = () => win().shown.length + (win().hidden > 0 ? 1 : 0);

    return (
        <div class="vline" style={{ "--vline-cols": cols() }}>
            <ol class="vline-stations" aria-label="Versions, oldest to newest">
                <Show when={win().hidden > 0}>
                    <li class="vline-break">
                        <span class="vline-break-mark" aria-hidden="true" />
                        <span class="vline-label">+{win().hidden} older</span>
                    </li>
                </Show>
                <For each={win().shown}>
                    {(v) => {
                        const p = posture(v);
                        return (
                            <li class="vline-station" data-posture={p} data-running={v.running === true ? "true" : undefined}>
                                <span class="vline-label">{v.key}</span>
                                <Show when={v.when !== undefined}>
                                    <span class="vline-when">{v.when}</span>
                                </Show>
                                <span class="vline-dot" aria-hidden="true" />
                                <span class="vline-counts">
                                    <Show when={p !== "unscanned"} fallback={<span>{VULN_DATA_STATUS.unscanned.label.toLowerCase()}</span>}>
                                        <span class={(v.vulns?.critical ?? 0) > 0 ? "vline-sev-critical nz" : "vline-sev-critical"} title="critical">{v.vulns?.critical ?? 0}</span>
                                        <span class={(v.vulns?.high ?? 0) > 0 ? "vline-sev-high nz" : "vline-sev-high"} title="high">{v.vulns?.high ?? 0}</span>
                                        <span class={(v.vulns?.medium ?? 0) > 0 ? "vline-sev-medium nz" : "vline-sev-medium"} title="medium">{v.vulns?.medium ?? 0}</span>
                                        <span class={(v.vulns?.low ?? 0) > 0 ? "vline-sev-low nz" : "vline-sev-low"} title="low">{v.vulns?.low ?? 0}</span>
                                    </Show>
                                </span>
                                <Show when={v.signing !== undefined}>
                                    <span class="vline-signing">{v.signing}</span>
                                </Show>
                                <span class="vline-sr">
                                    {POSTURE_LABEL[p]}
                                    {v.running === true ? ", running" : ""}
                                </span>
                            </li>
                        );
                    }}
                </For>
            </ol>
            <Show when={(props.tracks ?? []).length > 0}>
                <ul class="vline-tracks" aria-label="Where it runs">
                    <For each={props.tracks}>
                        {(t) => (
                            <li class="vline-track" style={{ "grid-column": `${col(t.at)} / span 1` }} data-behind={(t.behind ?? 0) > 0 ? "true" : undefined}>
                                <strong>{t.cluster}</strong>
                                <span>{t.detail}</span>
                                <Show when={(t.behind ?? 0) > 0}>
                                    <span class="vline-behind">{t.behind} behind</span>
                                </Show>
                            </li>
                        )}
                    </For>
                </ul>
            </Show>
        </div>
    );
}
