import "./RunPosture.css";
import { For, Show } from "solid-js";
import type { ArtifactSummary } from "~/api/client";
import { posture, type Posture } from "~/components/VersionLine";

const ORDER: Posture[] = ["critical", "high", "medium", "low", "clean", "unscanned"];
const LABEL: Record<Posture, string> = {
    critical: "with criticals",
    high: "worst is high",
    medium: "worst is medium",
    low: "worst is low",
    clean: "scanned, nothing matched",
    unscanned: "not scanned",
};

/** Count running artifacts by their worst finding. */
export function runPostureCounts(rows: readonly Pick<ArtifactSummary, "vulns" | "vulnMatched">[]): Record<Posture, number> {
    const out: Record<Posture, number> = { critical: 0, high: 0, medium: 0, low: 0, clean: 0, unscanned: 0 };
    for (const r of rows) out[posture({ vulns: r.vulns, matched: r.vulnMatched })] += 1;
    return out;
}

/**
 * What you run, by worst finding: a stacked bar with every segment named in
 * text beside it. Built from the artifacts list filtered to `running`, so it is
 * the images in clusters the caller can see, not the whole catalog.
 */
export function RunPosture(props: { rows: readonly ArtifactSummary[] }) {
    const counts = () => runPostureCounts(props.rows);
    return (
        <Show when={props.rows.length > 0}>
            <section class="run-posture" aria-label="Running images by worst finding">
                <h2>
                    Running now <span>{props.rows.length} {props.rows.length === 1 ? "image" : "images"}</span>
                </h2>
                <div class="run-posture-bar" aria-hidden="true">
                    <For each={ORDER.filter((k) => counts()[k] > 0)}>
                        {(k) => <span data-posture={k} style={{ "flex-grow": counts()[k] }} />}
                    </For>
                </div>
                <ul class="run-posture-legend">
                    <For each={ORDER.filter((k) => counts()[k] > 0)}>
                        {(k) => (
                            <li data-posture={k}>
                                <strong>{counts()[k]}</strong> {LABEL[k]}
                            </li>
                        )}
                    </For>
                </ul>
            </section>
        </Show>
    );
}
