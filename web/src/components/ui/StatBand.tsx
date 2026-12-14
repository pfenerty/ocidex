import "../TileBand.css";
import type { JSX } from "solid-js";
import { For, Show } from "solid-js";
import { Dynamic } from "solid-js/web";

/**
 * One tile of the summary strip. A tile that has somewhere to send the reader
 * sets `href` and renders as a link; any other tile is a plain div. Tiles are
 * never tab controls: the page's TabBar owns tab selection, and a second set of
 * controls that mirrored it (with a selected outline) made two navigation
 * systems on one screen.
 */
export interface StatTile {
    href?: string;
    /** Rendered before `head`, inside the same uppercase label row. */
    icon?: JSX.Element;
    head: JSX.Element;
    value: JSX.Element;
    sub?: JSX.Element;
    /**
     * Extra classes for the value span — in practice a badge class the caller
     * already computes (`trustBadgeClass`, a severity class). Deliberately
     * free-form rather than a fixed `tone` enum: the app's status vocabularies
     * live in `utils/trust.ts` and `VulnBadge.tsx`, and duplicating them here as
     * a third naming scheme is how they drift apart.
     */
    valueClass?: string;
}

/**
 * StatBand is the summary band from `pages/ClusterDetail`'s CoverageBand — the
 * strongest summary surface in the app — made generic and data-driven, so every
 * detail page can put the answer above the fold instead of inventing its own
 * top-of-page treatment (five different ones today).
 *
 * Styling is `components/TileBand.css`. The one change there is that the grid
 * fits as many tiles per row as will hold their content (`auto-fit`) instead of
 * a hardcoded four columns, which had been wrapping the SBOM band's fifth and
 * sixth tiles onto a row of their own. Tile count is therefore not a layout
 * input here — the band takes any number.
 */
export function StatBand(props: { tiles: readonly StatTile[]; class?: string }): JSX.Element {
    return (
        <div class={props.class !== undefined ? `tile-band ${props.class}` : "tile-band"}>
            <For each={props.tiles}>
                {(t) => (
                    <Dynamic component={t.href !== undefined ? "a" : "div"} class="tile" href={t.href}>
                        <span class="tile-head">
                            {t.icon}
                            {t.head}
                        </span>
                        <span class={t.valueClass !== undefined ? `${t.valueClass} tile-value` : "tile-value"}>
                            {t.value}
                        </span>
                        <Show when={t.sub !== undefined}>
                            <span class="tile-sub">{t.sub}</span>
                        </Show>
                    </Dynamic>
                )}
            </For>
        </div>
    );
}
