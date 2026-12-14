# Design spike: a direction for the next UI pass

Epic `ocidex-znid`. **Status: decided.** Direction B (Line), cool teal ground; built in epic `ocidex-kmzz`.

PR #321 evolved the existing look and the result was not a visible enough redesign. This spike
picks a new direction before any more app code is written. The comps are static HTML in
[`comps/`](comps/) (open them in a browser; fonts are in `comps/fonts/`). Screenshots are in
[`shots/`](shots/).

## What the direction has to satisfy

From the brief and `PRODUCT.md`:

- An engineer should see the value immediately, without costing experienced users anything.
- Not bland minimalism, and not generic dark SaaS (neon, glow, gradients on near-black).
- Dark is primary. Tinted surfaces and gold areas. A quiet Pokemon motif.
- Posture first, change second: version deltas must not dominate outside the changelog.
- Density and scannability stay. WCAG 2.1 AA.

## Method

Operate-mode surface, so the world may lend only type, palette, density and one signature move. It
may not supply layout, navigation or controls (every control stays a standard one).

Directions came from Impeccable's roll (`seed:7889482699db7d2e`). The roll assigned candidate 6 of
my own list, so that is the one built as direction A. I built my top-ranked candidate as B and the
category standard as C. I ordered the seven candidates after the roll printed its index, so treat
the order as judgment, not a blind ranking.

1. Transit line diagram (Beck): versions as stations on a line, clusters as tracks. **Built as B.**
2. Herbarium sheet with dated determination slips: re-matching history as slips on a specimen.
3. Periodic-table tiles: number, symbol, category colour.
4. Ship classification register: survey status in dense registers.
5. START triage tags: colour-coded severity tags.
6. Paint-chip fan deck: swatch and label, graded hue families. **Assigned by the roll, built as A.**
7. Pharmacopoeia monograph: composition, interactions, warnings.

The roll also dealt six catalog challengers. None beat the assigned direction on both audience
fit and product clarity; the discipline each had that A lacked is noted in the right-hand column.

| Challenger | Verdict | Kept |
|---|---|---|
| Emigre bitmap specimen | declined | Strict type scale (one face, few sizes) |
| Airline timetable slide rack | declined | State as a mark in a fixed column (filled/hollow) |
| Botanical folio | declined | Fixed-scale comparison between versions |
| Convention circle catalog | declined | Locally persisted "seen/triaged" marks |
| Jet-age ticket wallet | declined | A fixed CVE keeps a visible struck state instead of vanishing |
| Split-flap concourse | competitive (audience fit) | Rows are live entities; columns never move |

No image generation was available, so these are code-led HTML comps, per the skill.

## The comps

Same data in all of them: the dev rig's real artifacts, counts and CVEs, extended with synthetic
rows, timings and clusters (each page says so).

| | Artifact page | Artifacts list |
|---|---|---|
| **A. Swatch** | [a-artifact](comps/a-artifact.html) | [a-list](comps/a-list.html) |
| **B. Line** (cool) | [b-artifact](comps/b-artifact.html) | [b-list](comps/b-list.html) |
| **B. Line** (warm ground) | [bw-artifact](comps/bw-artifact.html) | [bw-list](comps/bw-list.html) |
| **C. The usual** | [c-artifact](comps/c-artifact.html) | [c-list](comps/c-list.html) |

![All three at thumbnail size](shots/sheet.png)

### A. Swatch

A committed gold header band, warm bronze surfaces, and a deck of paint-chip cards: a swatch in the
colour of the worst finding, an ivory label with version and counts, and a flag for where it runs.
The list opens with swatch-and-label filter chips and tints each row's left edge by posture.

![A artifact](shots/a-artifact.png)

### B. Line

A side rail drawn as a station list, and on the artifact page the versions as a line with a
station per version. Clusters hang below as tracks tied to the version they run, with their lag
stated ("2 behind"). Versions read as an evolution chain, which carries the Pokedex motif without
any imagery. In the list, each row carries a small version line, and the page opens with what you
run (worst finding per running image) and how much of it is assessed.

![B artifact](shots/b-artifact.png)
![B list](shots/b-list.png)

### C. The usual

Neutral dark, icon sidebar, four stat cards, one indigo accent. It is competent and it is what the
brief rules out. It is here so the choice is made against the real default, not an imagined one.

![C artifact](shots/c-artifact.png)

## Assessment

**A. Swatch**
- Strongest identity at a glance. The fleet chips double as filters and map straight onto the new
  `minSeverity` API filter.
- Costs: a row of equal tiles is the pattern PR #321 removed, only prettier. Bright ivory cards and
  a full gold band are a lot of luminance for an incident at night on a dark theme. The paint-chip
  metaphor is not something an engineer recognises, so it needs a legend ("swatch = worst finding").
  Medium severity (straw) sits close to brand gold.

**B. Line**
- The signature is the product's mechanism. Versions over time, where each runs, and how far behind
  a cluster is: none of that has to be read. Engineers already read git graphs and timelines.
- The same grammar works at row scale (the mini version lines) and in the nav, at low cost.
- Costs: it is a custom visualisation. It needs a plan for 60+ versions (window the line, with a
  break marker for older) and for more than three clusters (lane packing). Ringed-means-running
  must also be carried by the track and a label, not by the ring alone.

**C. The usual**
- Clear and fast to build, and indistinguishable from every other product in the category. It does
  not show lag between shipped and running, which is the product's second claim.

## Recommendation

**B, borrowing two things from A:** the swatch-and-label severity chips as the list's filter row,
and the posture-tinted row edge. Do not take A's gold band or ivory cards.

Open decision, one token set either way: **warm or cool ground.** Warm bronze keeps continuity with
the current brand and makes the teal cluster tracks the one cool accent. Cool teal is more clearly
a new look and makes gold and the severity colours pop harder. I lean warm for continuity; cool is
the bolder read.

## What these comps do not prove

- They are static. Nothing was tested with real data volume (the rig has six versions and two
  clusters), keyboard use, screen readers, or users.
- The line diagram must be a real list or table underneath, with the line drawn over it, never a
  canvas.
- Light theme, empty/loading/error states, narrow widths and motion are not designed.
- Contrast was judged by eye. The contrast contract tests have not been run against these palettes.
- Only the artifact page and the list were comped. Clusters, vulnerabilities, home and the
  changelog are untouched.

## If B is chosen: next stories

1. Tokens and surfaces (palette choice, replacing the current scale), plus the contract tests.
2. App shell: the side rail with the two lines, replacing the top nav.
3. Version-line component (semantic list underneath, windowing, cluster lanes).
4. Artifacts list: run-posture header, swatch filter chips wired to the new API filters, mini lines.
5. Artifact page re-composition around the line.
6. Clusters and vulnerabilities in the same grammar, then home and workspace.
7. Light theme.
