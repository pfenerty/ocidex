package service

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/pfenerty/ocidex/internal/repository"
)

func (s *searchService) GetArtifact(ctx context.Context, idStr string, vis VisibilityFilter) (ArtifactDetail, error) {
	id, err := parseID(idStr)
	if err != nil {
		return ArtifactDetail{}, err
	}
	q := repository.New(s.db)

	// Access check.
	visible, err := q.IsArtifactVisible(ctx, repository.IsArtifactVisibleParams{
		AID:           id,
		UserID:        uuidOrNull(vis.UserID),
		IsAdmin:       visAdminBool(vis),
		KeyNamespaces: vis.keyNamespaces(),
	})
	if err != nil {
		return ArtifactDetail{}, fmt.Errorf("checking artifact visibility: %w", err)
	}
	if !visible {
		return ArtifactDetail{}, ErrNotFound
	}

	row, err := q.GetArtifact(ctx, repository.GetArtifactParams{
		ID:            id,
		UserID:        uuidOrNull(vis.UserID),
		IsAdmin:       visAdminBool(vis),
		KeyNamespaces: vis.keyNamespaces(),
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ArtifactDetail{}, ErrNotFound
		}
		return ArtifactDetail{}, fmt.Errorf("getting artifact: %w", err)
	}

	// Count visible SBOMs for this artifact.
	sbomCount, err := q.CountSBOMsByArtifact(ctx, repository.CountSBOMsByArtifactParams{
		ArtifactID:    id,
		UserID:        uuidOrNull(vis.UserID),
		IsAdmin:       visAdminBool(vis),
		KeyNamespaces: vis.keyNamespaces(),
	})
	if err != nil {
		return ArtifactDetail{}, fmt.Errorf("counting sboms: %w", err)
	}

	// The detail response inherits SufficientSbomCount from ArtifactSummary and
	// the band shows enrichment coverage, so it is counted here too; left unset
	// it would serialize as 0 while the list endpoint reports the real figure.
	sufficientCount, err := q.CountSufficientSBOMsByArtifact(ctx, repository.CountSufficientSBOMsByArtifactParams{
		ArtifactID:    id,
		UserID:        uuidOrNull(vis.UserID),
		IsAdmin:       visAdminBool(vis),
		KeyNamespaces: vis.keyNamespaces(),
	})
	if err != nil {
		return ArtifactDetail{}, fmt.Errorf("counting sufficiently enriched sboms: %w", err)
	}

	versionCount, err := q.CountArtifactVersions(ctx, repository.CountArtifactVersionsParams{
		ArtifactID:    id,
		UserID:        uuidOrNull(vis.UserID),
		IsAdmin:       visAdminBool(vis),
		KeyNamespaces: vis.keyNamespaces(),
	})
	if err != nil {
		return ArtifactDetail{}, fmt.Errorf("counting versions: %w", err)
	}

	packageCount, err := q.CountLatestVersionPackages(ctx, repository.CountLatestVersionPackagesParams{
		ArtifactID: id,
		UserID:     uuidOrNull(vis.UserID),
		IsAdmin:    visAdminBool(vis),
	})
	if err != nil {
		return ArtifactDetail{}, fmt.Errorf("counting packages: %w", err)
	}

	// The watch flag is per-caller, so it is skipped entirely when there is no
	// caller — an anonymous request has no watchlist to be on.
	var watched bool
	if vis.UserID != "" {
		watched, err = q.IsArtifactWatched(ctx, repository.IsArtifactWatchedParams{
			UserID:     uuidOrNull(vis.UserID),
			ArtifactID: id,
		})
		if err != nil {
			return ArtifactDetail{}, fmt.Errorf("checking artifact watch: %w", err)
		}
	}

	return ArtifactDetail{
		ArtifactSummary: ArtifactSummary{
			ID:                  row.ID.String(),
			Type:                row.Type,
			Name:                row.Name,
			Group:               textToPtr(row.GroupName),
			SbomCount:           sbomCount,
			SufficientSbomCount: sufficientCount,
			SigningStatus:       row.SigningStatus,
			EntryNumber:         row.EntryNumber,
		},
		Purl:         textToPtr(row.Purl),
		Cpe:          textToPtr(row.Cpe),
		CreatedAt:    row.CreatedAt.Time,
		VersionCount: versionCount,
		PackageCount: packageCount,
		Watched:      watched,
	}, nil
}

func (s *searchService) ListVersionsByArtifact(ctx context.Context, artifactIDStr string, limit int32, offset int32, mode VersionSortMode, colSort VersionColumnSort, vis VisibilityFilter) (ArtifactVersionsPage, error) {
	artifactID, err := parseID(artifactIDStr)
	if err != nil {
		return ArtifactVersionsPage{}, err
	}
	q := repository.New(s.db)

	// Semver ordering can't be expressed in SQL, so fetch every distinct version
	// (one row each via the newest_per_version CTE) and sort/paginate in Go.
	rows, err := q.ListArtifactVersions(ctx, repository.ListArtifactVersionsParams{
		ArtifactID:    artifactID,
		UserID:        uuidOrNull(vis.UserID),
		IsAdmin:       visAdminBool(vis),
		KeyNamespaces: vis.keyNamespaces(),
		RowLimit:      maxVersionsFetch,
		RowOffset:     0,
	})
	if err != nil {
		return ArtifactVersionsPage{}, fmt.Errorf("listing artifact versions: %w", err)
	}

	all := make([]ArtifactVersion, 0, len(rows))
	for _, row := range rows {
		all = append(all, artifactVersionFromRow(row))
	}

	semverCount := 0
	for _, v := range all {
		if isSemver(v.VersionKey) {
			semverCount++
		}
	}
	hasSemver := semverCount > 0
	resolved := resolveSortMode(mode, semverCount, len(all))

	if resolved == SortSemver {
		filtered := all[:0:0]
		for _, v := range all {
			if isSemver(v.VersionKey) {
				filtered = append(filtered, v)
			}
		}
		all = filtered
	}
	sortVersions(all, resolved)
	if colSort.Column == VersionSortSeverity {
		sortVersionsBySeverity(all, colSort.Desc)
	}

	total := int64(len(all))
	page := paginateVersions(all, limit, offset)

	return ArtifactVersionsPage{
		PagedResult: PagedResult[ArtifactVersion]{
			Data:   page,
			Total:  total,
			Limit:  limit,
			Offset: offset,
		},
		HasSemver:    hasSemver,
		ResolvedMode: resolved,
	}, nil
}

// maxVersionsFetch caps the number of distinct versions pulled for in-Go
// sorting; mirrors the changelog's defensive fetch-all cap.
const maxVersionsFetch = 10000

// artifactVersionFromRow maps a ListArtifactVersions row to an ArtifactVersion.
func artifactVersionFromRow(row repository.ListArtifactVersionsRow) ArtifactVersion {
	v := ArtifactVersion{
		VersionKey:    row.VersionKey,
		SbomID:        row.NewestSbomID.String(),
		SBOMCount:     row.SbomCount,
		Sufficient:    row.EnrichmentSufficient,
		CreatedAt:     row.CreatedAt.Time,
		SigningStatus: row.SigningStatus,
	}
	if row.BuildDate.Valid {
		t := row.BuildDate.Time
		v.BuildDate = &t
	}
	if s, ok := row.ImageVersion.(string); ok && s != "" {
		v.ImageVersion = &s
	}
	if s, ok := row.Revision.(string); ok && s != "" {
		v.Revision = &s
	}
	if s, ok := row.SourceUrl.(string); ok && s != "" {
		v.SourceURL = &s
	}
	// A zero total means sbom_vuln_rollup had no row, since the rollup only
	// records SBOMs that have at least one finding. That is "no known
	// vulnerabilities" or "never scanned" indistinguishably, so it maps to a nil
	// summary rather than an all-zero one: the UI has to say "not scanned"
	// (ADR-044), and an all-zero summary would license it to say "clean".
	v.Vulns = withFixable(vulnSummaryOrNil(row.VulnCritical, row.VulnHigh, row.VulnMedium, row.VulnLow, row.VulnUnknown), row.VulnFixable)
	v.VulnMatched = row.VulnMatched
	v.CountedSBOM = countedSBOM(row.NewestSbomID, row.VersionKey, row.CountedArchitecture)
	v.Flavor = row.Flavor
	if arches, ok := row.Architectures.([]interface{}); ok {
		strs := make([]string, 0, len(arches))
		for _, a := range arches {
			if arch, ok := a.(string); ok && arch != "" {
				strs = append(strs, arch)
			}
		}
		sort.Strings(strs)
		v.Architectures = strs
	}
	return v
}

// sortVersions orders versions descending. SortSemver uses semantic-version
// precedence and SortAll the version line (compareVersionLine); build time,
// falling back to ingestion time, only breaks ties.
func sortVersions(vs []ArtifactVersion, mode VersionSortMode) {
	compare := compareVersionLine
	if mode == SortSemver {
		compare = compareSemver
	}
	sort.SliceStable(vs, func(i, j int) bool {
		if cmp := compare(vs[i].VersionKey, vs[j].VersionKey); cmp != 0 {
			return cmp > 0 // descending
		}
		ti, tj := versionEffectiveTime(vs[i]), versionEffectiveTime(vs[j])
		return ti.After(tj) // descending
	})
}

// VersionSortSeverity is the one column sort the versions list offers beyond
// the mode's own ordering.
const VersionSortSeverity = "severity"

// VersionColumnSort is a column ordering layered on top of a VersionSortMode.
//
// It is deliberately not a third mode: a mode both orders and *filters*
// (SortSemver drops every non-semver version), so folding severity into it
// would silently change which rows the table contains when the user clicked a
// column header.
type VersionColumnSort struct {
	Column string // VersionSortSeverity, or "" for the mode's own ordering
	Desc   bool
}

// ParseVersionColumnSort validates a client-supplied column and direction,
// falling back to the mode's ordering for anything it doesn't recognise.
func ParseVersionColumnSort(column, dir string) VersionColumnSort {
	if column != VersionSortSeverity {
		return VersionColumnSort{}
	}
	return VersionColumnSort{Column: VersionSortSeverity, Desc: dir != "asc"}
}

// sortVersionsBySeverity reorders an already mode-sorted slice worst-first (or
// least-worst-first when ascending). It is stable, so versions of equal severity
// keep the mode's ordering between them.
//
// A version with no summary sorts last in *both* directions. It is unknown, not
// clean; floating it to the top of an ascending sort would present "never
// scanned" as the safest thing on the page, which is the ADR-044 mistake.
func sortVersionsBySeverity(vs []ArtifactVersion, desc bool) {
	sort.SliceStable(vs, func(i, j int) bool {
		a, b := vs[i].Vulns, vs[j].Vulns
		if a == nil || b == nil {
			return b == nil && a != nil
		}
		c := compareSeverityCounts(a, b)
		if desc {
			return c > 0
		}
		return c < 0
	})
}

// compareSeverityCounts orders two summaries worst-first: more criticals wins,
// then more highs, and so on down the scale. Comparing rank by rank rather than
// by a single total keeps one critical ahead of a hundred lows.
func compareSeverityCounts(a, b *VulnSummary) int {
	for _, pair := range [][2]int{
		{a.Critical, b.Critical},
		{a.High, b.High},
		{a.Medium, b.Medium},
		{a.Low, b.Low},
		{a.Unknown, b.Unknown},
	} {
		if pair[0] != pair[1] {
			if pair[0] > pair[1] {
				return 1
			}
			return -1
		}
	}
	return 0
}

// versionEffectiveTime returns the build time when known, else ingestion time.
func versionEffectiveTime(v ArtifactVersion) time.Time {
	if v.BuildDate != nil {
		return *v.BuildDate
	}
	return v.CreatedAt
}

// paginateVersions applies offset/limit to an already-sorted slice.
func paginateVersions(vs []ArtifactVersion, limit, offset int32) []ArtifactVersion {
	if offset < 0 {
		offset = 0
	}
	start := int(offset)
	if start >= len(vs) {
		return []ArtifactVersion{}
	}
	end := len(vs)
	if limit > 0 && start+int(limit) < end {
		end = start + int(limit)
	}
	return vs[start:end]
}

// CountArtifacts returns how many artifacts ListArtifacts would page through
// under filter, ignoring its cursor.
func (s *searchService) CountArtifacts(ctx context.Context, filter ArtifactFilter) (int64, error) {
	n, err := repository.New(s.db).CountArtifacts(ctx, repository.CountArtifactsParams{
		Type:              textOrNull(filter.Type),
		Name:              textOrNull(filter.Name),
		RequireSufficient: boolOrNull(filter.RequireSufficient),
		Signing:           textOrNull(filter.Signing),
		MinSeverity:       textOrNull(filter.MinSeverity),
		Running:           boolOrNull(filter.Running),
		Namespace:         textOrNull(filter.Namespace),
		IsAdmin:           visAdminBool(filter.Visibility),
		KeyNamespaces:     filter.Visibility.keyNamespaces(),
		UserID:            uuidOrNull(filter.Visibility.UserID),
		OwnedOnly:         filter.Visibility.ownedFlag(),
	})
	if err != nil {
		return 0, fmt.Errorf("counting artifacts: %w", err)
	}
	return n, nil
}

func (s *searchService) ListArtifacts(ctx context.Context, filter ArtifactFilter) (CursorPage[ArtifactSummary], error) {
	q := repository.New(s.db)

	// Fetch one extra row to detect whether a further page exists.
	rows, err := q.ListArtifacts(ctx, repository.ListArtifactsParams{
		Type:              textOrNull(filter.Type),
		Name:              textOrNull(filter.Name),
		RequireSufficient: boolOrNull(filter.RequireSufficient),
		Signing:           textOrNull(filter.Signing),
		MinSeverity:       textOrNull(filter.MinSeverity),
		Running:           boolOrNull(filter.Running),
		Namespace:         textOrNull(filter.Namespace),
		IsAdmin:           visAdminBool(filter.Visibility),
		KeyNamespaces:     filter.Visibility.keyNamespaces(),
		UserID:            uuidOrNull(filter.Visibility.UserID),
		OwnedOnly:         filter.Visibility.ownedFlag(),
		HasCursor:         pgtype.Bool{Bool: filter.HasCursor, Valid: true},
		CursorName:        textOrNull(filter.CursorName),
		CursorType:        textOrNull(filter.CursorType),
		CursorID:          uuidOrNull(filter.CursorID),
		SortKey:           filter.Sort,
		SortDir:           sortDirSign(filter.SortDesc),
		RowOffset:         filter.Offset,
		RowLimit:          filter.Limit + 1,
	})
	if err != nil {
		return CursorPage[ArtifactSummary]{}, fmt.Errorf("listing artifacts: %w", err)
	}

	hasMore := len(rows) > int(filter.Limit)
	if hasMore {
		rows = rows[:filter.Limit]
	}

	items := make([]ArtifactSummary, 0, len(rows))
	for _, row := range rows {
		items = append(items, ArtifactSummary{
			ID:                  row.ID.String(),
			Type:                row.Type,
			Name:                row.Name,
			Group:               textToPtr(row.GroupName),
			SbomCount:           row.SbomCount,
			SufficientSbomCount: row.SufficientSbomCount,
			SigningStatus:       row.SigningStatus,
			LastIngestedAt:      timestamptzToPtr(row.LastIngestedAt),
			EntryNumber:         row.EntryNumber,
			// Zero total means sbom_vuln_rollup had no row for the newest
			// SBOM, since the rollup only records SBOMs with at least one
			// finding. That is "no known vulnerabilities" or "never scanned"
			// indistinguishably, so it maps to a nil summary rather than an
			// all-zero one; VulnMatched is what tells the two apart (ADR-044).
			Vulns:       withFixable(vulnSummaryOrNil(row.VulnCritical, row.VulnHigh, row.VulnMedium, row.VulnLow, row.VulnUnknown), row.VulnFixable),
			CountedSBOM: countedSBOM(row.CountedSbomID, row.CountedVersion.String, row.CountedArchitecture),
			VulnMatched: row.VulnMatched,

			UnidentifiedJavaScript: unidentifiedJavaScriptFromColumns(row.UnidentifiedJsFiles, row.UnidentifiedJsBytes),
		})
	}

	if err := s.attachCriticalHistory(ctx, q, items, filter.Visibility); err != nil {
		return CursorPage[ArtifactSummary]{}, err
	}
	if err := s.attachRunningClusters(ctx, q, items, filter.Visibility); err != nil {
		return CursorPage[ArtifactSummary]{}, err
	}

	return CursorPage[ArtifactSummary]{Data: items, HasMore: hasMore}, nil
}

// attachRunningClusters fills RunningIn for one page of artifacts with a
// single query, for the same reason attachCriticalHistory does.
func (s *searchService) attachRunningClusters(ctx context.Context, q *repository.Queries, items []ArtifactSummary, vis VisibilityFilter) error {
	if len(items) == 0 {
		return nil
	}
	ids := make([]pgtype.UUID, 0, len(items))
	index := make(map[string]int, len(items))
	for i, it := range items {
		id, err := parseID(it.ID)
		if err != nil {
			return err
		}
		ids = append(ids, id)
		index[it.ID] = i
	}
	rows, err := q.ListArtifactRunningClusters(ctx, repository.ListArtifactRunningClustersParams{
		ArtifactIds:   ids,
		UserID:        uuidOrNull(vis.UserID),
		IsAdmin:       visAdminBool(vis),
		KeyNamespaces: vis.keyNamespaces(),
	})
	if err != nil {
		return fmt.Errorf("listing artifact running clusters: %w", err)
	}
	for _, r := range rows {
		if i, ok := index[r.ArtifactID.String()]; ok {
			items[i].RunningIn = append(items[i].RunningIn, r.ClusterName)
		}
	}
	return nil
}

// attachCriticalHistory fills CriticalHistory for one page of artifacts with a
// single query, so the list's main query does not grow a second lateral.
func (s *searchService) attachCriticalHistory(ctx context.Context, q *repository.Queries, items []ArtifactSummary, vis VisibilityFilter) error {
	if len(items) == 0 {
		return nil
	}
	ids := make([]pgtype.UUID, 0, len(items))
	index := make(map[string]int, len(items))
	for i, it := range items {
		id, err := parseID(it.ID)
		if err != nil {
			return err
		}
		ids = append(ids, id)
		index[it.ID] = i
	}
	rows, err := q.ListArtifactCriticalHistory(ctx, repository.ListArtifactCriticalHistoryParams{
		ArtifactIds:   ids,
		UserID:        uuidOrNull(vis.UserID),
		IsAdmin:       visAdminBool(vis),
		KeyNamespaces: vis.keyNamespaces(),
	})
	if err != nil {
		return fmt.Errorf("listing artifact critical history: %w", err)
	}
	for _, r := range rows {
		i, ok := index[r.ArtifactID.String()]
		if !ok {
			continue
		}
		point := VersionCritical{VersionKey: r.VersionKey, Architecture: r.Architecture}
		if r.Scanned {
			c := r.Critical
			point.Critical = &c
		}
		items[i].CriticalHistory = append(items[i].CriticalHistory, point)
	}
	return nil
}

// sortDirSign maps a direction onto the multiplier the ORDER BY in
// ListArtifacts uses to flip its severity keys without a second set of them.
func sortDirSign(desc bool) int32 {
	if desc {
		return 1
	}
	return -1
}

// vulnSummaryOrNil folds rollup counts into a summary, or nil when they are all
// zero. See the ADR-044 note at the call sites: zero is absence of a rollup
// row, which is unknown rather than clean, and a non-nil all-zero summary would
// withFixable records the fixable count on a summary read from
// sbom_vuln_rollup. A nil summary stays nil: no findings to divide.
func withFixable(v *VulnSummary, fixable int64) *VulnSummary {
	if v == nil {
		return nil
	}
	n := int(fixable)
	v.Fixable = &n
	return v
}

// let a renderer claim otherwise.
func vulnSummaryOrNil(critical, high, medium, low, unknown int64) *VulnSummary {
	total := critical + high + medium + low + unknown
	if total == 0 {
		return nil
	}
	return &VulnSummary{
		Critical: int(critical),
		High:     int(high),
		Medium:   int(medium),
		Low:      int(low),
		Unknown:  int(unknown),
		Total:    int(total),
	}
}

// ArtifactLicenseSummary is the license breakdown of one SBOM of an artifact,
// and which SBOM that is. SbomID is empty when the artifact has none.
type ArtifactLicenseSummary struct {
	Licenses       []LicenseCount
	SbomID         string
	SubjectVersion *string
	SbomCreatedAt  *time.Time
}

// GetArtifactLicenseSummary returns aggregated license counts for an artifact's
// most recently ingested SBOM, and names that SBOM.
func (s *searchService) GetArtifactLicenseSummary(ctx context.Context, artifactIDStr string, vis VisibilityFilter) (ArtifactLicenseSummary, error) {
	artifactID, err := parseID(artifactIDStr)
	if err != nil {
		return ArtifactLicenseSummary{}, err
	}
	q := repository.New(s.db)

	// Access check.
	visible, err := q.IsArtifactVisible(ctx, repository.IsArtifactVisibleParams{
		AID:           artifactID,
		UserID:        uuidOrNull(vis.UserID),
		IsAdmin:       visAdminBool(vis),
		KeyNamespaces: vis.keyNamespaces(),
	})
	if err != nil {
		return ArtifactLicenseSummary{}, fmt.Errorf("checking artifact visibility: %w", err)
	}
	if !visible {
		return ArtifactLicenseSummary{}, ErrNotFound
	}

	rows, err := q.LicenseSummaryByArtifact(ctx, artifactID)
	if err != nil {
		return ArtifactLicenseSummary{}, fmt.Errorf("querying license summary: %w", err)
	}

	items := make([]LicenseCount, 0, len(rows))
	for _, row := range rows {
		spdx := textToPtr(row.SpdxID)
		items = append(items, LicenseCount{
			ID:             row.ID.String(),
			SpdxID:         spdx,
			Name:           row.Name,
			URL:            textToPtr(row.Url),
			ComponentCount: row.ComponentCount,
			Category:       classifyLicense(spdx),
		})
	}

	out := ArtifactLicenseSummary{Licenses: items}
	ref, err := q.GetLatestSBOMRef(ctx, artifactID)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
	case err != nil:
		return ArtifactLicenseSummary{}, fmt.Errorf("finding latest sbom: %w", err)
	default:
		out.SbomID = ref.ID.String()
		out.SubjectVersion = textToPtr(ref.SubjectVersion)
		if ref.CreatedAt.Valid {
			t := ref.CreatedAt.Time
			out.SbomCreatedAt = &t
		}
	}
	return out, nil
}

// ArtifactVulnSummary is the vulnerability tile's figure for one artifact:
// per-severity counts over the newest SBOM of its highest version, and that
// version's name. Summary is nil when nothing is recorded.
type ArtifactVulnSummary struct {
	Summary        *VulnSummary
	SubjectVersion string
	// Counted is the SBOM the summary counts; nil when the viewer sees none.
	Counted *CountedSBOM
	// Matched reports that the counted SBOM has been matched against the
	// vulnerability store, so an absent Summary means no findings rather than
	// never scanned.
	Matched bool
}

// GetArtifactVulnSummary returns per-severity vuln counts for the newest SBOM
// of an artifact's highest version, and which version that is.
func (s *searchService) GetArtifactVulnSummary(ctx context.Context, artifactIDStr string, vis VisibilityFilter) (ArtifactVulnSummary, error) {
	artifactID, err := parseID(artifactIDStr)
	if err != nil {
		return ArtifactVulnSummary{}, err
	}
	q := repository.New(s.db)

	visible, err := q.IsArtifactVisible(ctx, repository.IsArtifactVisibleParams{
		AID:           artifactID,
		UserID:        uuidOrNull(vis.UserID),
		IsAdmin:       visAdminBool(vis),
		KeyNamespaces: vis.keyNamespaces(),
	})
	if err != nil {
		return ArtifactVulnSummary{}, fmt.Errorf("checking artifact visibility: %w", err)
	}
	if !visible {
		return ArtifactVulnSummary{}, ErrNotFound
	}

	match, err := q.GetLatestArtifactSBOMMatch(ctx, repository.GetLatestArtifactSBOMMatchParams{
		ArtifactID: artifactID,
		UserID:     uuidOrNull(vis.UserID),
		IsAdmin:    visAdminBool(vis),
	})
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return ArtifactVulnSummary{}, fmt.Errorf("checking vuln match: %w", err)
	}
	counted := countedSBOM(match.SbomID, match.SubjectVersion, match.Architecture)
	row, err := q.GetArtifactVulnSummary(ctx, repository.GetArtifactVulnSummaryParams{
		ArtifactID: artifactID,
		UserID:     uuidOrNull(vis.UserID),
		IsAdmin:    visAdminBool(vis),
	})
	if errors.Is(err, pgx.ErrNoRows) {
		// No SBOM the viewer can see: nothing was counted.
		return ArtifactVulnSummary{}, nil
	}
	if err != nil {
		return ArtifactVulnSummary{}, fmt.Errorf("querying artifact vuln summary: %w", err)
	}
	// All zeros is no rollup row, which is "no findings" or "not scanned";
	// Matched tells the caller which (ADR-044).
	return ArtifactVulnSummary{
		Summary:        withFixable(vulnSummaryOrNil(row.Critical, row.High, row.Medium, row.Low, row.Unknown), row.Fixable),
		SubjectVersion: row.SubjectVersion,
		Counted:        counted,
		Matched:        match.Matched,
	}, nil
}

// ListArtifactVulns returns one page of the artifact's vulnerability list.
//
// Scope note: this is wider than GetArtifactVulnSummary, which counts the
// artifact's newest SBOM only. This list covers the newest SBOM of each of the
// most recent params.VersionScope versions, because its job is to say *which
// versions* carry a finding — the question /vulnerabilities/{id} sends a reader
// here with. The band tile and this tab therefore report different totals by
// design; the tab states its scope.
//
// The version cap exists because, uncapped, this walked every version of the
// artifact and timed out on the widest one in the corpus. Both the cap and the
// artifact's true version count come back on the page so the tab can say which
// slice of history the numbers describe — an unstated truncation would be worse
// than the timeout it replaces.
func (s *searchService) ListArtifactVulns(ctx context.Context, artifactIDStr string, params ArtifactVulnParams, vis VisibilityFilter) (ArtifactVulnPage, error) {
	artifactID, err := parseID(artifactIDStr)
	if err != nil {
		return ArtifactVulnPage{}, err
	}
	q := repository.New(s.db)

	visible, err := q.IsArtifactVisible(ctx, repository.IsArtifactVisibleParams{
		AID:           artifactID,
		UserID:        uuidOrNull(vis.UserID),
		IsAdmin:       visAdminBool(vis),
		KeyNamespaces: vis.keyNamespaces(),
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ArtifactVulnPage{}, ErrNotFound
		}
		return ArtifactVulnPage{}, fmt.Errorf("checking artifact visibility: %w", err)
	}
	if !visible {
		return ArtifactVulnPage{}, ErrNotFound
	}

	limit, offset := clampPage(params.Limit, params.Offset)
	severity := optionalText(params.Severity)
	vuln := optionalText(params.Vuln)
	scope := clampVersionScope(params.VersionScope)
	scopeArg := pgtype.Int4{Int32: scope, Valid: true}

	// The artifact's full version count is a cheap COUNT over sbom alone — no
	// component join — so reporting how much history the scope leaves out costs
	// nothing next to the query it is describing.
	totalVersions, err := q.CountArtifactVersions(ctx, repository.CountArtifactVersionsParams{
		ArtifactID:    artifactID,
		UserID:        uuidOrNull(vis.UserID),
		IsAdmin:       visAdminBool(vis),
		KeyNamespaces: vis.keyNamespaces(),
	})
	if err != nil {
		return ArtifactVulnPage{}, fmt.Errorf("counting artifact versions: %w", err)
	}

	total, err := q.CountArtifactVulns(ctx, repository.CountArtifactVulnsParams{
		ArtifactID:    artifactID,
		UserID:        uuidOrNull(vis.UserID),
		IsAdmin:       visAdminBool(vis),
		KeyNamespaces: vis.keyNamespaces(),
		Severity:      severity,
		Vuln:          vuln,
		VersionScope:  scopeArg,
	})
	if err != nil {
		return ArtifactVulnPage{}, fmt.Errorf("counting artifact vulns: %w", err)
	}

	sortBy, sortDir := clampSort(params.SortBy, params.SortDir, ArtifactVulnSortKeys)

	rows, err := q.ListArtifactVulns(ctx, repository.ListArtifactVulnsParams{
		ArtifactID:    artifactID,
		UserID:        uuidOrNull(vis.UserID),
		IsAdmin:       visAdminBool(vis),
		KeyNamespaces: vis.keyNamespaces(),
		Severity:      severity,
		Vuln:          vuln,
		SortBy:        sortBy,
		SortDir:       sortDir,
		Limit:         pgtype.Int4{Int32: limit, Valid: true},
		Offset:        pgtype.Int4{Int32: offset, Valid: true},
		VersionScope:  scopeArg,
	})
	if err != nil {
		return ArtifactVulnPage{}, fmt.Errorf("listing artifact vulns: %w", err)
	}

	items := make([]ArtifactVulnEntry, len(rows))
	canonicalIDs := make([]string, len(rows))
	for i, r := range rows {
		canonicalIDs[i] = r.CanonicalID
		items[i] = ArtifactVulnEntry{
			ID:                   r.ID,
			CanonicalID:          r.CanonicalID,
			Severity:             r.Severity.String,
			CvssScore:            float4ToPtr(r.CvssScore),
			Summary:              textToPtr(r.Summary),
			AffectedPackageCount: r.AffectedPackageCount,
			AffectedVersionCount: r.AffectedVersionCount,
			AffectedVersions:     []ArtifactVulnVersion{},
		}
	}

	if len(canonicalIDs) > 0 {
		if err := attachArtifactVulnVersions(ctx, q, artifactID, vis, scopeArg, canonicalIDs, items); err != nil {
			return ArtifactVulnPage{}, err
		}
	}

	return ArtifactVulnPage{
		PagedResult:   PagedResult[ArtifactVulnEntry]{Data: items, Total: total, Limit: limit, Offset: offset},
		VersionScope:  scope,
		TotalVersions: totalVersions,
	}, nil
}

// attachArtifactVulnVersions fills in the AffectedVersions of one page of
// findings with a single extra query, one per page rather than one per row.
//
// It takes the same version scope as the list it decorates: a wider scope here
// would attach versions the list itself never looked at, so a row's
// affectedVersionCount and its listed versions would disagree.
func attachArtifactVulnVersions(ctx context.Context, q *repository.Queries, artifactID pgtype.UUID, vis VisibilityFilter, scope pgtype.Int4, canonicalIDs []string, items []ArtifactVulnEntry) error {
	rows, err := q.ListArtifactVulnAffectedVersions(ctx, repository.ListArtifactVulnAffectedVersionsParams{
		ArtifactID:    artifactID,
		UserID:        uuidOrNull(vis.UserID),
		IsAdmin:       visAdminBool(vis),
		KeyNamespaces: vis.keyNamespaces(),
		CanonicalIds:  canonicalIDs,
		VersionScope:  scope,
	})
	if err != nil {
		return fmt.Errorf("listing affected versions: %w", err)
	}

	byCanonical := make(map[string][]ArtifactVulnVersion, len(canonicalIDs))
	for _, r := range rows {
		v := ArtifactVulnVersion{
			Version:              r.VersionKey,
			SbomID:               r.SbomID.String(),
			AffectedPackageCount: r.AffectedPackageCount,
			PackageNames:         []string{},
		}
		// package_names arrives as interface{} because it comes out of
		// array_agg, the same way ListSBOMVulnAffectedPackages' fixed_version
		// does.
		if names, ok := r.PackageNames.([]any); ok {
			for _, n := range names {
				if str, ok := n.(string); ok {
					v.PackageNames = append(v.PackageNames, str)
				}
			}
		}
		byCanonical[r.CanonicalID] = append(byCanonical[r.CanonicalID], v)
	}

	for i := range items {
		if versions := byCanonical[items[i].CanonicalID]; versions != nil {
			items[i].AffectedVersions = versions
		}
	}
	return nil
}

// ResolveArtifactEntryNumber returns the id of the visible artifact with this
// entry number, or ErrNotFound. Invisible and missing are the same answer, so
// a number does not reveal a private artifact.
func (s *searchService) ResolveArtifactEntryNumber(ctx context.Context, entryNumber int64, vis VisibilityFilter) (string, error) {
	id, err := repository.New(s.db).GetArtifactIDByEntryNumber(ctx, repository.GetArtifactIDByEntryNumberParams{
		EntryNumber:   entryNumber,
		UserID:        uuidOrNull(vis.UserID),
		IsAdmin:       visAdminBool(vis),
		KeyNamespaces: vis.keyNamespaces(),
	})
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return "", ErrNotFound
		}
		return "", fmt.Errorf("resolving entry number: %w", err)
	}
	return id.String(), nil
}
