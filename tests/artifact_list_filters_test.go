package tests

import (
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/matryer/is"

	"github.com/pfenerty/ocidex/internal/repository"
	"github.com/pfenerty/ocidex/internal/service"
)

// TestArtifactListFiltersAndSorts: the signing, minSeverity, running and
// namespace filters, the ingested and sboms sorts, and the lastIngestedAt and
// runningIn row fields, all against real rows. The count must agree with the
// filtered list, since the first page's "N of M" comes from a separate query.
func TestArtifactListFiltersAndSorts(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}
	requireTestInfra(t)
	pool, cleanup := setupTestDB(t)
	defer cleanup()
	is := is.New(t)
	ctx := t.Context()
	now := time.Now()
	f := movesFixture{t: t, pool: pool, now: now}

	owner := seedUser(t, pool, 9901, "flt-owner", "member")
	other := seedUser(t, pool, 9902, "flt-other", "member")
	nsA := seedNamespace(t, pool, "flt-a", owner, "public")
	nsB := seedNamespace(t, pool, "flt-b", other, "private")

	// api: three versions, newest one critical, verified, running in "prod".
	api := f.artifact("example.test/api")
	apiOld, _ := f.sbom(nsA, api, tag{version: "1.0.0"})
	apiMid, _ := f.sbom(nsA, api, tag{version: "1.1.0"})
	_, apiDigest := f.sbom(nsA, api, tag{version: "1.2.0", critical: 1})
	// worker: one version, a high finding, signed but never verified.
	worker := f.artifact("example.test/worker")
	workerSBOM, _ := f.sbom(nsA, worker, tag{version: "1.0.0", high: 1})
	// quiet: no findings, no provenance, in a namespace the owner cannot see.
	quiet := f.artifact("example.test/quiet")
	quietSBOM, _ := f.sbom(nsB, quiet, tag{version: "1.0.0"})

	// artifact_visible() admits an artifact with no namespace link at all, so
	// the private namespace only hides quiet once the link exists.
	for _, l := range []struct {
		artifact pgtype.UUID
		ns       string
	}{{api, nsA}, {worker, nsA}, {quiet, nsB}} {
		_, err := pool.Exec(ctx, `INSERT INTO artifact_namespace (artifact_id, namespace_id) VALUES ($1, $2::uuid)`, l.artifact, l.ns)
		is.NoErr(err)
	}

	age := func(sbomID string, days int) {
		_, err := pool.Exec(ctx, `UPDATE sbom SET created_at = $2 WHERE id = $1::uuid`,
			sbomID, now.Add(-time.Duration(days)*24*time.Hour))
		is.NoErr(err)
	}
	age(apiOld, 30)
	age(apiMid, 20)
	var apiNewest string
	is.NoErr(pool.QueryRow(ctx, `SELECT id::text FROM sbom WHERE digest = $1`, apiDigest).Scan(&apiNewest))
	age(apiNewest, 1)
	age(workerSBOM, 5)
	age(quietSBOM, 10)

	for _, p := range []struct{ id, data string }{
		{apiNewest, `{"verified": true, "signaturePresent": true}`},
		{workerSBOM, `{"signaturePresent": true}`},
	} {
		_, err := pool.Exec(ctx, `INSERT INTO enrichment (sbom_id, enricher_name, status, data)
			VALUES ($1::uuid, 'provenance', 'success', $2::jsonb)`, p.id, p.data)
		is.NoErr(err)
	}

	clusterID := seedCluster(t, pool, nsA, "prod")
	is.NoErr(repository.New(pool).UpsertClusterWorkload(ctx, repository.UpsertClusterWorkloadParams{
		ClusterID: mustUUID(t, clusterID), K8sNamespace: "apps", WorkloadKind: "Deployment",
		WorkloadName: "api", ContainerName: "c", ImageRef: "example.test/api:1.2.0",
		ImageDigest: txt(apiDigest), PodCount: 1, ObservedAt: pgtype.Timestamptz{Time: now.UTC(), Valid: true},
	}))

	svc := service.NewSearchService(pool)
	viewer := service.VisibilityFilter{UserID: owner.String()}
	list := func(filter service.ArtifactFilter) []string {
		t.Helper()
		filter.Limit, filter.Visibility = 20, viewer
		page, err := svc.ListArtifacts(ctx, filter)
		is.NoErr(err)
		names := make([]string, 0, len(page.Data))
		for _, a := range page.Data {
			names = append(names, a.Name)
		}
		total, err := svc.CountArtifacts(ctx, filter)
		is.NoErr(err)
		is.Equal(total, int64(len(names))) // count and list share their filters
		return names
	}
	const (
		nameAPI    = "example.test/api"
		nameWorker = "example.test/worker"
	)

	// The owner cannot see flt-b, so quiet is not in the list at all.
	is.Equal(list(service.ArtifactFilter{}), []string{nameAPI, nameWorker})

	is.Equal(list(service.ArtifactFilter{Signing: "verified"}), []string{nameAPI})
	is.Equal(list(service.ArtifactFilter{Signing: "signed"}), []string{nameWorker})
	is.Equal(list(service.ArtifactFilter{Signing: "unsigned"}), []string{})

	is.Equal(list(service.ArtifactFilter{MinSeverity: "critical"}), []string{nameAPI})
	is.Equal(list(service.ArtifactFilter{MinSeverity: "high"}), []string{nameAPI, nameWorker})
	is.Equal(list(service.ArtifactFilter{MinSeverity: "low"}), []string{nameAPI, nameWorker})

	is.Equal(list(service.ArtifactFilter{Running: true}), []string{nameAPI})

	is.Equal(list(service.ArtifactFilter{Namespace: "flt-a"}), []string{nameAPI, nameWorker})
	// A namespace the viewer cannot see matches nothing, whether or not it exists.
	is.Equal(list(service.ArtifactFilter{Namespace: "flt-b"}), []string{})
	is.Equal(list(service.ArtifactFilter{Namespace: "no-such"}), []string{})

	// Filters compose.
	is.Equal(list(service.ArtifactFilter{MinSeverity: "high", Signing: "signed"}), []string{nameWorker})

	// Sorts. ingested: api's newest SBOM is 1 day old, worker's 5. sboms: 3 vs 1.
	is.Equal(list(service.ArtifactFilter{Sort: service.ArtifactSortIngested, SortDesc: true}), []string{nameAPI, nameWorker})
	is.Equal(list(service.ArtifactFilter{Sort: service.ArtifactSortIngested, SortDesc: false}), []string{nameWorker, nameAPI})
	is.Equal(list(service.ArtifactFilter{Sort: service.ArtifactSortSboms, SortDesc: true}), []string{nameAPI, nameWorker})
	is.Equal(list(service.ArtifactFilter{Sort: service.ArtifactSortSboms, SortDesc: false}), []string{nameWorker, nameAPI})

	// Row fields.
	page, err := svc.ListArtifacts(ctx, service.ArtifactFilter{Limit: 20, Visibility: viewer})
	is.NoErr(err)
	byName := map[string]service.ArtifactSummary{}
	for _, a := range page.Data {
		byName[a.Name] = a
	}
	is.Equal(byName[nameAPI].RunningIn, []string{"prod"})
	is.Equal(len(byName[nameWorker].RunningIn), 0)
	is.True(byName[nameAPI].LastIngestedAt != nil)
	is.True(byName[nameAPI].LastIngestedAt.After(now.Add(-2 * 24 * time.Hour)))
	is.True(byName[nameWorker].LastIngestedAt.Before(now.Add(-4 * 24 * time.Hour)))

	// The other user owns flt-b and sees quiet there, unsigned and clean.
	otherView := service.VisibilityFilter{UserID: other.String()}
	got, err := svc.ListArtifacts(ctx, service.ArtifactFilter{Limit: 20, Visibility: otherView, Namespace: "flt-b", Signing: "unsigned"})
	is.NoErr(err)
	is.Equal(len(got.Data), 1)
	is.Equal(got.Data[0].Name, "example.test/quiet")
	// minSeverity never matches a clean artifact: a zero total is unknown, not clean.
	got, err = svc.ListArtifacts(ctx, service.ArtifactFilter{Limit: 20, Visibility: otherView, Namespace: "flt-b", MinSeverity: "low"})
	is.NoErr(err)
	is.Equal(len(got.Data), 0)
}
