package tests

import (
	"encoding/json"
	"testing"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/matryer/is"

	"github.com/pfenerty/ocidex/internal/service"
)

// TestUnidentifiedJavaScriptSurfaces: the scanner's ADR-0059 M6 property on an
// ingested SBOM reaches the SBOM detail and the artifact list, and an SBOM
// without it reports nothing.
func TestUnidentifiedJavaScriptSurfaces(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}
	requireTestInfra(t)
	is := is.New(t)
	pool, cleanDB := setupTestDB(t)
	defer cleanDB()

	owner := seedUser(t, pool, 5170, "unidentified-js", "member")
	ns := seedNamespace(t, pool, "unidentified-js", owner, "public")
	var source pgtype.UUID
	is.NoErr(source.Scan(seedSource(t, pool, ns, "upload", "ci")))
	sbomSvc := service.NewSBOMService(pool, nil, nil)
	search := service.NewSearchService(pool)
	vis := service.VisibilityFilter{UserID: owner.String()}

	ingest := func(n int, props ...cdx.Property) (id, name string) {
		bom, _ := licenseOrderSBOM(t, n, []string{"MIT"})
		if len(props) > 0 {
			bom.Metadata.Properties = &props
		}
		raw, err := json.Marshal(bom)
		is.NoErr(err)
		id, err = sbomSvc.Ingest(t.Context(), bom, raw, service.IngestParams{
			SourceID: source.String(), Architecture: "amd64", BuildDate: "2026-01-01T00:00:00Z",
		})
		is.NoErr(err)
		detail, err := search.GetSBOM(t.Context(), id, false, vis)
		is.NoErr(err)
		return id, *detail.ArtifactID
	}

	flaggedID, flaggedArtifact := ingest(9101, cdx.Property{
		Name: service.PropUnidentifiedJavaScript, Value: `{"files":2,"bytes":491520}`,
	})
	cleanID, cleanArtifact := ingest(9102)

	want := &service.UnidentifiedJavaScript{Files: 2, Bytes: 491520}
	flagged, err := search.GetSBOM(t.Context(), flaggedID, false, vis)
	is.NoErr(err)
	is.Equal(flagged.UnidentifiedJavaScript, want)
	clean, err := search.GetSBOM(t.Context(), cleanID, false, vis)
	is.NoErr(err)
	is.Equal(clean.UnidentifiedJavaScript, nil)

	page, err := search.ListArtifacts(t.Context(), service.ArtifactFilter{Limit: 10, Visibility: vis})
	is.NoErr(err)
	got := map[string]*service.UnidentifiedJavaScript{}
	for _, a := range page.Data {
		got[a.ID] = a.UnidentifiedJavaScript
	}
	is.Equal(len(got), 2)
	is.Equal(got[flaggedArtifact], want)
	is.Equal(got[cleanArtifact], nil)
}
