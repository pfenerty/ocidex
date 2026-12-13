package tests

import (
	"encoding/json"
	"slices"
	"testing"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/matryer/is"

	"github.com/pfenerty/ocidex/internal/service"
)

// TestDeclaredComponentsAreDistinguished: packages merged from a registry-attached
// SBOM (found_by attestation:<source>, ADR-0059 M5) are marked declared on the
// package list and on vulnerability findings, and the SBOM's vulnerability list
// filters by origin. A finding counts as declared only when every package it
// lands on was declared.
func TestDeclaredComponentsAreDistinguished(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}
	requireTestInfra(t)
	is := is.New(t)
	pool, cleanDB := setupTestDB(t)
	defer cleanDB()

	owner := seedUser(t, pool, 5180, "declared-pkgs", "member")
	ns := seedNamespace(t, pool, "declared-pkgs", owner, "public")
	var source pgtype.UUID
	is.NoErr(source.Scan(seedSource(t, pool, ns, "upload", "ci")))
	vis := service.VisibilityFilter{UserID: owner.String()}

	comp := func(name, foundBy string) cdx.Component {
		return cdx.Component{
			Type: cdx.ComponentTypeLibrary, Name: name, Version: "1.0.0", PackageURL: "pkg:generic/" + name + "@1.0.0",
			Properties: &[]cdx.Property{{Name: "syft:package:foundBy", Value: foundBy}},
		}
	}
	comps := []cdx.Component{
		comp("observed-lib", "apk-db-cataloger"),
		comp("declared-lib", "attestation:cosign"),
		comp("declared-lib-2", "attestation:buildkit"),
	}
	bom := cdx.BOM{
		BOMFormat: cdx.BOMFormat, SpecVersion: cdx.SpecVersion1_6, Version: 1,
		SerialNumber: "urn:uuid:5e000000-0000-0000-0000-000000009301",
		Metadata: &cdx.Metadata{Component: &cdx.Component{
			Type: cdx.ComponentTypeContainer, Version: "1.0.0",
			Name: "registry.test/declared@sha256:" + "9301000000000000000000000000000000000000000000000000000000000000",
		}},
		Components: &comps,
	}
	raw, err := json.Marshal(&bom)
	is.NoErr(err)
	sbomID, err := service.NewSBOMService(pool, nil, nil).Ingest(t.Context(), &bom, raw, service.IngestParams{
		SourceID: source.String(), Architecture: "amd64", BuildDate: "2026-01-01T00:00:00Z",
	})
	is.NoErr(err)

	seedFinding(t, pool, "CVE-2026-93001", "HIGH", "observed-lib")
	seedFinding(t, pool, "CVE-2026-93002", "CRITICAL", "declared-lib")
	seedFinding(t, pool, "CVE-2026-93002", "CRITICAL", "declared-lib-2") // declared on both packages
	seedFinding(t, pool, "CVE-2026-93003", "MEDIUM", "declared-lib")
	seedFinding(t, pool, "CVE-2026-93003", "MEDIUM", "observed-lib") // one observed package: observed

	search := service.NewSearchService(pool)

	page, err := search.ListSBOMComponentsPage(t.Context(), sbomID, service.ComponentPage{Limit: 10}, vis)
	is.NoErr(err)
	declared := map[string]string{}
	for _, c := range page.Data {
		if c.DeclaredBy != nil {
			declared[c.Name] = *c.DeclaredBy
		} else {
			declared[c.Name] = ""
		}
	}
	is.Equal(declared, map[string]string{"observed-lib": "", "declared-lib": "cosign", "declared-lib-2": "buildkit"})

	list := func(origin string) (ids []string, total int64, entries []service.SBOMVulnEntry) {
		res, err := search.ListSBOMVulns(t.Context(), sbomID, service.SBOMVulnParams{Origin: origin, Limit: 50}, vis)
		is.NoErr(err)
		for _, e := range res.Data {
			ids = append(ids, e.CanonicalID)
		}
		slices.Sort(ids)
		return ids, res.Total, res.Data
	}

	all, total, entries := list("")
	is.Equal(all, []string{"CVE-2026-93001", "CVE-2026-93002", "CVE-2026-93003"})
	is.Equal(total, int64(3))
	for _, e := range entries {
		is.Equal(e.Declared, e.CanonicalID == "CVE-2026-93002")
		for _, p := range e.AffectedPackages {
			got := ""
			if p.DeclaredBy != nil {
				got = *p.DeclaredBy
			}
			want := map[string]string{"observed-lib": "", "declared-lib": "cosign", "declared-lib-2": "buildkit"}[p.Name]
			is.Equal(got, want) // affected package carries its own origin
		}
	}

	declaredIDs, declaredTotal, _ := list(service.OriginDeclared)
	is.Equal(declaredIDs, []string{"CVE-2026-93002"})
	is.Equal(declaredTotal, int64(1))

	observedIDs, observedTotal, _ := list(service.OriginObserved)
	is.Equal(observedIDs, []string{"CVE-2026-93001", "CVE-2026-93003"})
	is.Equal(observedTotal, int64(2))
}
