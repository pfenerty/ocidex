package engine

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/static"
	"github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/matryer/is"

	"github.com/pfenerty/ocidex/internal/scanner"
)

const testRepo = "team/web"

func spdxDoc(docName, pkg, version string) string {
	return `{"spdxVersion":"SPDX-2.3","dataLicense":"CC0-1.0","SPDXID":"SPDXRef-DOCUMENT","name":"` + docName + `",` +
		`"documentNamespace":"https://example.com/` + docName + `","creationInfo":{"created":"2026-01-01T00:00:00Z","creators":["Tool: test"]},` +
		`"packages":[{"name":"` + pkg + `","SPDXID":"SPDXRef-Package-` + pkg + `","versionInfo":"` + version + `","downloadLocation":"NOASSERTION",` +
		`"externalRefs":[{"referenceCategory":"PACKAGE-MANAGER","referenceType":"purl","referenceLocator":"pkg:npm/` + pkg + `@` + version + `"}]}]}`
}

func cdxDoc(pkg, version string) string {
	return `{"bomFormat":"CycloneDX","specVersion":"1.5","version":1,"components":[{"type":"library","name":"` + pkg +
		`","version":"` + version + `","purl":"pkg:npm/` + pkg + `@` + version + `"}]}`
}

func statement(predicateType, predicate string) string {
	return `{"_type":"https://in-toto.io/Statement/v1","subject":[],"predicateType":"` + predicateType + `","predicate":` + predicate + `}`
}

func dsse(stmt string) string {
	return `{"payloadType":"application/vnd.in-toto+json","payload":"` + base64.StdEncoding.EncodeToString([]byte(stmt)) + `","signatures":[]}`
}

type testRegistry struct {
	host string
	repo name.Repository
}

func newTestRegistry(t *testing.T) testRegistry {
	t.Helper()
	srv := httptest.NewServer(registry.New(registry.WithReferrersSupport(true)))
	t.Cleanup(srv.Close)
	host := strings.TrimPrefix(srv.URL, "http://")
	repo, err := name.NewRepository(host+"/"+testRepo, name.Insecure)
	if err != nil {
		t.Fatal(err)
	}
	return testRegistry{host: host, repo: repo}
}

func (r testRegistry) req(digest, index string) scanner.ScanRequest {
	return scanner.ScanRequest{RegistryURL: r.host, Insecure: true, Repository: testRepo, Digest: digest, IndexDigest: index}
}

func (r testRegistry) push(t *testing.T, img v1.Image) v1.Hash {
	t.Helper()
	d, err := img.Digest()
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.Write(r.repo.Digest(d.String()), img); err != nil {
		t.Fatal(err)
	}
	return d
}

func (r testRegistry) pushTag(t *testing.T, tag string, img v1.Image) {
	t.Helper()
	if err := remote.Write(r.repo.Tag(tag), img); err != nil {
		t.Fatal(err)
	}
}

// layered builds an image whose layers carry the given bodies and annotations.
func layered(t *testing.T, mt types.MediaType, layers ...layerSpec) v1.Image {
	t.Helper()
	img := mutate.MediaType(empty.Image, types.OCIManifestSchema1)
	for _, l := range layers {
		var err error
		img, err = mutate.Append(img, mutate.Addendum{Layer: static.NewLayer([]byte(l.body), mt), Annotations: l.anns})
		if err != nil {
			t.Fatal(err)
		}
	}
	return img
}

type layerSpec struct {
	body string
	anns map[string]string
}

func platformImage(t *testing.T) v1.Image {
	t.Helper()
	img, err := random.Image(64, 1)
	if err != nil {
		t.Fatal(err)
	}
	return mutate.MediaType(img, types.OCIManifestSchema1)
}

// buildkitIndex pushes an index holding img and a BuildKit-style attestation
// manifest for it, returning the index digest.
func (r testRegistry) buildkitIndex(t *testing.T, img v1.Image, subject v1.Hash, att v1.Image) v1.Hash {
	t.Helper()
	idx := mutate.AppendManifests(mutate.IndexMediaType(empty.Index, types.OCIImageIndex),
		mutate.IndexAddendum{Add: img, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "arm64"}}},
		mutate.IndexAddendum{Add: att, Descriptor: v1.Descriptor{
			Platform:    &v1.Platform{OS: "unknown", Architecture: "unknown"},
			Annotations: map[string]string{annReferenceType: refTypeAttestation, annReferenceDigest: subject.String()},
		}},
	)
	d, err := idx.Digest()
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.WriteIndex(r.repo.Digest(d.String()), idx); err != nil {
		t.Fatal(err)
	}
	return d
}

func sources(f attestationFinds) []string {
	out := make([]string, 0, len(f.SBOMs))
	for _, s := range f.SBOMs {
		out = append(out, s.Source)
	}
	slices.Sort(out)
	return out
}

func packageNames(f attestationFinds) []string {
	var out []string
	for _, s := range f.SBOMs {
		for p := range s.SBOM.Artifacts.Packages.Enumerate() {
			out = append(out, p.Name+"@"+p.Version)
		}
	}
	slices.Sort(out)
	return out
}

func reasons(f attestationFinds) []string {
	out := make([]string, 0, len(f.Errors))
	for _, e := range f.Errors {
		out = append(out, e.Reason)
	}
	return out
}

func TestFindBuildKitAttestations(t *testing.T) {
	is := is.New(t)
	r := newTestRegistry(t)
	img := platformImage(t)
	d := r.push(t, img)
	pt := map[string]string{annPredicateType: "https://spdx.dev/Document"}
	att := layered(t, "application/vnd.in-toto+json",
		layerSpec{statement("https://spdx.dev/Document", spdxDoc("sbom", "nginx-lib", "1.0.0")), pt},
		layerSpec{statement("https://spdx.dev/Document", spdxDoc("sbom-build", "solid-js", "1.9.20")), pt},
		layerSpec{`{"predicateType":"https://slsa.dev/provenance/v1"}`, map[string]string{annPredicateType: "https://slsa.dev/provenance/v1"}},
	)
	idx := r.buildkitIndex(t, img, d, att)

	f := attestationFinder{maxBytes: DefaultAttestationMaxBytes}.find(t.Context(), r.req(d.String(), idx.String()))

	is.Equal(len(f.Errors), 0)
	is.Equal(sources(f), []string{sourceBuildKit}) // the sbom-build stage document is skipped (M4)
	is.Equal(packageNames(f), []string{"nginx-lib@1.0.0"})
	for _, s := range f.SBOMs {
		is.True(strings.HasPrefix(s.Digest, "sha256:"))
	}
}

func TestFindBuildKitIgnoresOtherPlatforms(t *testing.T) {
	is := is.New(t)
	r := newTestRegistry(t)
	img := platformImage(t)
	d := r.push(t, img)
	other := v1.Hash{Algorithm: "sha256", Hex: strings.Repeat("a", 64)}
	att := layered(t, "application/vnd.in-toto+json",
		layerSpec{statement("https://spdx.dev/Document", spdxDoc("sbom", "x", "1")), map[string]string{annPredicateType: "https://spdx.dev/Document"}})
	idx := r.buildkitIndex(t, img, other, att)

	f := attestationFinder{maxBytes: DefaultAttestationMaxBytes}.find(t.Context(), r.req(d.String(), idx.String()))

	is.Equal(len(f.SBOMs), 0)
	is.Equal(len(f.Errors), 0)
}

func TestFindCosignAttestation(t *testing.T) {
	is := is.New(t)
	r := newTestRegistry(t)
	d := r.push(t, platformImage(t))
	att := layered(t, "application/vnd.dsse.envelope.v1+json",
		layerSpec{dsse(statement("https://cyclonedx.org/bom", cdxDoc("lodash", "4.17.21"))), nil})
	r.pushTag(t, strings.Replace(d.String(), ":", "-", 1)+".att", att)

	f := attestationFinder{maxBytes: DefaultAttestationMaxBytes}.find(t.Context(), r.req(d.String(), ""))

	is.Equal(len(f.Errors), 0)
	is.Equal(sources(f), []string{sourceCosign})
	is.Equal(packageNames(f), []string{"lodash@4.17.21"})
}

func TestFindReferrerSBOMArtifact(t *testing.T) {
	is := is.New(t)
	r := newTestRegistry(t)
	img := platformImage(t)
	d := r.push(t, img)
	desc, err := partialDescriptor(img)
	is.NoErr(err)
	art := layered(t, spdxArtifactType, layerSpec{spdxDoc("sbom", "openapi-fetch", "0.17.0"), nil})
	art = mutate.ConfigMediaType(art, spdxArtifactType)
	art = mutate.Subject(art, desc).(v1.Image)
	r.push(t, art)

	f := attestationFinder{maxBytes: DefaultAttestationMaxBytes}.find(t.Context(), r.req(d.String(), ""))

	is.Equal(len(f.Errors), 0)
	is.Equal(sources(f), []string{sourceReferrer})
	is.Equal(packageNames(f), []string{"openapi-fetch@0.17.0"})
}

func TestFindAttestationFailures(t *testing.T) {
	pt := map[string]string{annPredicateType: "https://spdx.dev/Document"}
	tests := []struct {
		name     string
		layer    layerSpec
		maxBytes int64
		want     string
	}{
		{"oversized document", layerSpec{statement("https://spdx.dev/Document", spdxDoc("sbom", "x", "1")), pt}, 64, reasonTooLarge},
		{"not a statement", layerSpec{"not json", pt}, DefaultAttestationMaxBytes, reasonDecode},
		{"unsupported format", layerSpec{statement("https://spdx.dev/Document", `{"hello":"world"}`), pt}, DefaultAttestationMaxBytes, reasonUnsupported},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			is := is.New(t)
			r := newTestRegistry(t)
			img := platformImage(t)
			d := r.push(t, img)
			idx := r.buildkitIndex(t, img, d, layered(t, "application/vnd.in-toto+json", tt.layer))

			f := attestationFinder{maxBytes: tt.maxBytes}.find(t.Context(), r.req(d.String(), idx.String()))

			is.Equal(len(f.SBOMs), 0)
			is.Equal(reasons(f), []string{tt.want})
		})
	}
}

func TestFindMissingIndexIsFetchError(t *testing.T) {
	is := is.New(t)
	r := newTestRegistry(t)
	d := r.push(t, platformImage(t))
	missing := "sha256:" + strings.Repeat("b", 64)

	f := attestationFinder{maxBytes: DefaultAttestationMaxBytes}.find(t.Context(), r.req(d.String(), missing))

	is.Equal(len(f.SBOMs), 0)
	is.True(slices.Contains(reasons(f), reasonFetch))
}

func TestAddDocumentProperties(t *testing.T) {
	is := is.New(t)
	in := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"metadata":{"properties":[{"name":"a","value":"1"}]},"components":[{"type":"library","name":"x"}]}`)

	out, err := addDocumentProperties(in, []cdx.Property{{Name: propAttestationError, Value: "fetch: referrer: boom"}})
	is.NoErr(err)

	var bom cdx.BOM
	is.NoErr(cdx.NewBOMDecoder(bytes.NewReader(out), cdx.BOMFileFormatJSON).Decode(&bom))
	is.Equal(bom.SpecVersion, cdx.SpecVersion1_6)
	is.Equal(*bom.Metadata.Properties, []cdx.Property{{Name: "a", Value: "1"}, {Name: propAttestationError, Value: "fetch: referrer: boom"}})
	is.Equal(len(*bom.Components), 1)
}

func TestStatementBytesUnwrapsBundle(t *testing.T) {
	is := is.New(t)
	stmt := statement("https://spdx.dev/Document", "{}")
	env := json.RawMessage(dsse(stmt))
	bundle, err := json.Marshal(map[string]any{"dsseEnvelope": env})
	is.NoErr(err)

	is.Equal(string(statementBytes(bundle)), stmt)
	is.Equal(string(statementBytes([]byte(dsse(stmt)))), stmt)
	is.Equal(string(statementBytes([]byte(stmt))), stmt)
}

func partialDescriptor(img v1.Image) (v1.Descriptor, error) {
	d, err := img.Digest()
	if err != nil {
		return v1.Descriptor{}, err
	}
	size, err := img.Size()
	if err != nil {
		return v1.Descriptor{}, err
	}
	mt, err := img.MediaType()
	if err != nil {
		return v1.Descriptor{}, err
	}
	return v1.Descriptor{MediaType: mt, Digest: d, Size: size}, nil
}
