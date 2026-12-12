package tests

import (
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/static"
	"github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/matryer/is"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"

	"github.com/pfenerty/ocidex/internal/scanner"
	"github.com/pfenerty/ocidex/internal/scanner/engine"
)

// envRegistryURL points the attestation tests at an already-running OCI
// registry (host:port, plain HTTP). CI runs zot as a sidecar; locally a zot
// container is started instead.
const envRegistryURL = "TEST_REGISTRY_URL"

// zotImage is a real registry rather than ggcr's in-memory one, so manifest
// validation, the referrers API and tag listing behave as in production.
const zotImage = "ghcr.io/project-zot/zot-minimal:v2.1.24"

const attRepo = "team/web"

// setupRegistry returns the host:port of a plain-HTTP OCI registry.
func setupRegistry(t *testing.T) string {
	t.Helper()
	if host := os.Getenv(envRegistryURL); host != "" {
		return host
	}
	if !dockerProbe() {
		t.Skipf("neither %s nor docker available, skipping integration test", envRegistryURL)
	}
	ctx := t.Context()
	c, err := testcontainers.Run(ctx, zotImage,
		testcontainers.WithExposedPorts("5000/tcp"),
		testcontainers.WithWaitStrategy(wait.ForHTTP("/v2/").WithPort("5000/tcp").WithStartupTimeout(60*time.Second)),
	)
	if err != nil {
		t.Fatalf("start zot container: %v", err)
	}
	t.Cleanup(func() { _ = c.Terminate(context.Background()) })
	host, err := c.PortEndpoint(ctx, "5000/tcp", "")
	if err != nil {
		t.Fatalf("zot endpoint: %v", err)
	}
	return host
}

// attRegistry pushes fixtures into one fresh repository of the registry.
type attRegistry struct {
	host string
	repo name.Repository
}

func newAttRegistry(t *testing.T) attRegistry {
	t.Helper()
	host := setupRegistry(t)
	// A repository per test keeps a shared sidecar's state from leaking between tests.
	repoName := attRepo + "-" + strings.ToLower(strings.NewReplacer("/", "-", "_", "-").Replace(t.Name()))
	repo, err := name.NewRepository(host+"/"+repoName, name.Insecure)
	if err != nil {
		t.Fatal(err)
	}
	return attRegistry{host: host, repo: repo}
}

func (r attRegistry) push(t *testing.T, img v1.Image) v1.Hash {
	t.Helper()
	d, err := img.Digest()
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.Write(r.repo.Digest(d.String()), img); err != nil {
		t.Fatalf("push image: %v", err)
	}
	return d
}

func (r attRegistry) scan(t *testing.T, digest, index string) *cdx.BOM {
	t.Helper()
	s := engine.NewSyftScanner(slog.New(slog.NewTextHandler(io.Discard, nil)), "")
	res, err := s.Scan(t.Context(), scanner.ScanRequest{
		RegistryURL: r.host, Insecure: true, Repository: r.repo.RepositoryStr(),
		Digest: digest, IndexDigest: index,
	})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	var bom cdx.BOM
	if err := cdx.NewBOMDecoder(bytes.NewReader(res.SBOM), cdx.BOMFileFormatJSON).Decode(&bom); err != nil {
		t.Fatalf("decode scan result: %v", err)
	}
	return &bom
}

// platformImage is a random single-layer image: syft finds no packages in it,
// so every package in the result came from an attestation.
func platformImage(t *testing.T) v1.Image {
	t.Helper()
	img, err := random.Image(256, 1)
	if err != nil {
		t.Fatal(err)
	}
	return mutate.MediaType(img, types.OCIManifestSchema1)
}

func attManifest(t *testing.T, mt types.MediaType, bodies ...string) v1.Image {
	t.Helper()
	img := mutate.ConfigMediaType(mutate.MediaType(empty.Image, types.OCIManifestSchema1), types.OCIConfigJSON)
	for _, b := range bodies {
		var err error
		img, err = mutate.Append(img, mutate.Addendum{
			Layer:       static.NewLayer([]byte(b), mt),
			Annotations: map[string]string{"in-toto.io/predicate-type": "https://spdx.dev/Document"},
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return img
}

type spdxPkg struct{ name, version, purl string }

func spdxDocument(docName string, pkgs ...spdxPkg) string {
	var b strings.Builder
	b.WriteString(`{"spdxVersion":"SPDX-2.3","dataLicense":"CC0-1.0","SPDXID":"SPDXRef-DOCUMENT","name":"` + docName + `",` +
		`"documentNamespace":"https://example.com/` + docName + `","creationInfo":{"created":"2026-01-01T00:00:00Z","creators":["Tool: test"]},"packages":[`)
	for i, p := range pkgs {
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString(`{"name":"` + p.name + `","SPDXID":"SPDXRef-Package-` + p.name + `","versionInfo":"` + p.version +
			`","downloadLocation":"NOASSERTION","externalRefs":[{"referenceCategory":"PACKAGE-MANAGER","referenceType":"purl","referenceLocator":"` + p.purl + `"}]}`)
	}
	b.WriteString("]}")
	return b.String()
}

func inToto(predicateType, predicate string) string {
	return `{"_type":"https://in-toto.io/Statement/v1","subject":[],"predicateType":"` + predicateType + `","predicate":` + predicate + `}`
}

func dsseEnvelope(stmt string) string {
	return `{"payloadType":"application/vnd.in-toto+json","payload":"` + base64.StdEncoding.EncodeToString([]byte(stmt)) + `","signatures":[]}`
}

// pushBuildKitIndex pushes an index holding img and a BuildKit-style
// attestation manifest for it, as `docker buildx build --attest type=sbom` does.
func (r attRegistry) pushBuildKitIndex(t *testing.T, img v1.Image, subject v1.Hash, att v1.Image) v1.Hash {
	t.Helper()
	idx := mutate.AppendManifests(mutate.IndexMediaType(empty.Index, types.OCIImageIndex),
		mutate.IndexAddendum{Add: img, Descriptor: v1.Descriptor{Platform: &v1.Platform{OS: "linux", Architecture: "amd64"}}},
		mutate.IndexAddendum{Add: att, Descriptor: v1.Descriptor{
			Platform: &v1.Platform{OS: "unknown", Architecture: "unknown"},
			Annotations: map[string]string{
				"vnd.docker.reference.type":   "attestation-manifest",
				"vnd.docker.reference.digest": subject.String(),
			},
		}},
	)
	d, err := idx.Digest()
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.WriteIndex(r.repo.Tag("latest"), idx); err != nil {
		t.Fatalf("push index: %v", err)
	}
	return d
}

// pushCosignAtt pushes a cosign-style attestation under the sha256-<hex>.att tag.
func (r attRegistry) pushCosignAtt(t *testing.T, subject v1.Hash, body string) {
	t.Helper()
	att := attManifest(t, "application/vnd.dsse.envelope.v1+json", body)
	if err := remote.Write(r.repo.Tag("sha256-"+subject.Hex+".att"), att); err != nil {
		t.Fatalf("push cosign attestation: %v", err)
	}
}

func property(props *[]cdx.Property, key string) (string, bool) {
	if props == nil {
		return "", false
	}
	for _, p := range *props {
		if p.Name == key {
			return p.Value, true
		}
	}
	return "", false
}

func componentsByName(bom *cdx.BOM) map[string]cdx.Component {
	out := map[string]cdx.Component{}
	if bom.Components != nil {
		for _, c := range *bom.Components {
			out[c.Name] = c
		}
	}
	return out
}

// TestScanMergesRegistryAttestations is ADR-0059's confirmation: a scan of an
// image in a real registry merges its BuildKit final-stage SBOM and cosign
// attestation, skips the build-stage SBOM (M4), and tags what it merged (M5).
func TestScanMergesRegistryAttestations(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}
	is := is.New(t)
	r := newAttRegistry(t)

	img := platformImage(t)
	d := r.push(t, img)
	att := attManifest(t, "application/vnd.in-toto+json",
		inToto("https://spdx.dev/Document", spdxDocument("sbom",
			spdxPkg{"solid-js", "1.9.20", "pkg:npm/solid-js@1.9.20"})),
		inToto("https://spdx.dev/Document", spdxDocument("sbom-build",
			spdxPkg{"vite", "7.0.0", "pkg:npm/vite@7.0.0"},
			spdxPkg{"busybox", "1.37.0-r0", "pkg:apk/alpine/busybox@1.37.0-r0?arch=x86_64"})),
	)
	idx := r.pushBuildKitIndex(t, img, d, att)
	r.pushCosignAtt(t, d, dsseEnvelope(inToto("https://cyclonedx.org/bom",
		`{"bomFormat":"CycloneDX","specVersion":"1.5","version":1,"components":[`+
			`{"type":"library","name":"lodash","version":"4.17.21","purl":"pkg:npm/lodash@4.17.21"}]}`)))

	bom := r.scan(t, d.String(), idx.String())

	if bom.Metadata != nil {
		_, failed := property(bom.Metadata.Properties, "ocidex:attestation:error")
		is.True(!failed) // no attestation errors
	}
	comps := componentsByName(bom)
	for pkg, wantFoundBy := range map[string]string{
		"solid-js": "attestation:buildkit",
		"lodash":   "attestation:cosign",
	} {
		c, ok := comps[pkg]
		is.True(ok) // merged package present
		foundBy, _ := property(c.Properties, "syft:package:foundBy")
		is.Equal(foundBy, wantFoundBy)
		dg, _ := property(c.Properties, "ocidex:attestation:digest")
		is.True(strings.HasPrefix(dg, "sha256:"))
	}
	for _, pkg := range []string{"vite", "busybox"} {
		_, ok := comps[pkg]
		is.True(!ok) // build-stage packages are never merged (M4)
	}
}

// TestScanSurvivesMalformedAttestation: a broken attestation costs the merge,
// never the scan (ADR-0059 M7).
func TestScanSurvivesMalformedAttestation(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping integration test in short mode")
	}
	is := is.New(t)
	r := newAttRegistry(t)

	d := r.push(t, platformImage(t))
	r.pushCosignAtt(t, d, "not json")

	bom := r.scan(t, d.String(), "")

	is.True(bom.Metadata != nil)
	v, ok := property(bom.Metadata.Properties, "ocidex:attestation:error")
	is.True(ok)
	is.True(strings.HasPrefix(v, "decode: cosign")) // reason and source recorded
	is.Equal(len(componentsByName(bom)), 0)
}
