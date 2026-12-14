package engine

import (
	"bytes"
	"slices"
	"testing"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/format/cyclonedxjson"
	syftpkg "github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/sbom"
	"github.com/matryer/is"
)

func purlPkg(name, version, purl, at string) syftpkg.Package {
	p := syftpkg.Package{Name: name, Version: version, PURL: purl, Type: syftpkg.NpmPkg, FoundBy: "javascript-package-cataloger"}
	if at != "" {
		p.Locations = file.NewLocationSet(file.NewLocation(at))
	}
	p.SetID()
	return p
}

func doc(source, digest string, pkgs ...syftpkg.Package) attestedSBOM {
	return attestedSBOM{Source: source, Digest: digest, SBOM: &sbom.SBOM{Artifacts: sbom.Artifacts{Packages: syftpkg.NewCollection(pkgs...)}}}
}

func TestMergeAttestations(t *testing.T) {
	tests := []struct {
		name string
		scan []syftpkg.Package
		docs []attestedSBOM
		want []string // name@version foundBy, sorted
	}{
		{
			name: "new package is added with attestation foundBy",
			scan: []syftpkg.Package{purlPkg("nginx", "1.27", "pkg:apk/wolfi/nginx@1.27", "/lib/apk/db/installed")},
			docs: []attestedSBOM{doc(sourceReferrer, "sha256:r", purlPkg("solid-js", "1.9.20", "pkg:npm/solid-js@1.9.20", "/web/package-lock.json"))},
			want: []string{"nginx@1.27 javascript-package-cataloger", "solid-js@1.9.20 attestation:referrer"},
		},
		{
			name: "scan copy wins, qualifiers ignored",
			scan: []syftpkg.Package{purlPkg("lodash", "4.17.21", "pkg:npm/lodash@4.17.21", "/app/node_modules/lodash/package.json")},
			docs: []attestedSBOM{doc(sourceCosign, "sha256:c", purlPkg("lodash", "4.17.21", "pkg:npm/lodash@4.17.21?arch=x", ""))},
			want: []string{"lodash@4.17.21 javascript-package-cataloger"},
		},
		{
			name: "different version is a different package",
			scan: []syftpkg.Package{purlPkg("lodash", "4.17.20", "pkg:npm/lodash@4.17.20", "")},
			docs: []attestedSBOM{doc(sourceCosign, "sha256:c", purlPkg("lodash", "4.17.21", "pkg:npm/lodash@4.17.21", ""))},
			want: []string{"lodash@4.17.20 javascript-package-cataloger", "lodash@4.17.21 attestation:cosign"},
		},
		{
			name: "scoped namespace encodings compare equal",
			scan: []syftpkg.Package{purlPkg("router", "1.0.3", "pkg:npm/%40solidjs/router@1.0.3", "")},
			docs: []attestedSBOM{doc(sourceBuildKit, "sha256:b", purlPkg("router", "1.0.3", "pkg:npm/@solidjs/router@1.0.3", ""))},
			want: []string{"router@1.0.3 javascript-package-cataloger"},
		},
		{
			name: "purl-less and versionless packages are not merged",
			docs: []attestedSBOM{doc(sourceReferrer, "sha256:r",
				purlPkg("nopurl", "1", "", ""),
				purlPkg("nover", "", "pkg:npm/nover", ""))},
			want: nil,
		},
		{
			name: "github purl with a subpath is a file reference, not a package",
			docs: []attestedSBOM{doc(sourceBuildKit, "sha256:b",
				purlPkg("brotli.yaml", "aff16b7", "pkg:github/chainguard-dev/stereo@aff16b7#brotli.yaml", ""),
				purlPkg("stereo", "aff16b7", "pkg:github/chainguard-dev/stereo@aff16b7", ""))},
			want: []string{"stereo@aff16b7 attestation:buildkit"},
		},
		{
			name: "first document wins between documents",
			docs: []attestedSBOM{
				doc(sourceBuildKit, "sha256:b", purlPkg("x", "1", "pkg:npm/x@1", "")),
				doc(sourceReferrer, "sha256:r", purlPkg("x", "1", "pkg:npm/x@1", "")),
			},
			want: []string{"x@1 attestation:buildkit"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			is := is.New(t)
			pkgs := syftpkg.NewCollection(tt.scan...)

			added := mergeAttestations(pkgs, tt.docs)

			var got []string
			for _, p := range pkgs.Sorted() {
				got = append(got, p.Name+"@"+p.Version+" "+p.FoundBy)
				if _, ok := added[p.ID()]; ok {
					is.Equal(len(p.Locations.ToSlice()), 0) // producer paths dropped
				}
			}
			slices.Sort(got)
			is.Equal(got, tt.want)
			is.Equal(len(added), len(tt.want)-len(tt.scan))
		})
	}
}

// TestMergedComponentProperties checks what ingest reads: the encoded
// component carries syft:package:foundBy and ocidex:attestation:digest.
func TestMergedComponentProperties(t *testing.T) {
	is := is.New(t)
	pkgs := syftpkg.NewCollection(purlPkg("nginx", "1.27", "pkg:apk/wolfi/nginx@1.27", "/lib/apk/db/installed"))
	added := mergeAttestations(pkgs, []attestedSBOM{doc(sourceCosign, "sha256:abc", purlPkg("solid-js", "1.9.20", "pkg:npm/solid-js@1.9.20", ""))})
	is.Equal(len(added), 1)

	enc, err := cyclonedxjson.NewFormatEncoderWithConfig(cyclonedxjson.DefaultEncoderConfig())
	is.NoErr(err)
	var buf bytes.Buffer
	is.NoErr(enc.Encode(&buf, sbom.SBOM{Artifacts: sbom.Artifacts{Packages: pkgs}}))
	out, err := addProperties(buf.Bytes(), nil, added)
	is.NoErr(err)

	var bom cdx.BOM
	is.NoErr(cdx.NewBOMDecoder(bytes.NewReader(out), cdx.BOMFileFormatJSON).Decode(&bom))
	props := map[string]map[string]string{}
	for _, c := range *bom.Components {
		m := map[string]string{}
		if c.Properties != nil {
			for _, p := range *c.Properties {
				m[p.Name] = p.Value
			}
		}
		props[c.Name] = m
	}
	is.Equal(props["solid-js"]["syft:package:foundBy"], "attestation:cosign")
	is.Equal(props["solid-js"][propAttestationDigest], "sha256:abc")
	_, tagged := props["nginx"][propAttestationDigest]
	is.True(!tagged)
}
