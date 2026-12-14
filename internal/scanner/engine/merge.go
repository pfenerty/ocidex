package engine

import (
	"strings"

	"github.com/anchore/packageurl-go"
	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/file"
	syftpkg "github.com/anchore/syft/syft/pkg"
)

// propAttestationDigest records, on a merged component, the digest of the
// attestation layer it came from (ADR-0059 M5).
const propAttestationDigest = "ocidex:attestation:digest"

// foundByAttestation is the syft:package:foundBy value of a merged package.
func foundByAttestation(source string) string { return "attestation:" + source }

// mergeAttestations adds the packages of docs to pkgs (ADR-0059 M3, M5) and
// returns the attestation digest of each package it added, keyed by package ID.
//
// A package is added only when nothing already in pkgs, from the scan or an
// earlier document, has the same purl type, namespace, name and version;
// qualifiers and subpath are ignored. The scan's copy always wins, since it
// carries layer and file evidence. Packages without a parseable purl are not
// merged, nor are github purls with a subpath: those point at a file in a
// repository (a base image's melange recipe, e.g. brotli.yaml), not at a
// package. Build-stage documents never reach this point (M4).
func mergeAttestations(pkgs *syftpkg.Collection, docs []attestedSBOM) map[artifact.ID]string {
	seen := map[string]bool{}
	for _, p := range pkgs.Sorted() {
		if k, ok := purlKey(p.PURL); ok {
			seen[k] = true
		}
	}
	added := map[artifact.ID]string{}
	for _, d := range docs {
		for _, p := range d.SBOM.Artifacts.Packages.Sorted() {
			k, ok := purlKey(p.PURL)
			if !ok || seen[k] {
				continue
			}
			seen[k] = true
			p.FoundBy = foundByAttestation(d.Source)
			// The producer's paths describe its build, not this image, so
			// they are dropped rather than passed off as file evidence.
			p.Locations = file.NewLocationSet()
			p.SetID()
			pkgs.Add(p)
			added[p.ID()] = d.Digest
		}
	}
	return added
}

// purlKey normalises a purl to type/namespace/name@version, dropping
// qualifiers and subpath. ok is false for an empty or unparseable purl, one
// without a version, or a github purl with a subpath.
func purlKey(purl string) (string, bool) {
	if purl == "" {
		return "", false
	}
	u, err := packageurl.FromString(purl)
	if err != nil || u.Name == "" || u.Version == "" {
		return "", false
	}
	if u.Subpath != "" && strings.EqualFold(u.Type, packageurl.TypeGithub) {
		return "", false
	}
	u.Qualifiers = nil
	u.Subpath = ""
	u.Type = strings.ToLower(u.Type)
	return u.ToString(), true
}
