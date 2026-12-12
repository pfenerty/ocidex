package engine

import (
	"encoding/json"
	"path"
	"strings"

	stereofile "github.com/anchore/stereoscope/pkg/file"
	"github.com/anchore/syft/syft/file"
	syftpkg "github.com/anchore/syft/syft/pkg"

	"github.com/pfenerty/ocidex/internal/service"
)

const (
	// propUnidentifiedJS flags an image with bundled JavaScript but no npm
	// component (ADR-0059 M6). It is a property, not a component, so it never
	// takes part in vulnerability matching.
	propUnidentifiedJS = service.PropUnidentifiedJavaScript

	// unidentifiedJSMinBytes is the smallest JavaScript file M6 counts. Below
	// it are config shims and loaders, not bundles.
	unidentifiedJSMinBytes = 16 << 10
)

// jsCoverage is the unidentified JavaScript an image holds: files of at least
// unidentifiedJSMinBytes outside every directory an npm package came from.
type jsCoverage struct {
	Files int   `json:"files"`
	Bytes int64 `json:"bytes"`
}

// jsFileFinder is the part of syft's file.Resolver M6 needs.
type jsFileFinder interface {
	FilesByGlob(patterns ...string) ([]file.Location, error)
	FileMetadataByLocation(file.Location) (file.Metadata, error)
}

// unidentifiedJavaScript measures the JavaScript files in r that lie outside
// the directories of pkgs' npm packages.
func unidentifiedJavaScript(r jsFileFinder, pkgs *syftpkg.Collection) (jsCoverage, error) {
	locs, err := r.FilesByGlob("**/*.js", "**/*.mjs", "**/*.cjs")
	if err != nil {
		return jsCoverage{}, err
	}
	dirs := npmPackageDirs(pkgs)
	var cov jsCoverage
	seen := map[string]bool{}
	for _, l := range locs {
		p := l.RealPath
		if seen[p] || underAny(p, dirs) {
			continue
		}
		seen[p] = true
		m, err := r.FileMetadataByLocation(l)
		if err != nil || m.Type != stereofile.TypeRegular || m.Size() < unidentifiedJSMinBytes {
			continue
		}
		cov.Files++
		cov.Bytes += m.Size()
	}
	return cov, nil
}

// npmPackageDirs returns the directory of every location an npm package was
// cataloged from (its package.json or lockfile).
func npmPackageDirs(pkgs *syftpkg.Collection) []string {
	var dirs []string
	for p := range pkgs.Enumerate(syftpkg.NpmPkg) {
		for _, l := range p.Locations.ToSlice() {
			dirs = append(dirs, path.Dir(l.RealPath))
		}
	}
	return dirs
}

func underAny(p string, dirs []string) bool {
	for _, d := range dirs {
		if d == "/" || strings.HasPrefix(p, strings.TrimSuffix(d, "/")+"/") {
			return true
		}
	}
	return false
}

func hasNpmPackage(pkgs *syftpkg.Collection) bool {
	// Not Enumerate: breaking out of its channel early would strand the
	// producer goroutine holding the collection's read lock.
	return len(pkgs.Sorted(syftpkg.NpmPkg)) > 0
}

// unidentifiedJSProperty returns the M6 property value, or "" when the image
// has no unidentified JavaScript or already has an npm component.
func unidentifiedJSProperty(cov jsCoverage, pkgs *syftpkg.Collection) string {
	if cov.Files == 0 || hasNpmPackage(pkgs) {
		return ""
	}
	b, err := json.Marshal(cov)
	if err != nil {
		return ""
	}
	return string(b)
}
