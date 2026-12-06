package engine

import (
	"io/fs"
	"testing"
	"time"

	stereofile "github.com/anchore/stereoscope/pkg/file"
	"github.com/anchore/syft/syft/file"
	syftpkg "github.com/anchore/syft/syft/pkg"
	"github.com/matryer/is"
)

type fakeInfo struct{ size int64 }

func (f fakeInfo) Name() string       { return "" }
func (f fakeInfo) Size() int64        { return f.size }
func (f fakeInfo) Mode() fs.FileMode  { return 0o644 }
func (f fakeInfo) ModTime() time.Time { return time.Time{} }
func (f fakeInfo) IsDir() bool        { return false }
func (f fakeInfo) Sys() any           { return nil }

// fakeFiles maps a path to its size; a negative size marks a symlink.
type fakeFiles map[string]int64

func (f fakeFiles) FilesByGlob(_ ...string) ([]file.Location, error) {
	out := make([]file.Location, 0, len(f))
	for p := range f {
		out = append(out, file.NewLocation(p))
	}
	return out, nil
}

func (f fakeFiles) FileMetadataByLocation(l file.Location) (file.Metadata, error) {
	size := f[l.RealPath]
	ty := stereofile.TypeRegular
	if size < 0 {
		ty, size = stereofile.TypeSymLink, 0
	}
	return file.Metadata{FileInfo: fakeInfo{size: size}, Path: l.RealPath, Type: ty}, nil
}

func npmPkg(name, at string) syftpkg.Package {
	p := syftpkg.Package{Name: name, Version: "1.0.0", Type: syftpkg.NpmPkg, Locations: file.NewLocationSet(file.NewLocation(at))}
	p.SetID()
	return p
}

func apkPkg(name string) syftpkg.Package {
	p := syftpkg.Package{Name: name, Version: "1.0.0", Type: syftpkg.ApkPkg, Locations: file.NewLocationSet(file.NewLocation("/lib/apk/db/installed"))}
	p.SetID()
	return p
}

func TestUnidentifiedJavaScript(t *testing.T) {
	const big = unidentifiedJSMinBytes
	tests := []struct {
		name  string
		files fakeFiles
		pkgs  []syftpkg.Package
		want  jsCoverage
		prop  string
	}{
		{
			name:  "bundle with no npm packages is flagged",
			files: fakeFiles{"/srv/assets/index-abc.js": 514_000, "/srv/assets/small.js": 100},
			pkgs:  []syftpkg.Package{apkPkg("nginx")},
			want:  jsCoverage{Files: 1, Bytes: 514_000},
			prop:  `{"files":1,"bytes":514000}`,
		},
		{
			name:  "threshold is inclusive",
			files: fakeFiles{"/a.mjs": big, "/b.cjs": big - 1},
			want:  jsCoverage{Files: 1, Bytes: big},
			prop:  `{"files":1,"bytes":16384}`,
		},
		{
			name:  "files inside npm package directories are not counted",
			files: fakeFiles{"/app/node_modules/solid-js/dist/solid.js": 200_000, "/srv/app.js": 50_000},
			pkgs:  []syftpkg.Package{npmPkg("solid-js", "/app/node_modules/solid-js/package.json")},
			want:  jsCoverage{Files: 1, Bytes: 50_000},
			prop:  "", // an npm component exists, so no flag
		},
		{
			name:  "symlinks are not counted",
			files: fakeFiles{"/srv/link.js": -1},
			want:  jsCoverage{},
		},
		{
			name:  "sibling directory with a shared prefix is outside",
			files: fakeFiles{"/app/node_modules/foo-extra/x.js": big},
			pkgs:  []syftpkg.Package{npmPkg("foo", "/app/node_modules/foo/package.json")},
			want:  jsCoverage{Files: 1, Bytes: big},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			is := is.New(t)
			pkgs := syftpkg.NewCollection(tt.pkgs...)

			got, err := unidentifiedJavaScript(tt.files, pkgs)
			is.NoErr(err)
			is.Equal(got, tt.want)
			is.Equal(unidentifiedJSProperty(got, pkgs), tt.prop)
		})
	}
}
