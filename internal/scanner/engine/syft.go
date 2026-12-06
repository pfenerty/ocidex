// Package engine contains the Syft-backed scan implementation and the
// worker-pool dispatcher that drives it. Importing this package transitively
// pulls in github.com/anchore/syft and stereoscope; the lighter API binary
// imports only the parent scanner package and avoids those deps in
// distributed mode.
package engine

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"strings"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/anchore/stereoscope/pkg/image"
	"github.com/anchore/syft/syft"
	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/cataloging"
	"github.com/anchore/syft/syft/format/cyclonedxjson"
	syftpkg "github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/sbom"
	"github.com/anchore/syft/syft/source"

	// Registers the "sqlite" driver Syft's RPM DB cataloger opens. glebarez/go-sqlite, not
	// modernc.org/sqlite: grype's database layer links glebarez, and both register the
	// name "sqlite", so a binary linking the two panics at init (ADR-049).
	_ "github.com/glebarez/go-sqlite"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"github.com/pfenerty/ocidex/internal/gosymbols"
	"github.com/pfenerty/ocidex/internal/metrics"
	"github.com/pfenerty/ocidex/internal/netguard"
	"github.com/pfenerty/ocidex/internal/oci"
	"github.com/pfenerty/ocidex/internal/scanner"
)

// GuardDefaultTransport makes every connection http.DefaultTransport opens — and
// every clone of it made afterwards — obey p.
//
// This is how syft's registry pulls are guarded. Syft takes no
// transport: stereoscope's RegistryOptions has no hook, and its registry
// provider builds one per pull from http.DefaultTransport.(*http.Transport).Clone()
// (stereoscope pkg/image/oci/registry_provider.go getTransport), not from
// go-containerregistry's remote.DefaultTransport. Clone copies DialContext, so
// replacing it here puts the check on the resolved IP of every pull connection,
// redirects and DNS rebinding included.
//
// It mutates process-global state, so only the scanner-worker main calls it,
// once, at startup. Everything else in that process that uses the default
// transport is held to the same policy, which is intended: none of it should
// reach a private address on a user's say-so. The residual risk is a future
// stereoscope that stops cloning the default transport; TestScanEgressDenied
// fails if it does.
func GuardDefaultTransport(p netguard.Policy) {
	http.DefaultTransport.(*http.Transport).DialContext = p.DialContext
}

// SyftScanner runs syft against an OCI registry to produce CycloneDX JSON SBOMs.
// It is stateless; registry address and insecure flag are provided per-request.
type SyftScanner struct {
	logger       *slog.Logger
	symbols      cataloging.SymbolScope
	attestations attestationFinder
	attErrors    metric.Int64Counter
}

// NewSyftScanner creates a stateless SyftScanner. symbolScope selects which Go
// binary packages get their linked function symbols captured ("none", "stdlib",
// "extended-stdlib", "all"); they ride in the CycloneDX output as ocidex
// properties so vulnerability matching can filter by linked symbols (ADR-050).
func NewSyftScanner(logger *slog.Logger, symbolScope string) *SyftScanner {
	scope := cataloging.SymbolScope(symbolScope)
	if scope == "" {
		scope = cataloging.SymbolScopeNone
	}
	return &SyftScanner{
		logger:       logger,
		symbols:      scope,
		attestations: attestationFinder{maxBytes: DefaultAttestationMaxBytes},
	}
}

// WithAttestationMaxBytes caps one SBOM attestation document read from the
// registry (ADR-0059 M7). Values <= 0 are ignored.
func (s *SyftScanner) WithAttestationMaxBytes(n int64) *SyftScanner {
	if n > 0 {
		s.attestations.maxBytes = n
	}
	return s
}

// WithMetrics counts attestation failures on mp as
// ocidex.scan.attestation.errors{reason} (ADR-0059 M7).
func (s *SyftScanner) WithMetrics(mp metric.MeterProvider) *SyftScanner {
	c, err := metrics.Meter(mp).Int64Counter("ocidex.scan.attestation.errors",
		metric.WithDescription("SBOM attestations a scan could not use, by reason (ADR-0059)."),
		metric.WithUnit("{attestation}"))
	if err == nil {
		s.attErrors = c
	}
	return s
}

// Scan runs syft against the image identified by req and returns the CycloneDX
// document plus the Go symbols syft captured, keyed by bom-ref.
func (s *SyftScanner) Scan(ctx context.Context, req scanner.ScanRequest) (scanner.Result, error) {
	registryHost := oci.NormalizeRegistryHost(req.RegistryURL)
	ref := fmt.Sprintf("%s/%s@%s", registryHost, req.Repository, req.Digest)
	s.logger.Info("scanning image", "ref", ref, "tag", req.Tag)

	regOpts := &image.RegistryOptions{InsecureUseHTTP: req.Insecure}
	if req.AuthToken != "" {
		username := req.AuthUsername
		if username == "" {
			username = "ocidex"
		}
		regOpts.Credentials = []image.RegistryCredentials{{
			Authority: registryHost,
			Username:  username,
			Password:  req.AuthToken,
		}}
	}
	srcCfg := syft.DefaultGetSourceConfig().
		WithSources("oci-registry").
		WithRegistryOptions(regOpts)

	src, err := syft.GetSource(ctx, ref, srcCfg)
	if err != nil {
		return scanner.Result{}, fmt.Errorf("getting source for %s: %w", ref, err)
	}
	defer src.Close()

	cfg := syft.DefaultCreateSBOMConfig()
	cfg.Packages = cfg.Packages.WithGolangConfig(cfg.Packages.Golang.WithCaptureSymbols(s.symbols))
	result, err := syft.CreateSBOM(ctx, src, cfg)
	if err != nil {
		return scanner.Result{}, fmt.Errorf("creating SBOM for %s: %w", ref, err)
	}

	cov := s.measureJavaScript(src, result, ref)

	finds := s.attestations.find(ctx, req)
	s.recordAttestationErrors(ctx, ref, finds.Errors)
	merged := mergeAttestations(result.Artifacts.Packages, finds.SBOMs)
	if len(finds.SBOMs) > 0 {
		s.logger.Info("attestation SBOMs merged", "ref", ref, "documents", len(finds.SBOMs), "packages_added", len(merged))
	}

	encoder, err := cyclonedxjson.NewFormatEncoderWithConfig(cyclonedxjson.DefaultEncoderConfig())
	if err != nil {
		return scanner.Result{}, fmt.Errorf("creating encoder: %w", err)
	}

	var buf bytes.Buffer
	if err := encoder.Encode(&buf, *result); err != nil {
		return scanner.Result{}, fmt.Errorf("encoding SBOM for %s: %w", ref, err)
	}

	doc := buf.Bytes()
	props := make([]cdx.Property, 0, len(finds.Errors)+1)
	for _, e := range finds.Errors {
		props = append(props, cdx.Property{Name: propAttestationError, Value: e.String()})
	}
	// M6 is judged on the final package set, so it must stay after any merge.
	if v := unidentifiedJSProperty(cov, result.Artifacts.Packages); v != "" {
		props = append(props, cdx.Property{Name: propUnidentifiedJS, Value: v})
	}
	if len(props) > 0 || len(merged) > 0 {
		if doc, err = addProperties(doc, props, merged); err != nil {
			return scanner.Result{}, fmt.Errorf("adding SBOM properties for %s: %w", ref, err)
		}
	}

	syms, err := goSymbolsByBOMRef(doc, result)
	if err != nil {
		return scanner.Result{}, fmt.Errorf("collecting go symbols for %s: %w", ref, err)
	}
	return scanner.Result{SBOM: doc, GoSymbols: syms}, nil
}

// measureJavaScript runs the M6 file walk over the image's squashed
// filesystem (ADR-0059). Failures are logged and leave the flag unset.
func (s *SyftScanner) measureJavaScript(src source.Source, result *sbom.SBOM, ref string) jsCoverage {
	resolver, err := src.FileResolver(source.SquashedScope)
	if err != nil {
		s.logger.Warn("javascript coverage skipped", "ref", ref, "error", err)
		return jsCoverage{}
	}
	cov, err := unidentifiedJavaScript(resolver, result.Artifacts.Packages)
	if err != nil {
		s.logger.Warn("javascript coverage skipped", "ref", ref, "error", err)
	}
	return cov
}

// propAttestationError is the SBOM property recording an attestation the scan
// could not use (ADR-0059 M7), one property per failure.
const propAttestationError = "ocidex:attestation:error"

// recordAttestationErrors logs and counts attestation failures. They never
// fail the scan.
func (s *SyftScanner) recordAttestationErrors(ctx context.Context, ref string, errs []attestationError) {
	for _, e := range errs {
		s.logger.Warn("attestation skipped", "ref", ref, "reason", e.Reason, "source", e.Source, "digest", e.Digest, "error", e.Err)
		if s.attErrors != nil {
			s.attErrors.Add(ctx, 1, metric.WithAttributes(attribute.String("reason", e.Reason)))
		}
	}
}

// addProperties appends props to the CycloneDX document's
// metadata.properties and an ocidex:attestation:digest property to each
// component merged from an attestation (keyed by syft package ID), keeping the
// document's spec version. syft's encoder has no hook for custom properties,
// so this is a decode/re-encode pass.
func addProperties(doc []byte, props []cdx.Property, merged map[artifact.ID]string) ([]byte, error) {
	var bom cdx.BOM
	if err := cdx.NewBOMDecoder(bytes.NewReader(doc), cdx.BOMFileFormatJSON).Decode(&bom); err != nil {
		return nil, fmt.Errorf("decoding SBOM: %w", err)
	}
	if len(props) > 0 {
		if bom.Metadata == nil {
			bom.Metadata = &cdx.Metadata{}
		}
		if bom.Metadata.Properties == nil {
			bom.Metadata.Properties = &[]cdx.Property{}
		}
		*bom.Metadata.Properties = append(*bom.Metadata.Properties, props...)
	}
	if len(merged) > 0 {
		tagMergedComponents(bom.Components, merged)
	}
	var out bytes.Buffer
	if err := cdx.NewBOMEncoder(&out, cdx.BOMFileFormatJSON).EncodeVersion(&bom, bom.SpecVersion); err != nil {
		return nil, fmt.Errorf("encoding SBOM: %w", err)
	}
	return out.Bytes(), nil
}

// tagMergedComponents adds ocidex:attestation:digest to every component whose
// bom-ref names a merged package, recursing into nested components.
func tagMergedComponents(comps *[]cdx.Component, merged map[artifact.ID]string) {
	if comps == nil {
		return
	}
	for i := range *comps {
		c := &(*comps)[i]
		if d, ok := merged[artifact.ID(syftPackageID(c.BOMRef))]; ok && c.BOMRef != "" {
			if c.Properties == nil {
				c.Properties = &[]cdx.Property{}
			}
			*c.Properties = append(*c.Properties, cdx.Property{Name: propAttestationDigest, Value: d})
		}
		tagMergedComponents(c.Components, merged)
	}
}

// goSymbolsByBOMRef collects the function symbols syft captured for Go binary
// packages, keyed by the bom-ref each package got in the encoded document.
// syft's CycloneDX encoder has no field for them (ADR-050), so they travel to
// ingest beside the document. The document is only decoded when some package
// has symbols.
func goSymbolsByBOMRef(doc []byte, result *sbom.SBOM) (map[string]gosymbols.Table, error) {
	byID := map[string]gosymbols.Table{}
	for p := range result.Artifacts.Packages.Enumerate() {
		if m, ok := p.Metadata.(syftpkg.GolangBinaryBuildinfoEntry); ok && len(m.Symbols) > 0 {
			byID[string(p.ID())] = m.Symbols
		}
	}
	if len(byID) == 0 {
		return nil, nil
	}
	var bom cdx.BOM
	if err := cdx.NewBOMDecoder(bytes.NewReader(doc), cdx.BOMFileFormatJSON).Decode(&bom); err != nil {
		return nil, err
	}
	out := map[string]gosymbols.Table{}
	var walk func(comps *[]cdx.Component)
	walk = func(comps *[]cdx.Component) {
		if comps == nil {
			return
		}
		for _, c := range *comps {
			if t, ok := byID[syftPackageID(c.BOMRef)]; ok && c.BOMRef != "" {
				out[c.BOMRef] = t
			}
			walk(c.Components)
		}
	}
	walk(bom.Components)
	return out, nil
}

// syftPackageID extracts the syft package ID from a bom-ref syft wrote: either
// "<purl>?package-id=<id>" (or "&package-id=" after qualifiers) or the bare ID.
func syftPackageID(bomRef string) string {
	if i := strings.LastIndex(bomRef, "package-id="); i >= 0 {
		return bomRef[i+len("package-id="):]
	}
	return bomRef
}
