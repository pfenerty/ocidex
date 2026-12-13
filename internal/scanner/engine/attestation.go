package engine

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/anchore/syft/syft/format/cyclonedxjson"
	"github.com/anchore/syft/syft/format/spdxjson"
	"github.com/anchore/syft/syft/sbom"
	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote"

	"github.com/pfenerty/ocidex/internal/oci"
	"github.com/pfenerty/ocidex/internal/scanner"
)

// Attestation sources, recorded on merged packages as
// syft:package:foundBy = attestation:<source> (ADR-0059 M5).
const (
	sourceBuildKit = "buildkit"
	sourceCosign   = "cosign"
	sourceReferrer = "referrer"
)

// Attestation failure reasons: the reason label of
// ocidex_scan_attestation_errors_total (ADR-0059 M7).
const (
	reasonFetch       = "fetch"
	reasonDecode      = "decode"
	reasonUnsupported = "unsupported_format"
	reasonTooLarge    = "too_large"
)

const (
	// DefaultAttestationMaxBytes caps one attestation document (ADR-0059 M7).
	DefaultAttestationMaxBytes = 64 << 20

	// attestationTimeout bounds discovery for one scan. Attestations are
	// best-effort, so a slow registry costs the merge, not the scan.
	attestationTimeout = 2 * time.Minute

	annReferenceType   = "vnd.docker.reference.type"
	annReferenceDigest = "vnd.docker.reference.digest"
	annPredicateType   = "in-toto.io/predicate-type"
	refTypeAttestation = "attestation-manifest"

	spdxArtifactType      = "application/spdx+json"
	cyclonedxArtifactType = "application/vnd.cyclonedx+json"

	// buildKitFinalDocName is the SPDX document name BuildKit's syft scanner
	// gives the final-stage SBOM; a build-stage SBOM is named sbom-<stage>
	// (ADR-0059 spike findings).
	buildKitFinalDocName = "sbom"
)

// attestedSBOM is one SBOM document found attached to the scanned image.
type attestedSBOM struct {
	Source string // sourceBuildKit | sourceCosign | sourceReferrer
	Digest string // digest of the layer the document came from
	SBOM   *sbom.SBOM
}

// attestationError is one attestation that could not be used.
type attestationError struct {
	Reason string
	Source string
	Digest string
	Err    error
}

// String renders the error for the ocidex:attestation:error property.
func (e attestationError) String() string {
	s := e.Reason + ": " + e.Source
	if e.Digest != "" {
		s += " " + e.Digest
	}
	return s + ": " + e.Err.Error()
}

// attestationFinds is everything attestation discovery produced for one scan.
type attestationFinds struct {
	SBOMs  []attestedSBOM
	Errors []attestationError
}

func (f *attestationFinds) fail(reason, source, digest string, err error) {
	f.Errors = append(f.Errors, attestationError{Reason: reason, Source: source, Digest: digest, Err: err})
}

// attestationFinder discovers and decodes SBOM attestations for a scanned
// digest (ADR-0059 M1, M2, M7). It never fails: every problem is recorded in
// attestationFinds.Errors and discovery carries on.
type attestationFinder struct {
	maxBytes int64
	// remoteOpts are extra go-containerregistry options; tests inject a
	// transport here.
	remoteOpts []remote.Option
}

// find gathers SBOM documents from BuildKit attestation manifests in the
// index, then from referrers (or cosign .att tags) of the digest and of the
// index.
func (a attestationFinder) find(ctx context.Context, req scanner.ScanRequest) attestationFinds {
	var f attestationFinds
	ctx, cancel := context.WithTimeout(ctx, attestationTimeout)
	defer cancel()

	var nameOpts []name.Option
	if req.Insecure {
		nameOpts = append(nameOpts, name.Insecure)
	}
	repo, err := name.NewRepository(oci.NormalizeRegistryHost(req.RegistryURL)+"/"+req.Repository, nameOpts...)
	if err != nil {
		f.fail(reasonFetch, sourceReferrer, "", fmt.Errorf("parsing repository: %w", err))
		return f
	}
	opts := a.options(ctx, req)

	if req.IndexDigest != "" {
		a.fromIndex(&f, repo, req.IndexDigest, req.Digest, opts)
	}
	for _, d := range []string{req.Digest, req.IndexDigest} {
		if d != "" {
			a.fromReferrers(&f, repo.Digest(d), opts)
		}
	}
	return f
}

// options builds remote options for the scan's registry. The transport is a
// clone of http.DefaultTransport, which the scanner worker guards with the
// egress policy (GuardDefaultTransport); go-containerregistry's own default
// transport would bypass it.
func (a attestationFinder) options(ctx context.Context, req scanner.ScanRequest) []remote.Option {
	opts := []remote.Option{remote.WithContext(ctx)}
	if t, ok := http.DefaultTransport.(*http.Transport); ok {
		opts = append(opts, remote.WithTransport(t.Clone()))
	}
	if req.AuthToken != "" {
		username := req.AuthUsername
		if username == "" {
			username = "ocidex"
		}
		opts = append(opts, remote.WithAuth(authn.FromConfig(authn.AuthConfig{Username: username, Password: req.AuthToken})))
	}
	return append(opts, a.remoteOpts...)
}

// fromIndex reads the BuildKit attestation manifests of index that describe
// digest, and decodes their SPDX/CycloneDX in-toto layers.
func (a attestationFinder) fromIndex(f *attestationFinds, repo name.Repository, index, digest string, opts []remote.Option) {
	idx, err := remote.Index(repo.Digest(index), opts...)
	if err != nil {
		f.fail(reasonFetch, sourceBuildKit, index, err)
		return
	}
	im, err := idx.IndexManifest()
	if err != nil {
		f.fail(reasonFetch, sourceBuildKit, index, err)
		return
	}
	for _, m := range im.Manifests {
		if m.Annotations[annReferenceType] != refTypeAttestation || m.Annotations[annReferenceDigest] != digest {
			continue
		}
		a.fromAttestationManifest(f, repo, m.Digest.String(), opts)
	}
}

func (a attestationFinder) fromAttestationManifest(f *attestationFinds, repo name.Repository, manifest string, opts []remote.Option) {
	img, err := remote.Image(repo.Digest(manifest), opts...)
	if err != nil {
		f.fail(reasonFetch, sourceBuildKit, manifest, err)
		return
	}
	mf, err := img.Manifest()
	if err != nil {
		f.fail(reasonFetch, sourceBuildKit, manifest, err)
		return
	}
	if len(mf.Layers) > oci.MaxLayersPerManifest {
		f.fail(reasonTooLarge, sourceBuildKit, manifest, oci.ErrTooManyLayers)
		return
	}
	for _, l := range mf.Layers {
		if !isSBOMPredicate(l.Annotations[annPredicateType]) {
			continue
		}
		digest := l.Digest.String()
		layer, err := img.LayerByDigest(l.Digest)
		if err != nil {
			f.fail(reasonFetch, sourceBuildKit, digest, err)
			continue
		}
		data, err := oci.ReadLayerBytes(layer, oci.NewByteBudget(a.maxBytes))
		if err != nil {
			f.fail(readReason(err), sourceBuildKit, digest, err)
			continue
		}
		addStatement(f, data, sourceBuildKit, digest)
	}
}

// fromReferrers reads SBOM attestations and plain SBOM artifacts attached to
// subject through the referrers API, or the cosign .att tag.
func (a attestationFinder) fromReferrers(f *attestationFinds, subject name.Digest, opts []remote.Option) {
	att, err := oci.DiscoverAttachments(subject, opts, oci.DiscoverOptions{
		MaxLayerBytes: a.maxBytes,
		ExtraAttTypes: []string{spdxArtifactType, cyclonedxArtifactType},
	})
	if err != nil {
		f.fail(readReason(err), sourceReferrer, subject.DigestStr(), err)
		return
	}
	source := sourceReferrer
	if att.DiscoveryMethod == oci.MethodTagScheme {
		source = sourceCosign
	}
	for _, l := range att.Atts {
		digest := layerDigest(l.Bytes)
		switch l.ArtifactType {
		case spdxArtifactType, cyclonedxArtifactType:
			decodeDocument(f, l.Bytes, source, digest)
		default:
			addStatement(f, statementBytes(l.Bytes), source, digest)
		}
	}
}

func readReason(err error) string {
	if errors.Is(err, oci.ErrLayerTooLarge) || errors.Is(err, oci.ErrTooManyLayers) {
		return reasonTooLarge
	}
	return reasonFetch
}

func layerDigest(b []byte) string {
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// isSBOMPredicate reports whether an in-toto predicate type is an SBOM
// (SPDX or CycloneDX, any version suffix).
func isSBOMPredicate(pt string) bool {
	return strings.HasPrefix(pt, "https://spdx.dev/Document") || strings.HasPrefix(pt, "https://cyclonedx.org/bom")
}

// statementBytes unwraps a DSSE envelope or Sigstore bundle to the in-toto
// statement it carries; anything else is returned as is (a bare statement).
func statementBytes(b []byte) []byte {
	var env struct {
		Payload      string `json:"payload"`
		DSSEEnvelope *struct {
			Payload string `json:"payload"`
		} `json:"dsseEnvelope"`
	}
	if json.Unmarshal(b, &env) != nil {
		return b
	}
	payload := env.Payload
	if env.DSSEEnvelope != nil {
		payload = env.DSSEEnvelope.Payload
	}
	if payload == "" {
		return b
	}
	decoded, err := base64.StdEncoding.DecodeString(payload)
	if err != nil {
		return b
	}
	return decoded
}

// addStatement decodes the SBOM predicate of an in-toto statement. A statement
// with a non-SBOM predicate (provenance, a signature) is skipped silently.
func addStatement(f *attestationFinds, stmt []byte, source, digest string) {
	var st struct {
		PredicateType string          `json:"predicateType"`
		Predicate     json.RawMessage `json:"predicate"`
	}
	if err := json.Unmarshal(stmt, &st); err != nil {
		f.fail(reasonDecode, source, digest, fmt.Errorf("reading in-toto statement: %w", err))
		return
	}
	if !isSBOMPredicate(st.PredicateType) {
		return
	}
	// A build-stage SBOM describes a filesystem that does not ship and is
	// never merged (ADR-0059 M4). Skipping it is not an error.
	if source == sourceBuildKit && isBuildKitStageDocument(st.Predicate) {
		return
	}
	decodeDocument(f, st.Predicate, source, digest)
}

// isBuildKitStageDocument reports whether a BuildKit SPDX predicate describes
// a build stage (named sbom-<stage>) rather than the final image (sbom).
func isBuildKitStageDocument(predicate []byte) bool {
	var doc struct {
		Name string `json:"name"`
	}
	if json.Unmarshal(predicate, &doc) != nil {
		return false
	}
	return strings.HasPrefix(doc.Name, buildKitFinalDocName+"-")
}

// decodeDocument decodes an SPDX JSON or CycloneDX JSON document with syft's
// own decoders (ADR-0059 M2). Any other format is recorded as unsupported.
func decodeDocument(f *attestationFinds, doc []byte, source, digest string) {
	for _, d := range []sbom.FormatDecoder{spdxjson.NewFormatDecoder(), cyclonedxjson.NewFormatDecoder()} {
		if id, _ := d.Identify(bytes.NewReader(doc)); id == "" {
			continue
		}
		s, _, _, err := d.Decode(bytes.NewReader(doc))
		if err != nil {
			f.fail(reasonDecode, source, digest, err)
			return
		}
		f.SBOMs = append(f.SBOMs, attestedSBOM{Source: source, Digest: digest, SBOM: s})
		return
	}
	f.fail(reasonUnsupported, source, digest, errors.New("not SPDX JSON or CycloneDX JSON"))
}
