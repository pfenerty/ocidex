// Package provenance implements signature and attestation discovery for container images.
// It finds cosign signatures and SLSA provenance attached to images in OCI registries,
// using the OCI 1.1 referrers API with a fallback to the cosign tag scheme.
package provenance

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/pfenerty/ocidex/internal/enrichment/names"
	"github.com/pfenerty/ocidex/internal/enrichment/subject"
	"github.com/pfenerty/ocidex/internal/netguard"
	"github.com/pfenerty/ocidex/internal/oci"
	"github.com/pfenerty/ocidex/internal/trust"
)

const (
	enricherName = names.Provenance

	// OCI artifact types used by cosign / Tekton Chains / buildkit.
	sigArtifactType    = oci.SigArtifactType
	attArtifactType    = oci.AttArtifactType
	inTotoArtifactType = oci.InTotoArtifactType
	bundleArtifactType = oci.BundleArtifactType

	// cosignSignPredicateType marks a Sigstore bundle that carries a signature
	// rather than an attestation. It is read from the in-toto statement inside
	// the DSSE payload, never from the manifest's
	// dev.sigstore.bundle.predicateType annotation — cilium's 5 MB SPDX
	// attestation bundle carries that annotation set to this exact value, so
	// the annotation cannot discriminate.
	cosignSignPredicateType = "https://sigstore.dev/cosign/sign/v1"

	// defaultTimeout bounds one Enrich call end to end. The chain is an
	// existence HEAD, referrers discovery plus its child layer fetches, a Rekor
	// lookup and cosign verification — and cosign may refresh the Sigstore
	// trusted root, which is itself allowed trustedRootFetchTimeout. The
	// previous 30s left that sub-fetch able to consume the entire budget.
	// Overridable via PROVENANCE_TIMEOUT.
	defaultTimeout = 90 * time.Second

	// rekorLookupTimeout scopes the Rekor transparency-log lookup out of the
	// shared budget. The lookup is fail-open — fetchRekorUUID returns "" on any
	// error — so its only cost should be a missing UUID. Sharing the budget
	// meant a slow public Rekor instance could burn the deadline and leave
	// nothing for cosign verification, turning a free best-effort call into a
	// failed job and a retry.
	rekorLookupTimeout = 10 * time.Second

	// defaultMaxLayerBytes caps the signature layers of one manifest, and
	// separately the attestation layers of one manifest. The layers are
	// registry-controlled and read whole into memory: a bare cosign signature is
	// a few KB, but an attestation carrying a full SBOM is megabytes, and reading
	// one unbounded is what OOMKilled this worker. 16MiB is far
	// above any legitimate compressed attestation while staying small enough that
	// several concurrent reads fit the pod's memory limit. Raising it means
	// raising that limit too.
	//
	// It is a budget shared across a manifest's layers rather than a per-layer
	// cap: a .sig manifest holds one layer per signature and all of them are now
	// read, so a per-layer cap would multiply the ceiling by the
	// layer count and reopen the OOM this closed.
	defaultMaxLayerBytes = 16 << 20

	// maxLayersPerManifest bounds how many layers one signature or attestation
	// manifest may contribute (see oci.MaxLayersPerManifest).
	maxLayersPerManifest = oci.MaxLayersPerManifest
)

// ErrLayerTooLarge is returned when a manifest's signature or attestation layers
// exhaust the configured byte budget. It fails that one enrichment job — which
// lands in enrichment_jobs with a diagnosable reason — rather than exhausting
// the pod.
var ErrLayerTooLarge = oci.ErrLayerTooLarge

// ErrTooManyLayers is returned when a signature or attestation manifest lists
// more layers than maxLayersPerManifest, which the byte budget alone would not
// catch for layers that are individually small.
var ErrTooManyLayers = oci.ErrTooManyLayers

// signedLayer is one signature or attestation: the annotations carrying its
// certificate chain and Rekor bundle, plus its payload bytes.
//
// A cosign .sig manifest holds one layer per signature, so an image signed by
// two parties has two — registry.k8s.io signs at build as krel-staging and again
// on promotion as krel-trust, and only the second matches the identity a
// consumer configures. Each layer's certificate lives in its own layer
// descriptor annotations, so the annotations travel with the layer rather than
// being read once from the manifest.
type signedLayer = oci.AttachedLayer

// RawArtifacts is everything discovery found attached to one image digest. It is
// an intermediate — Enrich marshals the parsed Provenance, never this.
type RawArtifacts struct {
	Sigs            []signedLayer `json:"sigs,omitempty"`
	Atts            []signedLayer `json:"atts,omitempty"`
	DiscoveryMethod string        `json:"discoveryMethod"`           // "referrers" | "tag-scheme"
	ArtifactMissing bool          `json:"artifactMissing,omitempty"` // true when the registry no longer has this digest
}

// SigPresent reports whether any cosign signature was discovered.
func (r RawArtifacts) SigPresent() bool { return len(r.Sigs) > 0 }

// AttPresent reports whether any attestation was discovered.
func (r RawArtifacts) AttPresent() bool { return len(r.Atts) > 0 }

// verifiableAtts returns the attestations that carry an envelope signature. Raw
// in-toto attestations (buildkit-native) are bare statements with nothing to
// verify, so they are excluded here rather than counted as verification
// failures.
func (r RawArtifacts) verifiableAtts() []signedLayer {
	out := make([]signedLayer, 0, len(r.Atts))
	for _, a := range r.Atts {
		if a.ArtifactType != inTotoArtifactType {
			out = append(out, a)
		}
	}
	return out
}

// TrustResolver returns the verification configuration for the given registry.
// host is retained as a fallback for callers that cannot supply a registry ID.
type TrustResolver func(ctx context.Context, registryID pgtype.UUID, host string) trust.Config

// Enricher discovers cosign signatures and attestations for container images.
type Enricher struct {
	timeout            time.Duration
	options            []remote.Option
	insecure           bool
	insecureResolver   func(ctx context.Context, host string) bool
	credentialResolver func(ctx context.Context, sourceID pgtype.UUID, host string) (username, token string)
	trustResolver      TrustResolver
	maxLayerBytes      int64
}

// Option configures the provenance Enricher.
type Option func(*Enricher)

// WithTimeout sets the per-enrichment timeout. Non-positive values are ignored
// so a missing or zero-valued config leaves the default in place rather than
// giving every job an already-expired context.
func WithTimeout(d time.Duration) Option {
	return func(e *Enricher) {
		if d > 0 {
			e.timeout = d
		}
	}
}

// WithRemoteOptions appends additional go-containerregistry remote options.
func WithRemoteOptions(opts ...remote.Option) Option {
	return func(e *Enricher) { e.options = append(e.options, opts...) }
}

// WithEgress routes every registry dial through p, so an artifact name pointing
// at a refused address fails with an error wrapping netguard.ErrDenied. Rekor
// and the Sigstore trust root are fixed public hosts and are not covered.
func WithEgress(p netguard.Policy) Option {
	return func(e *Enricher) { e.options = append(e.options, remote.WithTransport(p.RoundTripper())) }
}

// WithInsecure configures plain HTTP for all registry connections.
func WithInsecure() Option {
	return func(e *Enricher) { e.insecure = true }
}

// WithInsecureResolver sets a per-host function that returns true when plain HTTP should be used.
// Takes precedence over WithInsecure.
func WithInsecureResolver(fn func(ctx context.Context, host string) bool) Option {
	return func(e *Enricher) { e.insecureResolver = fn }
}

// WithCredentialResolver sets a function that resolves registry credentials for
// a host on behalf of the SBOM's source (subject.Ref.RegistryID).
func WithCredentialResolver(fn func(ctx context.Context, sourceID pgtype.UUID, host string) (username, token string)) Option {
	return func(e *Enricher) { e.credentialResolver = fn }
}

// WithMaxLayerBytes caps how many bytes a single signature or attestation layer
// may contribute. A layer larger than this fails that enrichment with
// ErrLayerTooLarge instead of being read into memory. Values <= 0 are ignored.
func WithMaxLayerBytes(n int64) Option {
	return func(e *Enricher) {
		if n > 0 {
			e.maxLayerBytes = n
		}
	}
}

// WithTrustResolver sets the per-host trust configuration resolver used for ECDSA verification.
func WithTrustResolver(fn TrustResolver) Option {
	return func(e *Enricher) { e.trustResolver = fn }
}

// NewEnricher creates a provenance enricher.
func NewEnricher(opts ...Option) *Enricher {
	e := &Enricher{timeout: defaultTimeout, maxLayerBytes: defaultMaxLayerBytes}
	for _, o := range opts {
		o(e)
	}
	return e
}

// Name returns the enricher identifier.
func (e *Enricher) Name() string { return enricherName }

// CanEnrich returns true for container-type artifacts with a digest that
// arrived through a registry-backed source. An upload source has no registry
// row and so no manifest to fetch signatures against — that is a "not
// applicable", not a failure, so it is filtered here rather than erroring in
// Enrich (ADR-039).
func (e *Enricher) CanEnrich(ref subject.Ref) bool {
	if ref.SourceKind == subject.KindUpload {
		return false
	}
	return ref.ArtifactType == subject.TypeContainer && ref.Digest != ""
}

// insecureFor returns true when the given host should be contacted over plain HTTP.
func (e *Enricher) insecureFor(ctx context.Context, host string) bool {
	if e.insecureResolver != nil && e.insecureResolver(ctx, host) {
		return true
	}
	return e.insecure
}

// Enrich discovers cosign signatures and attestations for the image digest and
// returns a JSON-encoded RawArtifacts. Returns an error only for fatal failures
// (bad reference, marshal error); missing sig/att results in SigPresent=false/AttPresent=false.
func (e *Enricher) Enrich(ctx context.Context, ref subject.Ref) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, e.timeout)
	defer cancel()

	// Extract host for per-host insecure and credential resolution.
	host := ref.ArtifactName
	if i := strings.Index(host, "/"); i != -1 {
		host = host[:i]
	}

	nameOpts := []name.Option{}
	if e.insecureFor(ctx, host) {
		nameOpts = append(nameOpts, name.Insecure)
	}

	// cosign/Tekton Chains sign the multi-arch image index (the tag target), not
	// the per-platform child manifest. When this SBOM was expanded from an index,
	// look up provenance on the index digest; otherwise use the image's own digest.
	lookupDigest := ref.Digest
	if ref.IndexDigest != "" {
		lookupDigest = ref.IndexDigest
	}

	imageRef := ref.ArtifactName + "@" + lookupDigest
	parsedRef, err := name.ParseReference(imageRef, nameOpts...)
	if err != nil {
		return nil, fmt.Errorf("parsing image ref %q: %w", imageRef, err)
	}
	digestRef, ok := parsedRef.(name.Digest)
	if !ok {
		return nil, fmt.Errorf("expected digest reference for %q", imageRef)
	}

	opts := e.buildRemoteOptions(ctx, ref.RegistryID, host)

	// Confirm the digest still exists before discovering sig/att data. Without
	// this, a deleted image and a never-signed image are indistinguishable:
	// discover()'s referrers/tag-scheme lookups fail the same way for both,
	// silently downgrading a drift event (verified -> gone) to "unsigned".
	missing, err := artifactMissing(digestRef, opts)
	if err != nil {
		return nil, fmt.Errorf("checking artifact existence for %q: %w", imageRef, err)
	}
	if missing {
		data, err := json.Marshal(buildProvenance(RawArtifacts{ArtifactMissing: true}))
		if err != nil {
			return nil, fmt.Errorf("marshaling provenance: %w", err)
		}
		return data, nil
	}

	raw, err := e.discover(digestRef, opts)
	if err != nil {
		return nil, fmt.Errorf("discovering provenance for %q: %w", imageRef, err)
	}
	p := buildProvenance(raw)
	// Verification runs before the Rekor lookup because it decides which log
	// index the lookup should resolve. buildProvenance seeds the Rekor fields
	// from the first signature, but on a multiply signed image that is usually
	// not the signature the configured identity matched, and applyTrust
	// re-stamps them from the one that did. Looking up the UUID
	// first would resolve the losing signature's entry.
	if e.trustResolver != nil {
		e.applyTrust(ctx, &p, raw, ref.RegistryID, host, lookupDigest)
	}
	if p.RekorLogIndex > 0 {
		rekorCtx, cancelRekor := context.WithTimeout(ctx, rekorLookupTimeout)
		p.RekorUUID = fetchRekorUUIDFn(rekorCtx, p.RekorLogIndex)
		cancelRekor()
	}

	data, err := json.Marshal(p)
	if err != nil {
		return nil, fmt.Errorf("marshaling provenance: %w", err)
	}
	return data, nil
}

// buildRemoteOptions assembles go-containerregistry remote options for host,
// including the source's credentials for it (same pattern as
// internal/enrichment/oci/oci.go).
func (e *Enricher) buildRemoteOptions(ctx context.Context, sourceID pgtype.UUID, host string) []remote.Option {
	opts := make([]remote.Option, 0, len(e.options)+2)
	opts = append(opts, remote.WithContext(ctx))
	opts = append(opts, e.options...)
	if e.credentialResolver != nil {
		if u, t := e.credentialResolver(ctx, sourceID, host); u != "" || t != "" {
			opts = append(opts, remote.WithAuth(authn.FromConfig(authn.AuthConfig{
				Username: u,
				Password: t,
			})))
		}
	}
	return opts
}

// applyTrust dispatches to the configured verification mode's checker.
func (e *Enricher) applyTrust(ctx context.Context, p *Provenance, raw RawArtifacts, registryID pgtype.UUID, host, imageDigest string) {
	cfg := e.trustResolver(ctx, registryID, host)
	switch cfg.Mode {
	case trust.ModePublicKey:
		applyVerification(ctx, p, raw, cfg.Mode, cfg.PublicKeyPEM, imageDigest)
	case trust.ModeKeyless:
		applyKeylessVerification(ctx, p, raw, cfg, imageDigest, false)
	}
}

// isNotFound reports whether err is a registry 404. Discovery must not confuse
// a 404 with any other failure: doing so turns a rate-limited recheck into a
// false "unsigned" and, in turn, a false verified -> unsigned drift event.
func isNotFound(err error) bool { return oci.IsNotFound(err) }

// artifactMissing reports whether digestRef no longer exists in the registry
// (404/MANIFEST_UNKNOWN). Any other error (network, auth, 5xx) is returned as
// an error so the caller treats it as transient rather than deletion.
func artifactMissing(digestRef name.Digest, opts []remote.Option) (bool, error) {
	if _, err := remote.Head(digestRef, opts...); err != nil {
		if isNotFound(err) {
			return true, nil
		}
		return false, err
	}
	return false, nil
}

// discover finds the image's signatures and attestations via internal/oci:
// the OCI 1.1 referrers API first, then the cosign tag scheme.
func (e *Enricher) discover(digestRef name.Digest, opts []remote.Option) (RawArtifacts, error) {
	a, err := oci.DiscoverAttachments(digestRef, opts, oci.DiscoverOptions{
		MaxLayerBytes:     e.maxLayerBytes,
		IsSignatureBundle: bundleIsSignature,
	})
	if err != nil {
		return RawArtifacts{}, err
	}
	return rawFromAttachments(a), nil
}

// discoverViaTagScheme fetches sha256-<hex>.sig and sha256-<hex>.att tags from
// the same repo. This is the authoritative "is it signed?" answer, so only a
// 404 counts as absent.
func (e *Enricher) discoverViaTagScheme(repo name.Repository, rawDigest string, opts []remote.Option) (RawArtifacts, error) {
	a, err := oci.DiscoverViaTagScheme(repo, rawDigest, opts, e.maxLayerBytes)
	if err != nil {
		return RawArtifacts{}, err
	}
	return rawFromAttachments(a), nil
}

func rawFromAttachments(a oci.Attachments) RawArtifacts {
	return RawArtifacts{Sigs: a.Sigs, Atts: a.Atts, DiscoveryMethod: a.DiscoveryMethod}
}

// newByteBudget and readSignedLayers keep the package's own names for the
// shared internal/oci primitives.
func newByteBudget(total int64) *oci.ByteBudget { return oci.NewByteBudget(total) }

func readSignedLayers(img v1.Image, budget *oci.ByteBudget) ([]signedLayer, error) {
	return oci.ReadLayers(img, budget)
}
