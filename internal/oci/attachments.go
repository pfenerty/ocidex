package oci

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/remote/transport"
)

// OCI artifact types used by cosign, Tekton Chains and buildkit for artifacts
// attached to an image.
const (
	SigArtifactType    = "application/vnd.dev.cosign.artifact.sig.v1+json"
	AttArtifactType    = "application/vnd.dsse.envelope.v1+json"
	InTotoArtifactType = "application/vnd.in-toto+json"
	BundleArtifactType = "application/vnd.dev.sigstore.bundle.v0.3+json"
)

// MaxLayersPerManifest bounds how many layers one signature or attestation
// manifest may contribute. Real manifests hold one layer per signer — two for
// registry.k8s.io, the most we have seen. This only stops a registry that
// answers with a very large number of individually tiny layers, which the
// byte budget alone would let through.
const MaxLayersPerManifest = 32

// ErrLayerTooLarge is returned when a manifest's signature or attestation layers
// exhaust the configured byte budget.
var ErrLayerTooLarge = errors.New("layer exceeds maximum size")

// ErrTooManyLayers is returned when a signature or attestation manifest lists
// more layers than MaxLayersPerManifest, which the byte budget alone would not
// catch for layers that are individually small.
var ErrTooManyLayers = errors.New("manifest exceeds maximum layer count")

// Discovery methods reported in Attachments.DiscoveryMethod.
const (
	MethodReferrers = "referrers"
	MethodTagScheme = "tag-scheme"
)

// AttachedLayer is one layer of a signature or attestation manifest: the
// annotations describing it (manifest annotations merged under its own
// descriptor's), its bytes, and the referrer artifact type it was found under.
//
// A cosign .sig manifest holds one layer per signature, so an image signed by
// two parties has two. Each layer's certificate lives in its own layer
// descriptor annotations, so the annotations travel with the layer rather than
// being read once from the manifest.
type AttachedLayer struct {
	Annotations  map[string]string `json:"annotations,omitempty"`
	Bytes        []byte            `json:"bytes,omitempty"`        // simplesigning payload, DSSE envelope, or raw in-toto statement
	ArtifactType string            `json:"artifactType,omitempty"` // referrer artifact type; empty means DSSE or a tag-scheme signature
}

// Attachments is every signature and attestation discovery found for one digest.
type Attachments struct {
	Sigs            []AttachedLayer
	Atts            []AttachedLayer
	DiscoveryMethod string // MethodReferrers | MethodTagScheme
}

// Found reports whether any signature or attestation was discovered.
func (a Attachments) Found() bool { return len(a.Sigs) > 0 || len(a.Atts) > 0 }

// DiscoverOptions tunes DiscoverAttachments.
type DiscoverOptions struct {
	// MaxLayerBytes is the byte budget for the signature layers of one
	// manifest, and separately for its attestation layers. Required (> 0).
	MaxLayerBytes int64
	// IsSignatureBundle classifies a Sigstore bundle referrer, which may carry
	// either a signature or an attestation. Nil files every bundle under Atts.
	IsSignatureBundle func(layerBytes []byte) bool
	// ExtraAttTypes are further referrer artifact types filed under Atts, such
	// as plain SBOM artifacts (application/spdx+json). They share the
	// attestation budget.
	ExtraAttTypes []string
}

// IsNotFound reports whether err is a registry 404 (MANIFEST_UNKNOWN /
// NAME_UNKNOWN), i.e. positive evidence that the thing being fetched does not
// exist. Every other failure — 401, 429, 5xx, TLS, context deadline — is
// transient and says nothing about existence.
func IsNotFound(err error) bool {
	var terr *transport.Error
	return errors.As(err, &terr) && terr.StatusCode == http.StatusNotFound
}

// DiscoverAttachments finds the signatures and attestations attached to
// digestRef, trying the OCI 1.1 referrers API first and falling back to the
// cosign tag scheme (sha256-<hex>.sig / .att).
//
// A Referrers error is deliberately NOT fatal: registries that don't implement
// OCI 1.1 reject the endpoint with assorted non-404 codes, so the error is no
// evidence either way and the tag scheme is still worth trying. Once the tag
// scheme is reached, its result is authoritative — a transient failure there
// is returned as an error rather than reported as "nothing attached".
func DiscoverAttachments(digestRef name.Digest, opts []remote.Option, o DiscoverOptions) (Attachments, error) {
	repo := digestRef.Context()
	// go-containerregistry also tries the sha256-<hex> fallback tag internally.
	idx, err := remote.Referrers(digestRef, opts...)
	if err == nil {
		result, extractErr := extractFromReferrers(idx, repo, opts, o)
		if extractErr != nil {
			return Attachments{}, extractErr
		}
		if result.Found() {
			return result, nil
		}
	}
	return DiscoverViaTagScheme(repo, digestRef.DigestStr(), opts, o.MaxLayerBytes)
}

// extractFromReferrers iterates a referrers index and extracts sig/att artifacts.
//
// Every matching referrer contributes, not just the first: an image may be
// signed by more than one party, and the one a consumer trusts is not
// necessarily listed first. Signatures and attestations draw on separate
// budgets, so a referrers index naming many artifacts still costs at most what
// a single .sig plus a single .att manifest could.
func extractFromReferrers(idx v1.ImageIndex, repo name.Repository, opts []remote.Option, o DiscoverOptions) (Attachments, error) {
	idxManifest, err := idx.IndexManifest()
	if err != nil {
		return Attachments{}, fmt.Errorf("reading referrers index: %w", err)
	}

	result := Attachments{DiscoveryMethod: MethodReferrers}
	sigBudget := NewByteBudget(o.MaxLayerBytes)
	attBudget := NewByteBudget(o.MaxLayerBytes)

	for _, desc := range idxManifest.Manifests {
		var budget *ByteBudget
		switch desc.ArtifactType {
		case SigArtifactType:
			budget = sigBudget
		case AttArtifactType, InTotoArtifactType, BundleArtifactType:
			// Bundles draw the attestation budget even when they turn out to
			// hold a signature: which kind it is is only knowable after the
			// bytes are read. A signature bundle is ~10 KB against a 16 MiB
			// budget, so this keeps the caller's memory envelope intact.
			budget = attBudget
		default:
			if !slices.Contains(o.ExtraAttTypes, desc.ArtifactType) {
				continue
			}
			budget = attBudget
		}

		layers, err := fetchReferrerLayers(repo, desc, opts, budget)
		if IsNotFound(err) {
			continue // dangling index entry; the tag scheme gets the final say
		}
		if err != nil {
			return Attachments{}, err
		}
		for i := range layers {
			layers[i].ArtifactType = desc.ArtifactType
		}

		switch desc.ArtifactType {
		case SigArtifactType:
			result.Sigs = append(result.Sigs, layers...)
		case BundleArtifactType:
			// A bundle referrer may be either kind, and only its payload says which.
			for _, l := range layers {
				if o.IsSignatureBundle != nil && o.IsSignatureBundle(l.Bytes) {
					result.Sigs = append(result.Sigs, l)
				} else {
					result.Atts = append(result.Atts, l)
				}
			}
		default:
			result.Atts = append(result.Atts, layers...)
		}
	}
	return result, nil
}

// fetchReferrerLayers fetches a referrer's child image and returns its layers.
// go-containerregistry's remoteIndex.Image() panics when called on a referrers
// index (the ref field is unset), so child images are fetched directly via
// remote.Image().
//
// Failures here do not mean "nothing attached": the referrers index has
// already said this artifact exists, so being unable to fetch it is never
// evidence of absence. The caller makes one exception, for a 404 — an index
// entry contradicted by the manifest store is a dangling entry, not a
// transient fault.
func fetchReferrerLayers(repo name.Repository, desc v1.Descriptor, opts []remote.Option, budget *ByteBudget) ([]AttachedLayer, error) {
	childRef := repo.Digest(desc.Digest.String())
	img, err := remote.Image(childRef, opts...)
	if err != nil {
		return nil, fmt.Errorf("fetching referrer %s: %w", desc.Digest.String(), err)
	}
	layers, err := ReadLayers(img, budget)
	if err != nil {
		return nil, fmt.Errorf("reading referrer %s layers: %w", desc.Digest.String(), err)
	}
	return layers, nil
}

// DiscoverViaTagScheme fetches the cosign sha256-<hex>.sig and sha256-<hex>.att
// tags of digest from repo.
//
// Only a 404 counts as absent. Any other failure is returned as an error, so a
// caller never mistakes a transient fault for "nothing attached".
func DiscoverViaTagScheme(repo name.Repository, digest string, opts []remote.Option, maxLayerBytes int64) (Attachments, error) {
	hexDigest := strings.Replace(digest, ":", "-", 1) // sha256:abc → sha256-abc
	result := Attachments{DiscoveryMethod: MethodTagScheme}

	var err error
	if result.Sigs, err = readTag(repo.Tag(hexDigest+".sig"), opts, maxLayerBytes); err != nil {
		return Attachments{}, err
	}
	if result.Atts, err = readTag(repo.Tag(hexDigest+".att"), opts, maxLayerBytes); err != nil {
		return Attachments{}, err
	}
	return result, nil
}

// readTag reads every layer of the image at tag, returning nil for a 404.
func readTag(tag name.Tag, opts []remote.Option, maxLayerBytes int64) ([]AttachedLayer, error) {
	img, err := remote.Image(tag, opts...)
	if err != nil {
		if IsNotFound(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("fetching %s: %w", tag, err)
	}
	layers, err := ReadLayers(img, NewByteBudget(maxLayerBytes))
	if err != nil {
		return nil, fmt.Errorf("reading %s layers: %w", tag, err)
	}
	return layers, nil
}

// ByteBudget is a read allowance shared across every layer of one manifest.
// Spending is cumulative, so N layers cannot each cost the full cap.
type ByteBudget struct {
	total     int64
	remaining int64
}

// NewByteBudget returns a budget of total bytes.
func NewByteBudget(total int64) *ByteBudget {
	return &ByteBudget{total: total, remaining: total}
}

// spend deducts n, reporting whether the budget had room for it.
func (b *ByteBudget) spend(n int64) bool {
	if n > b.remaining {
		return false
	}
	b.remaining -= n
	return true
}

// ReadLayers reads every layer of a signature or attestation manifest, pairing
// each with the annotations that describe it.
//
// Annotations are merged per layer rather than read once from layers[0]: cosign
// stores dev.cosignproject.cosign/signature and the signer's certificate on the
// layer descriptor, so a manifest with two signatures has two distinct
// certificates, one per layer.
//
// The layers are registry-controlled content, so their size is not ours to
// trust. Each descriptor is checked first, which skips the transfer entirely for
// a layer that admits to being oversized; a descriptor that understates the real
// size is still caught by the LimitReader, which never holds more than the
// remaining budget plus one byte.
func ReadLayers(img v1.Image, budget *ByteBudget) ([]AttachedLayer, error) {
	layers, err := img.Layers()
	if err != nil || len(layers) == 0 {
		return nil, err
	}
	if len(layers) > MaxLayersPerManifest {
		return nil, fmt.Errorf("%w: %d layers, limit is %d", ErrTooManyLayers, len(layers), MaxLayersPerManifest)
	}

	manifestAnns, layerAnns := annotationSources(img)

	out := make([]AttachedLayer, 0, len(layers))
	for i, layer := range layers {
		data, err := readLayerBytes(layer, budget)
		if err != nil {
			return nil, err
		}
		var perLayer map[string]string
		if i < len(layerAnns) {
			perLayer = layerAnns[i]
		}
		out = append(out, AttachedLayer{
			Annotations: mergeAnnotations(manifestAnns, perLayer),
			Bytes:       data,
		})
	}
	return out, nil
}

// ReadLayerBytes reads one layer, refusing to buffer more than the budget has
// left; an oversized layer fails with ErrLayerTooLarge.
func ReadLayerBytes(layer v1.Layer, budget *ByteBudget) ([]byte, error) {
	return readLayerBytes(layer, budget)
}

func readLayerBytes(layer v1.Layer, budget *ByteBudget) ([]byte, error) {
	if size, err := layer.Size(); err == nil && size > budget.remaining {
		return nil, fmt.Errorf("%w: %d bytes declared, %d of %d remaining", ErrLayerTooLarge, size, budget.remaining, budget.total)
	}
	rc, err := layer.Compressed()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	data, err := io.ReadAll(io.LimitReader(rc, budget.remaining+1))
	if err != nil {
		return nil, err
	}
	if !budget.spend(int64(len(data))) {
		return nil, fmt.Errorf("%w: over the %d bytes remaining of the %d byte budget", ErrLayerTooLarge, budget.remaining, budget.total)
	}
	return data, nil
}

// annotationSources returns an image's manifest-level annotations and the
// per-layer descriptor annotations, index-parallel with img.Layers().
func annotationSources(img v1.Image) (manifest map[string]string, perLayer []map[string]string) {
	m, err := img.Manifest()
	if err != nil || m == nil {
		return nil, nil
	}
	perLayer = make([]map[string]string, len(m.Layers))
	for i := range m.Layers {
		perLayer[i] = m.Layers[i].Annotations
	}
	return m.Annotations, perLayer
}

// mergeAnnotations combines manifest-level and layer-descriptor annotations,
// the layer winning on conflict.
func mergeAnnotations(manifest, layer map[string]string) map[string]string {
	if len(manifest) == 0 && len(layer) == 0 {
		return nil
	}
	merged := make(map[string]string, len(manifest)+len(layer))
	for k, v := range manifest {
		merged[k] = v
	}
	for k, v := range layer {
		merged[k] = v
	}
	return merged
}
