// Package service contains business logic interfaces and implementations.
package service

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/pfenerty/ocidex/internal/event"
	"github.com/pfenerty/ocidex/internal/gosymbols"
	"github.com/pfenerty/ocidex/internal/mainmodule"
	"github.com/pfenerty/ocidex/internal/repository"
	"github.com/pfenerty/ocidex/internal/uuidx"
)

// dbPool is satisfied by *pgxpool.Pool. Extracted to allow unit-test injection.
type dbPool interface {
	repository.DBTX
	Begin(ctx context.Context) (pgx.Tx, error)
}

// copyFromer is the subset of pgx.Tx used for bulk COPY inserts during
// ingestion. Extracted to allow unit-test injection.
type copyFromer interface {
	CopyFrom(ctx context.Context, tableName pgx.Identifier, columnNames []string, rowSrc pgx.CopyFromSource) (int64, error)
	Exec(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error)
}

// IngestParams carries supplemental metadata for SBOM ingestion.
// Fields take precedence over BOM-extracted values when set.
type IngestParams struct {
	Version      string // image tag / subject version
	Architecture string // e.g. "amd64"
	BuildDate    string // RFC3339 or date string
	SourceID     string // ingest channel (source ID) the SBOM arrived through; required (ADR-039)
	IndexDigest  string // multi-arch index this child was scanned from; empty for single-arch

	// Caller-declared subject identity (ADR-040). A `syft dir:` BOM describes
	// the scratch directory it walked, so a non-container uploader must state
	// what the SBOM is actually about. Applied field by field over
	// bom.Metadata.Component, so a caller can correct only what is wrong.
	SubjectType  string // CycloneDX component type, e.g. "application"
	SubjectName  string // e.g. "ocidex"
	SubjectGroup string // e.g. "github.com/pfenerty"
	SubjectPurl  string // e.g. "pkg:golang/github.com/pfenerty/ocidex@v1.2.3"
	Digest       string // sha256 of the artifact *file*, not of the SBOM

	// GoSymbols maps a component bom-ref to the function symbols linked into the
	// Go binary it describes (ADR-050). The in-process scanner supplies them here
	// because CycloneDX has no field for them; uploads may instead carry the
	// optional ocidex:go:symbols:* component properties.
	GoSymbols map[string]gosymbols.Table
}

// SBOMService defines the business logic for SBOM ingestion and management.
type SBOMService interface {
	Ingest(ctx context.Context, bom *cdx.BOM, rawJSON []byte, params IngestParams) (string, error)
	DeleteSBOM(ctx context.Context, id string) error
	// DeleteArtifact removes an artifact and every SBOM under it, in every
	// namespace. Only an installation admin may reach it.
	DeleteArtifact(ctx context.Context, id string) error
	// DeleteArtifactFromNamespaces removes the artifact from the given
	// namespaces only: their SBOMs of it and their links to it. The artifact row
	// goes too once no namespace holds it. Other namespaces' SBOMs of the same
	// artifact are untouched. Returns ErrNotFound when namespaceIDs is empty.
	DeleteArtifactFromNamespaces(ctx context.Context, id string, namespaceIDs []string) error
	ListDigestsBySource(ctx context.Context, sourceID string) (map[string]bool, error)
	// GetSBOMNamespaceID returns the namespace_id for the given SBOM.
	// Returns a zero UUID (with Valid=false) when the SBOM has no registry association.
	// Returns ErrNotFound if no SBOM with that ID exists.
	GetSBOMNamespaceID(ctx context.Context, id string) (string, error)
	// ListArtifactNamespaceIDs returns every namespace the artifact hangs from,
	// so a capability check can ask its question of each one. Empty when the
	// artifact hangs from none. Returns ErrNotFound if no artifact with that ID
	// exists.
	ListArtifactNamespaceIDs(ctx context.Context, id string) ([]string, error)
}

// DigestValidator validates that a container image digest points to a single
// image manifest rather than a manifest list (image index).
type DigestValidator interface {
	ValidateDigest(ctx context.Context, imageName, digest string) error
}

type sbomService struct {
	pool            dbPool
	publisher       event.Publisher
	digestValidator DigestValidator
}

// NewSBOMService creates a new SBOMService. The publisher and validator
// are optional; if nil, the corresponding functionality is skipped.
func NewSBOMService(pool dbPool, publisher event.Publisher, validator DigestValidator) SBOMService {
	return &sbomService{pool: pool, publisher: publisher, digestValidator: validator}
}

// artifactInfo holds the resolved artifact identity extracted from a BOM's metadata.
type artifactInfo struct {
	artifactID     pgtype.UUID
	subjectVersion pgtype.Text
	digest         pgtype.Text
	subjectType    string
}

// subjectIdentity is the effective identity of an SBOM's subject: caller-declared
// values layered over whatever bom.Metadata.Component carries.
type subjectIdentity struct {
	typ   string
	name  string
	group string
	purl  string
	cpe   string
}

// resolveSubjectIdentity applies IngestParams overrides over the BOM's subject
// component, field by field. Params win, per the IngestParams contract, so an
// uploader can correct just the name and purl of a `syft dir:` BOM without
// having to restate everything else (ADR-040).
func resolveSubjectIdentity(bom *cdx.BOM, params IngestParams) subjectIdentity {
	var s subjectIdentity
	if bom.Metadata != nil && bom.Metadata.Component != nil {
		mc := bom.Metadata.Component
		s = subjectIdentity{
			typ:   string(mc.Type),
			name:  mc.Name,
			group: mc.Group,
			purl:  mc.PackageURL,
			cpe:   mc.CPE,
		}
	}
	if params.SubjectType != "" {
		s.typ = params.SubjectType
	}
	if params.SubjectName != "" {
		s.name = params.SubjectName
	}
	if params.SubjectGroup != "" {
		s.group = params.SubjectGroup
	}
	if params.SubjectPurl != "" {
		s.purl = params.SubjectPurl
	}
	return s
}

// artifactPlan is the artifact an ingest will resolve, worked out from the BOM
// and params alone so the ingest can be validated before its transaction opens
// . info carries everything but artifactID; ok is false when the
// SBOM names no subject and so has no artifact.
type artifactPlan struct {
	info   artifactInfo
	upsert repository.UpsertArtifactParams
	ok     bool
}

// planArtifact extracts the artifact identity from the BOM metadata and params.
// It does no I/O.
func planArtifact(bom *cdx.BOM, params IngestParams) (artifactPlan, error) {
	// A BOM with no subject component and no declared identity yields no
	// artifact, as before.
	hasSubjectComponent := bom.Metadata != nil && bom.Metadata.Component != nil
	if !hasSubjectComponent && params.SubjectName == "" {
		return artifactPlan{}, nil
	}

	subj := resolveSubjectIdentity(bom, params)
	isContainer := subj.typ == string(cdx.ComponentTypeContainer)

	// A declared digest wins: for an upload it is the sha256 of the artifact
	// file, which the BOM has no way to carry (ADR-040).
	var digest pgtype.Text
	if params.Digest != "" {
		digest = pgtype.Text{String: params.Digest, Valid: true}
	}

	// Normalize container image names: strip digest suffix so that
	// "docker.io/ubuntu@sha256:abc..." and "docker.io/ubuntu" resolve
	// to the same artifact. Capture the digest for indexing.
	name := subj.name
	if isContainer {
		if idx := strings.Index(name, "@sha256:"); idx != -1 {
			if !digest.Valid {
				digest = pgtype.Text{String: name[idx+1:], Valid: true}
			}
			name = name[:idx]
		}
	}

	// Also check metadata.component.version for digest (e.g. "sha256:abc...").
	if !digest.Valid && hasSubjectComponent {
		if v := bom.Metadata.Component.Version; v != "" && strings.HasPrefix(v, "sha256:") {
			digest = pgtype.Text{String: v, Valid: true}
		}
	}

	// Container SBOMs must include a digest for reproducibility and enrichment.
	if isContainer && !digest.Valid {
		return artifactPlan{}, &ValidationError{
			Message: fmt.Sprintf("container SBOM for %q missing digest: include digest in component name (@sha256:...) or version", name),
		}
	}

	return artifactPlan{
		info: artifactInfo{
			subjectVersion: resolveSubjectVersion(bom, params),
			digest:         digest,
			subjectType:    subj.typ,
		},
		upsert: repository.UpsertArtifactParams{
			Type:      subj.typ,
			Name:      name,
			GroupName: textOrNull(subj.group),
			Purl:      textOrNull(subj.purl),
			Cpe:       textOrNull(subj.cpe),
		},
		ok: true,
	}, nil
}

// ensure upserts the planned artifact into namespaceID and returns its info
// with artifactID set. A plan with no subject returns empty info.
func (p artifactPlan) ensure(ctx context.Context, q *repository.Queries, namespaceID pgtype.UUID) (artifactInfo, error) {
	if !p.ok {
		return artifactInfo{}, nil
	}
	p.upsert.NamespaceID = namespaceID
	id, err := ensureArtifact(ctx, q, p.upsert)
	if err != nil {
		return artifactInfo{}, err
	}
	info := p.info
	info.artifactID = id
	return info, nil
}

// ensureArtifact returns the artifact's id, writing only when it is new or the
// ingest would change its purl or cpe. A change is applied only for an ingest
// into a namespace that already holds the artifact (p.NamespaceID): the row is
// shared by name, and a namespace that merely shares the name must not rewrite
// the identity other namespaces match and look up vulnerabilities by. UpsertArtifact row-locks the artifact
// until the ingest commits even when it changes nothing, so concurrent ingests
// of one image (a multi-arch push) would queue behind each other on it
// . The read takes no lock; the upsert stays the fallback, and
// handles a concurrent first insert.
func ensureArtifact(ctx context.Context, q *repository.Queries, p repository.UpsertArtifactParams) (pgtype.UUID, error) {
	row, err := q.GetArtifactByIdentity(ctx, repository.GetArtifactByIdentityParams{
		Type: p.Type, Name: p.Name, GroupName: p.GroupName,
	})
	switch {
	case err == nil && unchanged(p.Purl, row.Purl) && unchanged(p.Cpe, row.Cpe):
		return row.ID, nil
	case err != nil && !errors.Is(err, pgx.ErrNoRows):
		return pgtype.UUID{}, fmt.Errorf("looking up artifact: %w", err)
	}
	id, err := q.UpsertArtifact(ctx, p)
	if errors.Is(err, pgx.ErrNoRows) {
		// The artifact exists and this namespace may not change it.
		return existingArtifactID(ctx, q, p)
	}
	if err != nil {
		return pgtype.UUID{}, fmt.Errorf("upserting artifact: %w", err)
	}
	return id, nil
}

func existingArtifactID(ctx context.Context, q *repository.Queries, p repository.UpsertArtifactParams) (pgtype.UUID, error) {
	row, err := q.GetArtifactByIdentity(ctx, repository.GetArtifactByIdentityParams{
		Type: p.Type, Name: p.Name, GroupName: p.GroupName,
	})
	if err != nil {
		return pgtype.UUID{}, fmt.Errorf("looking up artifact: %w", err)
	}
	return row.ID, nil
}

// unchanged reports whether a COALESCE(new, stored) update would leave stored
// as it is.
func unchanged(next, stored pgtype.Text) bool {
	return !next.Valid || (stored.Valid && next.String == stored.String)
}

// Ingest decomposes a CycloneDX BOM and persists it in a single transaction.
func (s *sbomService) Ingest(ctx context.Context, bom *cdx.BOM, rawJSON []byte, params IngestParams) (string, error) {
	id, err := s.ingest(ctx, bom, rawJSON, params)
	if err != nil {
		return "", err
	}
	return id.String(), nil
}

func (s *sbomService) ingest(ctx context.Context, bom *cdx.BOM, rawJSON []byte, params IngestParams) (pgtype.UUID, error) {
	// An SBOM cannot exist unowned, so resolve the owner before doing any work.
	sourceID, namespaceID, err := s.resolveIngestNamespace(ctx, params.SourceID)
	if err != nil {
		return pgtype.UUID{}, err
	}

	if existing, ok, err := s.preflight(ctx, namespaceID, bom, params); err != nil || ok {
		return existing, err
	}

	plan, err := planIngest(bom, params)
	if err != nil {
		return pgtype.UUID{}, err
	}
	arch, bd, flavor := plan.arch, plan.buildDate, plan.flavor

	// Go symbols are stored relationally, not inside raw_bom (ADR-050).
	goSyms, rawJSON, err := detachGoSymbols(bom, rawJSON, params.GoSymbols)
	if err != nil {
		return pgtype.UUID{}, err
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return pgtype.UUID{}, fmt.Errorf("beginning transaction: %w", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck // rollback on committed tx is a no-op

	q := repository.New(tx)

	info, err := plan.artifact.ensure(ctx, q, namespaceID)
	if err != nil {
		return pgtype.UUID{}, err
	}

	jsFiles, jsBytes := unidentifiedJavaScriptColumns(unidentifiedJavaScriptFromBOM(bom))
	sbomRow, err := q.InsertSBOM(ctx, repository.InsertSBOMParams{
		SerialNumber:   textOrNull(bom.SerialNumber),
		SpecVersion:    bom.SpecVersion.String(),
		Version:        int32(bom.Version), //nolint:gosec // CycloneDX version is always small
		RawBom:         rawJSON,
		ArtifactID:     info.artifactID,
		SubjectVersion: info.subjectVersion,
		Digest:         info.digest,
		NamespaceID:    namespaceID,
		SourceID:       sourceID,
		Flavor:         pgtype.Text{String: flavor, Valid: true},
		IndexDigest:    pgtype.Text{String: params.IndexDigest, Valid: params.IndexDigest != ""},
		// ADR-0059 M6, copied out of raw_bom so list views need not read it.
		UnidentifiedJsFiles: jsFiles,
		UnidentifiedJsBytes: jsBytes,
	})
	if err != nil {
		return s.insertSBOMConflict(ctx, tx, namespaceID, bom, params, err)
	}

	slog.InfoContext(ctx, "persisting sbom",
		"sbom_id", sbomRow.ID,
		"spec_version", sbomRow.SpecVersion,
		"artifact_id", info.artifactID,
	)

	if err := linkArtifactNamespace(ctx, q, info.artifactID, namespaceID); err != nil {
		return pgtype.UUID{}, err
	}

	if err := s.insertBOMContent(ctx, tx, q, sbomRow.ID, bom, info.subjectVersion.String, flavor, goSyms); err != nil {
		return pgtype.UUID{}, err
	}

	if err := enqueueRootEnrichments(ctx, q, sbomRow.ID, arch, bd); err != nil {
		return pgtype.UUID{}, err
	}

	if err := tx.Commit(ctx); err != nil {
		return pgtype.UUID{}, fmt.Errorf("committing transaction: %w", err)
	}

	// Publish event after successful commit so extensions (the enrichment hint,
	// audit, etc.) can react. The enrichment jobs themselves are already committed.
	if s.publisher != nil && sbomRow.ID.Valid {
		// Detached from the request: the SBOM is committed, so a client that
		// disconnects now must not cut short the post-commit hint and audit line.
		s.publisher.Publish(context.WithoutCancel(ctx), event.SBOMIngested, event.SBOMIngestedData{
			SBOMID:         sbomRow.ID,
			ArtifactType:   string(bom.Metadata.Component.Type),
			ArtifactName:   bom.Metadata.Component.Name,
			Digest:         info.digest.String,
			SubjectVersion: info.subjectVersion.String,
			Architecture:   arch,
			BuildDate:      bd,
		})
	}

	return sbomRow.ID, nil
}

// insertSBOMError maps an InsertSBOM failure. A unique violation means the
// namespace already holds an SBOM with this digest or serial number/version (a
// concurrent ingest, or the same serial on a different digest): a conflict, not
// a server error.
func insertSBOMError(err error) error {
	if isUniqueViolation(err) {
		return fmt.Errorf("sbom already stored in this namespace: %w", ErrConflict)
	}
	return fmt.Errorf("inserting sbom: %w", err)
}

// ingestPlan is what an ingest derives from its input alone, before any write.
type ingestPlan struct {
	artifact  artifactPlan
	arch      string
	buildDate string
	flavor    string
}

// planIngest resolves and validates everything an ingest can know from the BOM
// and params, so a bad upload is refused before the transaction opens and
// writes artifact rows it then rolls back.
func planIngest(bom *cdx.BOM, params IngestParams) (ingestPlan, error) {
	artifact, err := planArtifact(bom, params)
	if err != nil {
		return ingestPlan{}, err
	}
	p := ingestPlan{
		artifact:  artifact,
		arch:      resolveArchitecture(bom, params),
		buildDate: resolveBuildDate(bom, params),
		flavor:    DetectFlavor(bom, artifact.info.subjectVersion.String),
	}
	// Mandatory validation for container SBOMs.
	if err := validateContainerRequired(bom, artifact.info, p.arch, p.buildDate); err != nil {
		return ingestPlan{}, err
	}
	// Mandatory validation for non-container (uploaded) SBOMs.
	if err := validateUploadRequired(artifact.info, params); err != nil {
		return ingestPlan{}, err
	}
	return p, nil
}

// preflight runs ingest's checks that need no transaction: it validates the
// container digest against the registry (a network call, so kept out of the
// tx), then reports an SBOM this namespace already stored for the digest.
func (s *sbomService) preflight(ctx context.Context, namespaceID pgtype.UUID, bom *cdx.BOM, params IngestParams) (pgtype.UUID, bool, error) {
	if err := s.validateContainerDigest(ctx, bom, params); err != nil {
		return pgtype.UUID{}, false, err
	}
	return s.existingByDigest(ctx, namespaceID, bom, params)
}

// insertSBOMConflict handles an InsertSBOM failure. A unique violation on the
// digest means a concurrent ingest of the same SBOM won the race past
// existingByDigest: the ingest is idempotent, so answer with the winner's id
// rather than a conflict. Any other unique violation (the same serial
// number/version on a different digest) stays a conflict.
func (s *sbomService) insertSBOMConflict(ctx context.Context, tx pgx.Tx, namespaceID pgtype.UUID, bom *cdx.BOM, params IngestParams, err error) (pgtype.UUID, error) {
	if !isUniqueViolation(err) {
		return pgtype.UUID{}, insertSBOMError(err)
	}
	// The aborted transaction holds a pool connection; release it before the
	// lookup takes another.
	_ = tx.Rollback(ctx)
	existing, ok, lerr := s.existingByDigest(ctx, namespaceID, bom, params)
	if lerr != nil {
		return pgtype.UUID{}, lerr
	}
	if ok {
		return existing, nil
	}
	return pgtype.UUID{}, insertSBOMError(err)
}

// existingByDigest is ingest's idempotency check: the SBOM the ingesting
// namespace already stored for this digest, if any. Another namespace's SBOM for
// the same digest is never returned: each namespace keeps its own. A declared
// digest wins — an upload's digest lives nowhere
// in the BOM, and missing it here would defer duplicate detection to the UNIQUE
// index, i.e. until after a full transaction and component decomposition
// (ADR-040). Only "no rows" means "not a duplicate"; any other lookup error is
// returned, since proceeding would make a registry call and a full insert that
// the UNIQUE index then rejects.
func (s *sbomService) existingByDigest(ctx context.Context, namespaceID pgtype.UUID, bom *cdx.BOM, params IngestParams) (pgtype.UUID, bool, error) {
	digest := resolveIngestDigest(bom, params)
	if digest == "" || !namespaceID.Valid {
		return pgtype.UUID{}, false, nil
	}
	existing, err := repository.New(s.pool).GetSBOMByNamespaceDigest(ctx, repository.GetSBOMByNamespaceDigestParams{
		NamespaceID: namespaceID, Digest: digest,
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return pgtype.UUID{}, false, nil
	}
	if err != nil {
		return pgtype.UUID{}, false, fmt.Errorf("checking for an existing sbom: %w", err)
	}
	slog.InfoContext(ctx, "skipping duplicate sbom ingestion", "digest", digest, "existing_id", existing)
	return existing, true, nil
}

// validateContainerRequired returns a ValidationError if a container SBOM is missing
// mandatory metadata fields.
func validateContainerRequired(bom *cdx.BOM, info artifactInfo, arch, bd string) error {
	if bom.Metadata == nil || bom.Metadata.Component == nil ||
		bom.Metadata.Component.Type != cdx.ComponentTypeContainer {
		return nil
	}
	var missing []string
	if !info.subjectVersion.Valid {
		missing = append(missing, "subject_version")
	}
	if arch == "" {
		missing = append(missing, "architecture")
	}
	if bd == "" {
		missing = append(missing, "build_date")
	}
	if len(missing) > 0 {
		return &ValidationError{
			Message: fmt.Sprintf("container SBOM missing required metadata: %s", strings.Join(missing, ", ")),
		}
	}
	return nil
}

// resolveIngestNamespace derives the tenancy anchor for an ingest from the
// source it arrived through.
//
// The namespace is deliberately not a second input. Deriving it from exactly
// one place means a caller cannot name a source in one namespace and have the
// row land in another, and it retires the assumption — previously duplicated at
// every call site — that a registry's id doubles as its namespace id. That
// holds only for a registry that created its own namespace; when the operator
// creates a registry inside an existing namespace, source id and namespace id
// differ (ADR-039, `CreateRegistry` in db/queries/registry.sql).
//
// A missing or unknown source is a ValidationError, which the API layer renders
// as 400. Since 00054 the column is NOT NULL, so there is no unowned fallback.
func (s *sbomService) resolveIngestNamespace(ctx context.Context, sourceIDStr string) (sourceID, namespaceID pgtype.UUID, err error) {
	if sourceIDStr == "" {
		return pgtype.UUID{}, pgtype.UUID{}, &ValidationError{
			Message: "sbom ingest requires a source; pass ?source=<uuid|namespace/name> so the SBOM lands in a namespace that owns it",
		}
	}
	sourceID, err = parseID(sourceIDStr)
	if err != nil {
		return pgtype.UUID{}, pgtype.UUID{}, err
	}
	src, err := repository.New(s.pool).GetSource(ctx, sourceID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return pgtype.UUID{}, pgtype.UUID{}, &ValidationError{Message: "ingest source not found"}
		}
		return pgtype.UUID{}, pgtype.UUID{}, fmt.Errorf("resolving ingest source: %w", err)
	}
	return sourceID, src.NamespaceID, nil
}

// validateUploadRequired returns a ValidationError if a non-container SBOM is
// missing the subject identity its caller must declare (ADR-040).
//
// Subject type is the gate rather than the source kind: the registry scanner
// produces container subjects exclusively, so a non-container subject can only
// have arrived through the upload path. Type and name are not checked here —
// without them no subject is resolved at all, and info.subjectType is empty.
func validateUploadRequired(info artifactInfo, params IngestParams) error {
	if info.subjectType == "" || info.subjectType == string(cdx.ComponentTypeContainer) {
		return nil
	}
	var missing []string
	// Type and name must be *declared*, not merely resolved. A `syft dir:` BOM
	// always supplies both — describing the scratch directory it walked — so
	// accepting the BOM's values is how an artifact ends up named `.sbom-bins`.
	// Requiring the declaration is the whole point of ADR-040.
	if params.SubjectType == "" {
		missing = append(missing, "subject_type")
	}
	if params.SubjectName == "" {
		missing = append(missing, "subject_name")
	}
	if !info.subjectVersion.Valid || info.subjectVersion.String == "" {
		missing = append(missing, "subject_version")
	}
	if !info.digest.Valid || info.digest.String == "" {
		missing = append(missing, "digest")
	}
	if len(missing) > 0 {
		return &ValidationError{
			Message: fmt.Sprintf(
				"non-container SBOM missing required subject identity: %s; declare it at upload (digest is the sha256 of the artifact file)",
				strings.Join(missing, ", "),
			),
		}
	}
	return nil
}

// insertBOMContent inserts components and dependencies for an SBOM within a transaction.
func (s *sbomService) insertBOMContent(ctx context.Context, tx copyFromer, q *repository.Queries, sbomID pgtype.UUID, bom *cdx.BOM, subjectVersion, flavor string, goSyms map[*cdx.Component]gosymbols.Table) error {
	mainModule := mainmodule.ExtractPath(bom)
	if bom.Components != nil {
		if err := s.insertComponentsBatch(ctx, tx, q, sbomID, *bom.Components, mainModule, subjectVersion, flavor, goSyms); err != nil {
			return err
		}
	}
	if bom.Dependencies != nil {
		if err := s.insertDependencies(ctx, q, sbomID, *bom.Dependencies); err != nil {
			return err
		}
	}
	return nil
}

// linkArtifactNamespace records the artifact→namespace relationship in the junction table.
func linkArtifactNamespace(ctx context.Context, q *repository.Queries, artifactID, namespaceID pgtype.UUID) error {
	if !artifactID.Valid || !namespaceID.Valid {
		return nil
	}
	if err := q.UpsertArtifactNamespace(ctx, repository.UpsertArtifactNamespaceParams{
		ArtifactID:  artifactID,
		NamespaceID: namespaceID,
	}); err != nil {
		return fmt.Errorf("linking artifact to namespace: %w", err)
	}
	return nil
}

// DeleteSBOM removes an SBOM and all its associated data (components, hashes,
// licenses, dependencies, external references) via ON DELETE CASCADE. A
// registry-sourced SBOM's scan job is tombstoned in the same transaction, so
// the next catalog walk does not scan the digest again (ADR-0053 S6).
func (s *sbomService) DeleteSBOM(ctx context.Context, idStr string) error {
	id, err := parseID(idStr)
	if err != nil {
		return err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("beginning transaction: %w", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck // rollback on committed tx is a no-op

	q := repository.New(tx)
	if _, err := q.PruneScanJobsForSBOM(ctx, id); err != nil {
		return fmt.Errorf("tombstoning scan job: %w", err)
	}
	rows, err := q.DeleteSBOM(ctx, id)
	if err != nil {
		return fmt.Errorf("deleting sbom: %w", err)
	}
	if rows == 0 {
		return ErrNotFound
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("committing transaction: %w", err)
	}

	if s.publisher != nil {
		s.publisher.Publish(ctx, event.SBOMDeleted, event.SBOMDeletedData{SBOMID: id})
	}
	return nil
}

// DeleteArtifact removes an artifact and all its SBOMs in a transaction.
// SBOMs are deleted first since the FK does not cascade.
func (s *sbomService) DeleteArtifact(ctx context.Context, idStr string) error {
	id, err := parseID(idStr)
	if err != nil {
		return err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("beginning transaction: %w", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck // rollback on committed tx is a no-op

	q := repository.New(tx)

	// Tombstone the scan jobs before their SBOMs go (ADR-0053 S6).
	if _, err := q.PruneScanJobsForArtifact(ctx, id); err != nil {
		return fmt.Errorf("tombstoning scan jobs: %w", err)
	}
	// Delete child SBOMs first (cascades to components, deps, etc.).
	if _, err := q.DeleteSBOMsByArtifact(ctx, id); err != nil {
		return fmt.Errorf("deleting artifact sboms: %w", err)
	}

	rows, err := q.DeleteArtifact(ctx, id)
	if err != nil {
		return fmt.Errorf("deleting artifact: %w", err)
	}
	if rows == 0 {
		return ErrNotFound
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("committing transaction: %w", err)
	}

	if s.publisher != nil {
		s.publisher.Publish(ctx, event.ArtifactDeleted, event.ArtifactDeletedData{ArtifactID: id})
	}
	return nil
}

func (s *sbomService) DeleteArtifactFromNamespaces(ctx context.Context, idStr string, namespaceIDsStr []string) error {
	id, err := parseID(idStr)
	if err != nil {
		return err
	}
	namespaceIDs, err := parseIDs(namespaceIDsStr)
	if err != nil {
		return err
	}
	if len(namespaceIDs) == 0 {
		return ErrNotFound
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("beginning transaction: %w", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck // rollback on committed tx is a no-op

	q := repository.New(tx)

	// Tombstone the scan jobs before their SBOMs go (ADR-0053 S6).
	if _, err := q.PruneScanJobsForArtifactInNamespaces(ctx, repository.PruneScanJobsForArtifactInNamespacesParams{
		ArtifactID: id, NamespaceIds: namespaceIDs,
	}); err != nil {
		return fmt.Errorf("tombstoning scan jobs: %w", err)
	}
	sbomIDs, err := q.DeleteArtifactSBOMsInNamespaces(ctx, repository.DeleteArtifactSBOMsInNamespacesParams{
		ArtifactID: id, NamespaceIds: namespaceIDs,
	})
	if err != nil {
		return fmt.Errorf("deleting artifact sboms: %w", err)
	}
	if err := q.UnlinkArtifactNamespaces(ctx, repository.UnlinkArtifactNamespacesParams{
		ArtifactID: id, NamespaceIds: namespaceIDs,
	}); err != nil {
		return fmt.Errorf("unlinking artifact namespaces: %w", err)
	}
	artifactRows, err := q.DeleteArtifactIfUnused(ctx, id)
	if err != nil {
		return fmt.Errorf("deleting artifact: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("committing transaction: %w", err)
	}

	if s.publisher != nil {
		for _, sbomID := range sbomIDs {
			s.publisher.Publish(ctx, event.SBOMDeleted, event.SBOMDeletedData{SBOMID: sbomID})
		}
		if artifactRows > 0 {
			s.publisher.Publish(ctx, event.ArtifactDeleted, event.ArtifactDeletedData{ArtifactID: id})
		}
	}
	return nil
}

// ListDigestsBySource returns the set of SBOM digests already ingested through
// a source, so a rescan can skip them.
func (s *sbomService) ListDigestsBySource(ctx context.Context, sourceID string) (map[string]bool, error) {
	srcUUID, err := uuidx.Parse(sourceID)
	if err != nil {
		return nil, fmt.Errorf("parsing source ID: %w", err)
	}
	q := repository.New(s.pool)
	rows, err := q.ListDigestsBySource(ctx, srcUUID)
	if err != nil {
		return nil, fmt.Errorf("listing digests: %w", err)
	}
	out := make(map[string]bool, len(rows))
	for _, d := range rows {
		if d.Valid {
			out[d.String] = true
		}
	}
	return out, nil
}

func (s *sbomService) GetSBOMNamespaceID(ctx context.Context, idStr string) (string, error) {
	id, err := parseID(idStr)
	if err != nil {
		return "", err
	}
	q := repository.New(s.pool)
	row, err := q.GetSBOM(ctx, id)
	if err != nil {
		return "", ErrNotFound
	}
	return row.NamespaceID.String(), nil
}

func (s *sbomService) ListArtifactNamespaceIDs(ctx context.Context, idStr string) ([]string, error) {
	id, err := parseID(idStr)
	if err != nil {
		return nil, err
	}
	q := repository.New(s.pool)
	if _, err := q.GetArtifact(ctx, repository.GetArtifactParams{ID: id, KeyNamespaces: nil} /* existence check only */); err != nil {
		return nil, ErrNotFound
	}
	ids, err := q.ListArtifactNamespaceIDs(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("listing artifact namespaces: %w", err)
	}
	out := make([]string, len(ids))
	for i, ns := range ids {
		out[i] = ns.String()
	}
	return out, nil
}

// Ensure *Queries satisfies the SBOMRepository and ArtifactRepository interfaces.
var _ repository.SBOMRepository = (*repository.Queries)(nil)

var _ repository.ArtifactRepository = (*repository.Queries)(nil)

// Ensure pgx.Tx satisfies DBTX for WithTx usage.
var _ repository.DBTX = (pgx.Tx)(nil)
