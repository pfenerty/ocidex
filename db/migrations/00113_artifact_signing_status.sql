-- The artifact list filters by signing status, so the worst-case-first ladder
-- that ListArtifacts used to inline in its select list lives in one function:
-- the filter and the column then cannot disagree. GetArtifact keeps its own
-- copy of the ladder; TestArtifactRollupSigningStatus_FailureBeatsVerified
-- asserts the two together.
--
-- Worst case across the viewer's visible SBOMs, deliberately: a signing failure
-- anywhere is a live gap, where a superseded CVE is not.

-- +goose Up
-- +goose StatementBegin
CREATE FUNCTION artifact_signing_status(a_id UUID, viewer_id UUID, viewer_is_admin BOOLEAN, key_namespaces UUID[])
RETURNS TEXT
LANGUAGE sql
STABLE
AS $$
  SELECT CASE
    WHEN s.artifact_missing THEN 'artifact_missing'
    WHEN s.verification_failed THEN 'verification_failed'
    WHEN s.signed THEN 'signed'
    WHEN s.verified THEN 'verified'
    ELSE 'unsigned'
  END
  FROM (
    SELECT COALESCE(bool_or(signing_status(pe.data) = 'artifact_missing'), false) AS artifact_missing,
           COALESCE(bool_or(signing_status(pe.data) = 'verification_failed'), false) AS verification_failed,
           COALESCE(bool_or(signing_status(pe.data) = 'signed'), false) AS signed,
           COALESCE(bool_or(signing_status(pe.data) = 'verified'), false) AS verified
    FROM enrichment pe
    JOIN sbom sx ON sx.id = pe.sbom_id
    WHERE sx.artifact_id = a_id
      AND pe.enricher_name = 'provenance'
      AND pe.status = 'success'
      AND sx.namespace_id IN (SELECT visible_namespace_ids(viewer_id, viewer_is_admin, key_namespaces))
  ) s
$$;
-- +goose StatementEnd

-- +goose Down
DROP FUNCTION artifact_signing_status(UUID, UUID, BOOLEAN, UUID[]);
