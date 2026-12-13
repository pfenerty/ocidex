-- ADR-0059 M5: a package merged from a registry-attached SBOM carries
-- found_by = 'attestation:<source>'; everything else the scan observed. The
-- rule lives in one function so every query that splits declared from
-- observed applies the same test.

-- +goose Up
-- +goose StatementBegin
CREATE FUNCTION component_is_declared(found_by TEXT)
RETURNS BOOLEAN
LANGUAGE sql
IMMUTABLE
AS $$
  SELECT COALESCE(found_by LIKE 'attestation:%', false)
$$;
-- +goose StatementEnd

-- +goose Down
DROP FUNCTION component_is_declared(TEXT);
