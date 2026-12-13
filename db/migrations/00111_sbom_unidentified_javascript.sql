-- ADR-0059 M6: an image scan that finds large JavaScript files outside every
-- npm package, and no npm component at all, records the gap as the SBOM
-- metadata property ocidex:coverage:unidentified-javascript = {"files":N,"bytes":B}.
-- Copied into columns at ingest so the artifact list can show it for each row's
-- headline SBOM without detoasting raw_bom.
--
-- No backfill: the scanner began writing the property in the same release as
-- this migration, so no stored SBOM carries it.

-- +goose Up
ALTER TABLE sbom
    ADD COLUMN unidentified_js_files INTEGER,
    ADD COLUMN unidentified_js_bytes BIGINT;

COMMENT ON COLUMN sbom.unidentified_js_files IS
    'ADR-0059 M6: JavaScript files of at least 16 KiB outside every npm package, in an SBOM with no npm component. NULL when not flagged.';
COMMENT ON COLUMN sbom.unidentified_js_bytes IS
    'ADR-0059 M6: total size of the files counted by unidentified_js_files. NULL when not flagged.';

-- +goose Down
ALTER TABLE sbom
    DROP COLUMN unidentified_js_bytes,
    DROP COLUMN unidentified_js_files;
