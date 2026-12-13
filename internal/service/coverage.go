package service

import (
	"encoding/json"
	"math"
	"strings"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/jackc/pgx/v5/pgtype"
)

// PropUnidentifiedJavaScript is the SBOM metadata property the scanner writes
// when an image has bundled JavaScript but no npm component (ADR-0059 M6).
// Its value is the JSON of UnidentifiedJavaScript.
const PropUnidentifiedJavaScript = "ocidex:coverage:unidentified-javascript"

// UnidentifiedJavaScript is ADR-0059 M6's coverage gap: JavaScript files of at
// least 16 KiB outside every npm package, in an SBOM with no npm component.
// The dependencies bundled into them are unknown to OCIDex.
type UnidentifiedJavaScript struct {
	Files int32 `json:"files" doc:"JavaScript files counted"`
	Bytes int64 `json:"bytes" doc:"Total size of the counted files"`
}

// unidentifiedJavaScriptFromBOM reads the M6 property, or nil when the BOM
// carries none or a value that is not a positive count.
func unidentifiedJavaScriptFromBOM(bom *cdx.BOM) *UnidentifiedJavaScript {
	if bom.Metadata == nil || bom.Metadata.Properties == nil {
		return nil
	}
	for _, p := range *bom.Metadata.Properties {
		if p.Name != PropUnidentifiedJavaScript {
			continue
		}
		var v struct {
			Files int64 `json:"files"`
			Bytes int64 `json:"bytes"`
		}
		if json.Unmarshal([]byte(p.Value), &v) != nil || v.Files <= 0 || v.Files > math.MaxInt32 || v.Bytes < 0 {
			return nil
		}
		return &UnidentifiedJavaScript{Files: int32(v.Files), Bytes: v.Bytes}
	}
	return nil
}

// unidentifiedJavaScriptColumns splits u into the sbom table's two columns.
func unidentifiedJavaScriptColumns(u *UnidentifiedJavaScript) (pgtype.Int4, pgtype.Int8) {
	if u == nil {
		return pgtype.Int4{}, pgtype.Int8{}
	}
	return pgtype.Int4{Int32: u.Files, Valid: true}, pgtype.Int8{Int64: u.Bytes, Valid: true}
}

// unidentifiedJavaScriptFromColumns is the inverse of
// unidentifiedJavaScriptColumns: nil unless the SBOM was flagged.
func unidentifiedJavaScriptFromColumns(files pgtype.Int4, bytes pgtype.Int8) *UnidentifiedJavaScript {
	if !files.Valid {
		return nil
	}
	return &UnidentifiedJavaScript{Files: files.Int32, Bytes: bytes.Int64}
}

// declaredFoundByPrefix marks a package merged from a registry-attached SBOM:
// found_by = attestation:<source> (ADR-0059 M5). component_is_declared() is
// the same test in SQL.
const declaredFoundByPrefix = "attestation:"

// declaredBy returns the attestation source of a package the producer
// declared, or nil for one OCIDex's scan observed.
func declaredBy(foundBy pgtype.Text) *string {
	if !foundBy.Valid {
		return nil
	}
	src, ok := strings.CutPrefix(foundBy.String, declaredFoundByPrefix)
	if !ok || src == "" {
		return nil
	}
	return &src
}
