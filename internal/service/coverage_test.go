package service

import (
	"testing"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/matryer/is"
)

func TestUnidentifiedJavaScriptFromBOM(t *testing.T) {
	withProps := func(props ...cdx.Property) *cdx.BOM {
		return &cdx.BOM{Metadata: &cdx.Metadata{Properties: &props}}
	}
	tests := []struct {
		name string
		bom  *cdx.BOM
		want *UnidentifiedJavaScript
	}{
		{"no metadata", &cdx.BOM{}, nil},
		{"no properties", &cdx.BOM{Metadata: &cdx.Metadata{}}, nil},
		{"other property", withProps(cdx.Property{Name: "x", Value: "1"}), nil},
		{"flagged", withProps(cdx.Property{Name: PropUnidentifiedJavaScript, Value: `{"files":3,"bytes":524288}`}),
			&UnidentifiedJavaScript{Files: 3, Bytes: 524288}},
		{"malformed value", withProps(cdx.Property{Name: PropUnidentifiedJavaScript, Value: "lots"}), nil},
		{"zero files", withProps(cdx.Property{Name: PropUnidentifiedJavaScript, Value: `{"files":0,"bytes":0}`}), nil},
		{"negative", withProps(cdx.Property{Name: PropUnidentifiedJavaScript, Value: `{"files":-1,"bytes":10}`}), nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			is.New(t).Equal(unidentifiedJavaScriptFromBOM(tt.bom), tt.want)
		})
	}
}

func TestDeclaredBy(t *testing.T) {
	src := func(s string) *string { return &s }
	tests := []struct {
		foundBy pgtype.Text
		want    *string
	}{
		{pgtype.Text{}, nil},
		{pgtype.Text{String: "apk-db-cataloger", Valid: true}, nil},
		{pgtype.Text{String: "attestation:cosign", Valid: true}, src("cosign")},
		{pgtype.Text{String: "attestation:buildkit", Valid: true}, src("buildkit")},
		{pgtype.Text{String: "attestation:", Valid: true}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.foundBy.String, func(t *testing.T) {
			is.New(t).Equal(declaredBy(tt.foundBy), tt.want)
		})
	}
}
