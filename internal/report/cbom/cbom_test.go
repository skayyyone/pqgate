package cbom_test

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/skayyyone/pqgate/internal/report/cbom"
	"github.com/skayyyone/pqgate/internal/testutil"
)

func TestSchemaValid(t *testing.T) {
	rep := testutil.ProjectReport(t)
	for _, v := range []string{"1.6", "1.7"} {
		t.Run(v, func(t *testing.T) {
			sv, err := cbom.ParseSpecVersion(v)
			if err != nil {
				t.Fatal(err)
			}
			var buf bytes.Buffer
			if err := cbom.Write(&buf, rep, cbom.Options{SpecVersion: sv, SerialNumber: "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79", Timestamp: rep.GeneratedAt}); err != nil {
				t.Fatal(err)
			}
			testutil.ValidateJSON(t, "bom-"+v+".schema.json", buf.Bytes())

			var doc struct {
				SpecVersion string `json:"specVersion"`
				Components  []struct {
					Type             string          `json:"type"`
					BOMRef           string          `json:"bom-ref"`
					Name             string          `json:"name"`
					CryptoProperties json.RawMessage `json:"cryptoProperties"`
				} `json:"components"`
				Dependencies []struct {
					Ref string `json:"ref"`
				} `json:"dependencies"`
			}
			if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
				t.Fatal(err)
			}
			if doc.SpecVersion != v {
				t.Errorf("specVersion %s", doc.SpecVersion)
			}
			kinds := map[string]bool{}
			refs := map[string]bool{}
			for _, c := range doc.Components {
				if refs[c.BOMRef] {
					t.Errorf("duplicate bom-ref %s", c.BOMRef)
				}
				refs[c.BOMRef] = true
				if c.Type == "cryptographic-asset" {
					var cp struct {
						AssetType string `json:"assetType"`
					}
					_ = json.Unmarshal(c.CryptoProperties, &cp)
					kinds[cp.AssetType] = true
				} else {
					kinds[c.Type] = true
				}
			}
			for _, k := range []string{"algorithm", "certificate", "related-crypto-material", "protocol", "library"} {
				if !kinds[k] {
					t.Errorf("no %s component in CBOM (have %v)", k, kinds)
				}
			}
			if strings.Contains(buf.String(), "BEGIN") {
				t.Error("CBOM must not contain PEM material")
			}
		})
	}
}

func TestParseSpecVersion(t *testing.T) {
	for _, ok := range []string{"", "1.6", "1.7"} {
		if _, err := cbom.ParseSpecVersion(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	if _, err := cbom.ParseSpecVersion("1.4"); err == nil {
		t.Error("1.4 has no crypto assets and must be rejected")
	}
}
