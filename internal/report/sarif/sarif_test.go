package sarif_test

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/skayyyone/pqgate/internal/model"
	"github.com/skayyyone/pqgate/internal/report/sarif"
	"github.com/skayyyone/pqgate/internal/testutil"
)

var update = flag.Bool("update", false, "rewrite golden files")

func TestSARIF(t *testing.T) {
	rep := testutil.ProjectReport(t)
	var buf bytes.Buffer
	if err := sarif.Write(&buf, rep); err != nil {
		t.Fatal(err)
	}
	testutil.ValidateJSON(t, "sarif-schema-2.1.0.json", buf.Bytes())

	var log struct {
		Runs []struct {
			Tool struct {
				Driver struct {
					Rules []struct {
						ID         string `json:"id"`
						Properties struct {
							SecuritySeverity string `json:"security-severity"`
						} `json:"properties"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID              string            `json:"ruleId"`
				Level               string            `json:"level"`
				PartialFingerprints map[string]string `json:"partialFingerprints"`
				Locations           []struct {
					PhysicalLocation struct {
						ArtifactLocation struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
						Region struct {
							StartLine int `json:"startLine"`
						} `json:"region"`
					} `json:"physicalLocation"`
				} `json:"locations"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(buf.Bytes(), &log); err != nil {
		t.Fatal(err)
	}
	run := log.Runs[0]
	rules := map[string]bool{}
	for _, r := range run.Tool.Driver.Rules {
		rules[r.ID] = true
		if r.Properties.SecuritySeverity == "" {
			t.Errorf("rule %s lacks security-severity (GitHub code scanning needs it)", r.ID)
		}
	}
	if len(run.Results) == 0 {
		t.Fatal("no results")
	}
	for _, r := range run.Results {
		if !rules[r.RuleID] {
			t.Errorf("result references undeclared rule %s", r.RuleID)
		}
		if r.PartialFingerprints["pqgateFingerprint/v1"] == "" {
			t.Error("result without a stable fingerprint")
		}
		loc := r.Locations[0].PhysicalLocation
		if filepath.IsAbs(loc.ArtifactLocation.URI) || loc.Region.StartLine < 1 {
			t.Errorf("bad location %+v", loc)
		}
	}

	golden := testutil.Testdata("golden", "project.sarif")
	if *update {
		if err := os.MkdirAll(filepath.Dir(golden), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(golden, buf.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatalf("%v (run go test ./internal/report/sarif -update)", err)
	}
	if !bytes.Equal(bytes.ReplaceAll(want, []byte("\r\n"), []byte("\n")), buf.Bytes()) {
		t.Error("SARIF output changed; review the diff and run go test ./internal/report/sarif -update")
	}
}

func TestSARIFExcludesNonProduction(t *testing.T) {
	rep := testutil.ProjectReport(t)
	log := sarif.Build(rep)
	for _, r := range log.Runs[0].Results {
		uri := r.Locations[0].PhysicalLocation.ArtifactLocation.URI
		if strings.HasPrefix(uri, "tests/") {
			t.Errorf("test file in SARIF: %s", uri)
		}
	}
	var lowered int
	for _, f := range rep.Findings {
		if w := f.Worst(); w != nil && f.Severity < w.Severity && f.Severity > model.SeverityInfo {
			lowered++
		}
	}
	if lowered == 0 {
		t.Fatal("fixture should contain lowered findings (hybrid components or fallbacks)")
	}
	if len(log.Runs[0].Results) == 0 {
		t.Fatal("no results")
	}
}
