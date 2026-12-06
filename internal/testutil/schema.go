package testutil

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

// ValidateJSON validates a document against a schema in testdata/schema.
// Schemas that reference each other by $id are resolved locally.
func ValidateJSON(t testing.TB, schemaFile string, doc []byte) {
	t.Helper()
	dir := Testdata("schema")
	c := jsonschema.NewCompiler()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		f, err := os.Open(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		v, err := jsonschema.UnmarshalJSON(f)
		_ = f.Close()
		if err != nil {
			t.Fatalf("%s: %v", e.Name(), err)
		}
		for _, url := range []string{"http://cyclonedx.org/schema/" + e.Name(), "file:///schema/" + e.Name()} {
			if err := c.AddResource(url, v); err != nil {
				t.Fatal(err)
			}
		}
		if e.Name() == "sarif-schema-2.1.0.json" {
			_ = c.AddResource("https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json", v)
		}
	}
	url := "http://cyclonedx.org/schema/" + schemaFile
	if strings.HasPrefix(schemaFile, "sarif") {
		url = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
	}
	sch, err := c.Compile(url)
	if err != nil {
		t.Fatalf("compile %s: %v", schemaFile, err)
	}
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(doc))
	if err != nil {
		t.Fatalf("output is not JSON: %v", err)
	}
	if err := sch.Validate(inst); err != nil {
		t.Fatalf("%s validation failed: %v", schemaFile, err)
	}
}
