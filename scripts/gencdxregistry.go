//go:build ignore

// gencdxregistry regenerates internal/report/cbom/registry_gen.go from the
// CycloneDX cryptography registry in testdata/schema.
//
//	go generate ./internal/report/cbom
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"go/format"
	"log"
	"os"
)

func main() {
	data, err := os.ReadFile("../../../testdata/schema/cryptography-defs.schema.json")
	if err != nil {
		log.Fatal(err)
	}
	var doc struct {
		Definitions map[string]struct {
			Enum []string `json:"enum"`
		} `json:"definitions"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		log.Fatal(err)
	}
	var b bytes.Buffer
	b.WriteString("// Code generated from CycloneDX cryptography-defs.schema.json; DO NOT EDIT.\n\npackage cbom\n\n")
	b.WriteString("// cdxFamilies is the CycloneDX 1.7 algorithmFamily enumeration.\nvar cdxFamilies = map[string]bool{\n")
	for _, f := range doc.Definitions["algorithmFamiliesEnum"].Enum {
		fmt.Fprintf(&b, "\t%q: true,\n", f)
	}
	b.WriteString("}\n\n// cdxCurves is the CycloneDX 1.7 ellipticCurve enumeration.\nvar cdxCurves = []string{\n")
	for _, c := range doc.Definitions["ellipticCurvesEnum"].Enum {
		fmt.Fprintf(&b, "\t%q,\n", c)
	}
	b.WriteString("}\n")
	src, err := format.Source(b.Bytes())
	if err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile("registry_gen.go", src, 0o644); err != nil {
		log.Fatal(err)
	}
}
