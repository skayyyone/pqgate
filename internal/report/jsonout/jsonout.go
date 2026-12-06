// Package jsonout writes the full report model as JSON for scripts.
package jsonout

import (
	"encoding/json"
	"io"

	"github.com/skayyyone/pqgate/internal/model"
)

// Write encodes the report.
func Write(w io.Writer, r *model.Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(r)
}
