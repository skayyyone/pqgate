// Package policies embeds pqgate's built-in policy packs.
package policies

import "embed"

// FS holds the built-in policy packs.
//
//go:embed *.yaml
var FS embed.FS
