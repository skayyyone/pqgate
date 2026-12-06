// Package rules embeds pqgate's built-in detection rules (YAML).
package rules

import "embed"

// FS holds every built-in rule file.
//
//go:embed python/*.yaml javascript/*.yaml csharp/*.yaml
var FS embed.FS
