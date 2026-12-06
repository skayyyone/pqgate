// Package version holds build information, set by the linker at release.
package version

import "runtime/debug"

// Set with -ldflags "-X github.com/skayyyone/pqgate/internal/version.Version=..."
var (
	Version = "dev"
	Commit  = ""
	Date    = ""
)

func init() {
	if Version != "dev" {
		return
	}
	// `go install module@version` builds carry the module version.
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		Version = bi.Main.Version
	}
}
