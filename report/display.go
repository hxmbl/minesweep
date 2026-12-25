package report

import (
	"path/filepath"
	"strings"
)

// DisplayFindingPath prefixes a finding path for human-readable output. The
// finding itself is not changed: baselines, suppression globs, JSON, SARIF,
// and annotations continue to use the path produced by the engine.
//
// A prefix that names the current directory is a no-op. Absolute paths and
// pathless Git object identifiers are already self-contained and are not
// prefixed.
func DisplayFindingPath(prefix, path string) string {
	if prefix == "" || filepath.Clean(prefix) == "." || path == "" ||
		filepath.IsAbs(path) || strings.HasPrefix(path, "git-object:") {
		return path
	}
	return filepath.Join(prefix, path)
}
