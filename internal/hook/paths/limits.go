package paths

import (
	"path/filepath"
	"strings"
)

// RawWithinLimits applies the Bash guard's byte limits to a raw path, before cleaning or metadata
// lookup can hide redundant or oversized components. Windows separators count there as well as
// forward slashes.
func RawWithinLimits(name string) bool {
	if len(name) > 4096 {
		return false
	}
	for _, component := range strings.Split(filepath.ToSlash(name), "/") {
		if len(component) > 255 {
			return false
		}
	}
	return true
}
