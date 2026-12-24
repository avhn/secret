//go:build !(linux || darwin || freebsd || netbsd || openbsd || dragonfly)

package secure

// These platforms have no such flags; the opened handle is checked instead.
const (
	NoWait   = 0
	NoFollow = 0
)
