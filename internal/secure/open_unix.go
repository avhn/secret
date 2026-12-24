//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package secure

import "syscall"

// Flags for opening a file that was checked by path first. NoWait keeps a FIFO
// put in its place from blocking the open; NoFollow refuses a final symlink. The
// opened handle still has to be checked.
const (
	NoWait   = syscall.O_NONBLOCK
	NoFollow = syscall.O_NOFOLLOW
)
