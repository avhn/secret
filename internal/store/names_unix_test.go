//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package store

import (
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestDirectoryNamesDoesNotWaitForAFIFO(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pipe")
	if err := syscall.Mkfifo(path, 0600); err != nil {
		t.Skip("cannot create a FIFO")
	}
	done := make(chan []string, 1)
	go func() { done <- DirectoryNames(path) }()
	select {
	case names := <-done:
		if len(names) != 0 {
			t.Errorf("a FIFO has names: %q", names)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("listing waits for a writer")
	}
}
