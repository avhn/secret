//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package secure

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// The callers check a path before they open it, so only a race reaches these flags.
func TestOpenFlags(t *testing.T) {
	dir := t.TempDir()
	pipe, link := filepath.Join(dir, "pipe"), filepath.Join(dir, "link")
	if err := syscall.Mkfifo(pipe, 0600); err != nil {
		t.Skip("cannot create a FIFO")
	}
	if err := os.Symlink(filepath.Join(dir, "target"), link); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "target"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	opened := make(chan error, 1)
	go func() {
		file, err := os.OpenFile(pipe, os.O_RDONLY|NoWait, 0)
		if err == nil {
			err = file.Close()
		}
		opened <- err
	}()
	select {
	case err := <-opened:
		if err != nil {
			t.Errorf("NoWait: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("NoWait waits for a writer")
	}
	if file, err := os.OpenFile(link, os.O_RDONLY|NoFollow, 0); err == nil {
		_ = file.Close()
		t.Error("NoFollow follows a symlink")
	}
}
