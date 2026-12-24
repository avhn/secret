//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package store

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// A FIFO can replace a store between the caller's check and the open. Opening it
// must not wait for a writer that never comes.
func TestReadersDoNotWaitForAFIFO(t *testing.T) {
	dir := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(dir, "pipe"), 0600); err != nil {
		t.Skip("cannot create a FIFO")
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	for name, read := range map[string]func() error{
		"ReadFile": func() error { _, err := ReadFile(filepath.Join(dir, "pipe")); return err },
		"openNoFollow": func() error {
			file, err := openNoFollow(root, "pipe")
			if err != nil {
				return err
			}
			defer file.Close()
			_, err = readStore(file)
			return err
		},
	} {
		done := make(chan error, 1)
		go func() { done <- read() }()
		select {
		case err := <-done:
			if err == nil {
				t.Errorf("%s accepted a FIFO", name)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("%s waits for a writer", name)
		}
	}
}

func TestStoreSizeLimit(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "secrets")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "team.secret")
	line := []byte("PEER=synthetic\n")
	if err := os.WriteFile(path, line, 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.secret")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if data, err := ReadFile(link); err != nil || !bytes.Equal(data, line) {
		t.Fatalf("linked store: %v", err)
	}
	// Two values that fit alone but not together leave the store as it was.
	half := bytes.Repeat([]byte("v"), MaxStoreBytes/2)
	if err := StashWithSecretsDir(dir, path, "FIRST", nil, half); err != nil {
		t.Fatal(err)
	}
	before, err := ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := StashWithSecretsDir(dir, path, "SECOND", nil, half); !errors.Is(err, ErrTooLarge) {
		t.Errorf("stash past the limit: %v", err)
	}
	if after, err := ReadFile(path); err != nil || !bytes.Equal(before, after) {
		t.Errorf("a refused stash changed the store: %v", err)
	}
	if err := os.Truncate(path, MaxStoreBytes+1); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadFile(path); !errors.Is(err, ErrTooLarge) {
		t.Errorf("read past the limit: %v", err)
	}
	if err := StashWithSecretsDir(dir, path, "KEY", nil, []byte("v")); !errors.Is(err, ErrTooLarge) {
		t.Errorf("stash into an oversized store: %v", err)
	}
	change := []Mutation{{Kind: MutationPut, Key: "KEY", Value: []byte("v")}}
	if err := (FileTransaction{SecretsDir: dir, Path: path}).Apply(change); err != ErrTooLarge {
		t.Errorf("change of an oversized store: %v", err)
	}
	if _, err := ReadManifest(path, "keychain"); err != ErrTooLarge {
		t.Errorf("oversized manifest: %v", err)
	}
}
