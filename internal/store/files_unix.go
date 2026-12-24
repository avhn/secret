//go:build !windows

package store

import (
	"errors"
	"os"

	"github.com/avhn/secret/internal/secure"
)

// ReadFile follows symlinks like the Bash CLI. It reads only a regular file of at
// most MaxStoreBytes, even if the path changed after the caller checked it.
func ReadFile(path string) ([]byte, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|secure.NoWait, 0)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return readStore(file)
}

func openNoFollow(root *os.Root, name string) (*os.File, error) {
	return root.OpenFile(name, os.O_RDONLY|secure.NoFollow|secure.NoWait, 0)
}

func openWriteRoot(dir string) (*os.Root, error) {
	if err := ValidateDirectory(dir); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, errors.New("cannot create secret directory")
	}
	if err := ValidateDirectory(dir); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, errors.New("cannot open store directory")
	}
	return root, nil
}

func privateMode(info os.FileInfo) bool { return info.Mode().Perm()&0077 == 0 }

func openReadRoot(dir string) (*os.Root, error) { return os.OpenRoot(dir) }

func syncManifestDirectory(root *os.Root) error {
	dir, err := root.Open(".")
	if err != nil {
		return secure.ErrRecovery
	}
	defer dir.Close()
	if dir.Sync() != nil {
		return secure.ErrRecovery
	}
	return nil
}
