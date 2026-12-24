package secure

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestReadLimited(t *testing.T) {
	const limit = 5000
	for _, size := range []int{0, 1, 511, 512, 513, 4096, limit - 1, limit, limit + 1, 3 * limit} {
		want := bytes.Repeat([]byte("v"), size)
		path := filepath.Join(t.TempDir(), "store")
		if err := os.WriteFile(path, want, 0600); err != nil {
			t.Fatal(err)
		}
		regular, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		// A pipe has no size to check first, so only the read itself can stop it.
		reader, writer, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			_, _ = writer.Write(want)
			_ = writer.Close()
		}()
		for name, file := range map[string]*os.File{"file": regular, "pipe": reader} {
			got, err := ReadLimited(file, limit)
			if size > limit {
				if got != nil || !errors.Is(err, ErrTooLarge) {
					t.Errorf("%s of %d bytes: %d bytes, %v", name, size, len(got), err)
				}
			} else if err != nil || !bytes.Equal(got, want) {
				t.Errorf("%s of %d bytes: %d bytes, %v", name, size, len(got), err)
			}
			_ = file.Close()
		}
	}
}

func TestReadLimitedReportsReadErrors(t *testing.T) {
	file, err := os.Open(filepath.Join(t.TempDir()))
	if err != nil {
		t.Skip("directories cannot be opened here")
	}
	defer file.Close()
	if data, err := ReadLimited(file, 10); err == nil || data != nil {
		t.Errorf("reading a directory gave %d bytes, %v", len(data), err)
	}
}
