package secure

import (
	"bytes"
	"errors"
	"io"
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

// recordingReader keeps every buffer it filled, as an abandoned one would stay in
// memory.
type recordingReader struct {
	left    int
	end     error
	buffers [][]byte
}

func (r *recordingReader) Read(p []byte) (int, error) {
	if r.left == 0 {
		return 0, r.end
	}
	n := min(len(p), r.left)
	r.left -= n
	copy(p, bytes.Repeat([]byte("v"), n))
	r.buffers = append(r.buffers, p[:n])
	return n, nil
}

func TestReadLimitedClearsItsBuffers(t *testing.T) {
	failure := errors.New("synthetic")
	for _, tt := range []struct {
		name string
		size int
		end  error
		want error
	}{
		{"whole input", 5000, io.EOF, nil},
		{"past the limit", 9001, io.EOF, ErrTooLarge},
		{"read error", 5000, failure, failure},
	} {
		reader := &recordingReader{left: tt.size, end: tt.end}
		got, err := ReadLimited(reader, 9000)
		if err != tt.want || tt.want == nil && len(got) != tt.size || len(reader.buffers) < 3 {
			t.Fatalf("%s: %d bytes in %d reads, %v", tt.name, len(got), len(reader.buffers), err)
		}
		Clear(got) // The caller's part; everything else is already clear.
		for i, buffer := range reader.buffers {
			if len(bytes.Trim(buffer, "\x00")) != 0 {
				t.Errorf("%s: buffer %d keeps the input", tt.name, i)
			}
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
