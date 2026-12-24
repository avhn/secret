package secure

import (
	"errors"
	"io"
	"os"
)

// ErrTooLarge reports input past the caller's limit. The text names no input.
var ErrTooLarge = errors.New("input is larger than the limit")

// ReadLimited reads all of reader, or fails with ErrTooLarge past limit bytes. The
// caller owns the result. Buffers it outgrows are cleared, and so is everything
// read before an error, so an abandoned read leaves no value behind.
func ReadLimited(reader io.Reader, limit int) ([]byte, error) {
	size := 512
	if file, ok := reader.(*os.File); ok {
		if info, err := file.Stat(); err == nil && info.Mode().IsRegular() {
			if info.Size() > int64(limit) {
				return nil, ErrTooLarge
			}
			size = int(info.Size())
		}
	}
	// One spare byte lets the last read report EOF without another buffer.
	data := make([]byte, 0, size+1)
	for {
		n, err := reader.Read(data[len(data):cap(data)])
		data = data[:len(data)+n]
		if len(data) > limit {
			Clear(data)
			return nil, ErrTooLarge
		}
		if err == io.EOF {
			return data, nil
		}
		if err != nil {
			Clear(data)
			return nil, err
		}
		if len(data) == cap(data) {
			grown := make([]byte, len(data), min(2*cap(data), limit+1))
			copy(grown, data)
			Clear(data)
			data = grown
		}
	}
}
