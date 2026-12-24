//go:build !linux && !darwin

package cli

// silenceEcho does nothing here: term.ReadPassword alone turns echo off, so input typed before it
// starts may be echoed.
func silenceEcho(int) (func() error, error) {
	return func() error { return nil }, nil
}
