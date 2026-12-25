//go:build !windows

package secure

import (
	"errors"
	"os"
	"strings"
)

// UserHome returns HOME. Without it the default stores would be created in the
// working directory, so an unset HOME is an error, as on Windows.
func UserHome() (string, error) {
	home := os.Getenv("HOME")
	if home == "" {
		return "", errors.New("HOME is not set")
	}
	return home, nil
}

// ValidateStorePath leaves Unix filenames and byte behavior unchanged.
func ValidateStorePath(string) error { return nil }

// ExplicitStorePath preserves Bash-compatible slash-based path recognition.
func ExplicitStorePath(name string) bool { return strings.Contains(name, "/") }
