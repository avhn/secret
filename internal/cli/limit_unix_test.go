//go:build !windows

package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/avhn/secret/internal/store"
	"github.com/avhn/secret/internal/testutil"
)

// An oversized store or piped value is named as such; other read errors stay generic.
func TestSizeLimitsAreExplained(t *testing.T) {
	home := testutil.TempDir(t)
	dir := filepath.Join(home, "stores")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("SECRETS_DIR", dir)
	t.Setenv("SECRETS_ENV", filepath.Join(home, "missing"))
	path := filepath.Join(dir, "large.secret")
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(path, store.MaxStoreBytes+1); err != nil {
		t.Fatal(err)
	}
	null, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer null.Close()
	for _, args := range [][]string{{"show", "large"}, {"show", "--format=json", "large"}, {"diff", "large", "large"}, {"run", "-f", "large", "--", "true"}} {
		var out, errOut bytes.Buffer
		if status := Main(args, null, &out, &errOut); status != 1 || errOut.String() != "secret: store is larger than 16 MiB\n" {
			t.Errorf("%q: status %d, %q", args, status, errOut.String())
		}
	}
	// A manifest is found by its name and read before its first line is checked.
	manifest := filepath.Join(dir, "large.keys")
	if err := os.Rename(path, manifest); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"list"}, {"show"}} {
		var out, errOut bytes.Buffer
		if status := Main(args, null, &out, &errOut); status != 1 || errOut.String() != "secret: store is larger than 16 MiB; secret doctor shows which file\n" {
			t.Errorf("manifest, %q: status %d, %q", args, status, errOut.String())
		}
	}
	if err := os.Remove(manifest); err != nil {
		t.Fatal(err)
	}
	piped := filepath.Join(home, "input")
	if err := os.WriteFile(piped, bytes.Repeat([]byte("v"), store.MaxStoreBytes+1), 0600); err != nil {
		t.Fatal(err)
	}
	input, err := os.Open(piped)
	if err != nil {
		t.Fatal(err)
	}
	defer input.Close()
	var out, errOut bytes.Buffer
	if status := Main([]string{"stash", "new", "KEY"}, input, &out, &errOut); status != 1 || errOut.String() != "secret: input is larger than 16 MiB\n" {
		t.Errorf("stash: status %d, %q", status, errOut.String())
	}
	if _, err := os.Stat(filepath.Join(dir, "new.secret")); !os.IsNotExist(err) {
		t.Errorf("a refused value created a store: %v", err)
	}
}
