//go:build !windows

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/avhn/secret/internal/testutil"
)

func TestLaunchStatus(t *testing.T) {
	dir, ref := featureFixture(t)
	tools := filepath.Join(testutil.TempDir(t), "tools")
	for _, path := range []string{tools, filepath.Join(tools, "folder")} {
		if err := testutil.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	for name, file := range map[string]struct {
		content string
		mode    os.FileMode
	}{
		"plain":       {"#!/bin/sh\nexit 0\n", 0600},
		"format":      {"synthetic, not a program\n", 0700},
		"interpreter": {"#!/synthetic/missing-interpreter\n", 0700},
		"works":       {"#!/bin/sh\nexit \"$1\"\n", 0700},
		"template":    {"{{TOKEN}}", 0600},
	} {
		if err := testutil.WriteFile(filepath.Join(tools, name), []byte(file.content), file.mode); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("absent", filepath.Join(tools, "dangling")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", tools)
	const missing, unusable = "command not found", "command is not executable"
	for _, tc := range []struct {
		name   string
		child  []string
		status int
		want   string
	}{
		{"missing name", []string{pastedValue}, 127, missing},
		{"missing path", []string{"/synthetic/" + pastedValue}, 127, missing},
		{"path below a file", []string{filepath.Join(tools, "plain", pastedValue)}, 127, missing},
		{"dangling link", []string{filepath.Join(tools, "dangling")}, 127, missing},
		{"overlong name", []string{"/" + strings.Repeat("x", 5000)}, 127, missing},
		{"empty name", []string{""}, 127, missing},
		{"directory in PATH", []string{"folder"}, 127, missing},
		{"directory", []string{tools}, 126, unusable},
		{"no permission in PATH", []string{"plain"}, 126, unusable},
		{"no permission", []string{filepath.Join(tools, "plain")}, 126, unusable},
		{"bad format", []string{"format"}, 126, unusable},
		{"missing interpreter", []string{"interpreter"}, 126, unusable},
		{"oversized arguments", []string{"works", strings.Repeat("x", 8<<20)}, 1, "child launch failed"},
	} {
		for _, mode := range []string{"run", "exec", "run --template-file " + filepath.Join(tools, "template")} {
			args := append(strings.Fields(mode), "-f", ref, "--")
			status, out, diagnostic := runCLI(append(args, tc.child...)...)
			if status != tc.status || out != "" || diagnostic != "secret: "+tc.want+"\n" {
				t.Errorf("%s, %s: status %d stderr %.200q, want %d %q", tc.name, mode, status, diagnostic, tc.status, tc.want)
			}
		}
	}
	entries, err := os.ReadDir(filepath.Join(filepath.Dir(dir), ".secrets", ".rendered"))
	if err != nil || len(entries) != 0 {
		t.Errorf("a failed start left a rendered template: %v", err)
	}
	// The same statuses from a child that did run pass through without a message.
	for code, want := range map[string]int{"126": 126, "127": 127} {
		if status, _, diagnostic := runCLI("run", "-f", ref, "--", "works", code); status != want || diagnostic != "" {
			t.Errorf("child status %s became %d, stderr %q", code, status, diagnostic)
		}
	}
}
