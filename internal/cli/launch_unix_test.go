//go:build !windows

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/avhn/secret/internal/testutil"
	"github.com/avhn/secret/internal/transport"
	"golang.org/x/sys/unix"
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

func TestChildPathSkipsPipes(t *testing.T) {
	dir := testutil.TempDir(t)
	first, second := filepath.Join(dir, "first"), filepath.Join(dir, "second")
	for _, path := range []string{first, second} {
		if err := testutil.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"tool", "alone"} {
		if err := unix.Mkfifo(filepath.Join(first, name), 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := testutil.WriteFile(filepath.Join(dir, "program"), []byte("#!/bin/sh\n"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../program", filepath.Join(second, "tool")); err != nil {
		t.Fatal(err)
	}
	env := []string{"PATH=" + first + ":" + second}
	if got, err := childPath("tool", env); err != nil || got != second+"/tool" {
		t.Errorf("tool: %q, %v", got, err)
	}
	if got, err := childPath("alone", env); err != transport.ErrCommandNotFound {
		t.Errorf("alone: %q, %v", got, err)
	}
}

func TestChildPath(t *testing.T) {
	dir, err := filepath.EvalSymlinks(testutil.TempDir(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"bin", "deep", "deep/bin", "folder", "folder/tool", "work", "ambient"} {
		if err := testutil.Mkdir(filepath.Join(dir, name), 0700); err != nil {
			t.Fatal(err)
		}
	}
	for name, code := range map[string]string{"tool": "3", "bin/tool": "4", "deep/tool": "5", "ambient/tool": "9"} {
		if err := testutil.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\nexit "+code+"\n"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	locked := filepath.Join(dir, "work", "tool")
	if err := testutil.WriteFile(locked, []byte("#!/bin/sh\nexit 8\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("deep/bin", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	t.Setenv("PATH", filepath.Join(dir, "ambient"))
	ref := filepath.Join(dir, "path.store")
	for _, tc := range []struct {
		path   string
		mode   os.FileMode // of work/tool
		status int
	}{
		{"bin/..", 0600, 3},
		{"link/..", 0600, 5}, // the directory above deep/bin
		{"bin", 0600, 4},
		{".", 0600, 3},
		{"", 0600, 3},
		{"folder:", 0600, 3},
		{":bin", 0600, 3},
		{"folder::bin", 0600, 3},
		{"work:" + filepath.Join(dir, "bin"), 0600, 4},
		{"work:bin", 0010, 4}, // for the group, not for the owner
		{"work", 0010, 126},
		{"folder", 0600, 127},
	} {
		if tc.mode == 0010 && os.Geteuid() == 0 {
			continue
		}
		if err := os.Chmod(locked, tc.mode); err != nil {
			t.Fatal(err)
		}
		path, err := childPath("tool", []string{"PATH=" + tc.path})
		if (err != nil) != (tc.status > 100) || err == nil && !filepath.IsAbs(path) {
			t.Errorf("PATH=%s: resolved to %q, %v", tc.path, path, err)
		}
		if tc.path == "" {
			continue // A store holds no empty value.
		}
		// The store sets the PATH of the command, not the one of this process.
		if err := testutil.WriteFile(ref, []byte("PATH="+tc.path+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		if status, _, diagnostic := runCLI("run", "-f", ref, "--", "tool"); status != tc.status {
			t.Errorf("PATH=%s: status %d, want %d, stderr %q", tc.path, status, tc.status, diagnostic)
		}
	}
	// The command still sees the name that was typed.
	if err := testutil.WriteFile(ref, []byte("PATH=/bin\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if status, out, _ := runCLI("run", "-f", ref, "--", "sh", "-c", "echo $0"); status != 0 || out != "sh\n" {
		t.Errorf("argv[0]: status %d stdout %q", status, out)
	}
}
