package testutil

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// Compat is a private, disposable copy of the files that an earlier release wrote.
// In fixtures @ROOT@ stands for the copy and @GOOS@ for the platform.
type Compat struct {
	Root, source string
}

var compatPath = regexp.MustCompile(`@ROOT@[A-Za-z0-9_./-]*`)

// NewCompat copies testdata/compat/RELEASE, relative to a package below internal.
// Stores and audit files get the private modes that the readers require.
func NewCompat(t testing.TB, release string) Compat {
	t.Helper()
	// Audit and age reject ancestor aliases, including the /var alias on macOS.
	root, err := filepath.EvalSymlinks(TempDir(t))
	if err != nil {
		t.Fatal(err)
	}
	fixtures := Compat{Root: root, source: filepath.Join("..", "..", "testdata", "compat", release)}
	for _, directory := range []string{"secrets", "audit"} {
		if err := Mkdir(filepath.Join(root, directory), 0700); err != nil {
			t.Fatal(err)
		}
		entries, err := os.ReadDir(filepath.Join(fixtures.source, directory))
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			name := filepath.Join(directory, entry.Name())
			data := fixtures.Read(t, name)
			if directory == "audit" {
				data = []byte(fixtures.expandJSONText(string(data)))
			}
			if err := WriteFile(filepath.Join(root, name), data, 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := WriteFile(filepath.Join(root, "ripgreprc"), fixtures.Read(t, "ripgreprc"), 0600); err != nil {
		t.Fatal(err)
	}
	return fixtures
}

// Read returns a fixture as committed.
func (c Compat) Read(t testing.TB, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(c.source, name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// Expand replaces the placeholders in a plain string or in a line of JSON.
func (c Compat) Expand(text string) string {
	if strings.HasPrefix(text, "{") {
		return c.expandJSONText(text)
	}
	text = strings.ReplaceAll(text, "@GOOS@", runtime.GOOS)
	return compatPath.ReplaceAllStringFunc(text, c.path)
}

func (c Compat) path(placeholder string) string {
	return c.Root + filepath.FromSlash(strings.TrimPrefix(placeholder, "@ROOT@"))
}

func (c Compat) expandJSONText(text string) string {
	return compatPath.ReplaceAllStringFunc(text, func(placeholder string) string {
		quoted, _ := json.Marshal(c.path(placeholder))
		return string(quoted[1 : len(quoted)-1])
	})
}

// JSON decodes a JSON fixture and expands the placeholders in its strings.
func (c Compat) JSON(t testing.TB, name string) any {
	t.Helper()
	return c.expand(DecodeJSON(t, c.Read(t, name)))
}

func (c Compat) expand(value any) any {
	switch value := value.(type) {
	case string:
		return c.Expand(value)
	case []any:
		for i := range value {
			value[i] = c.expand(value[i])
		}
	case map[string]any:
		for key := range value {
			value[key] = c.expand(value[key])
		}
	}
	return value
}

// DecodeJSON decodes one document and keeps numbers as written.
func DecodeJSON(t testing.TB, data []byte) any {
	t.Helper()
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	return value
}

// JSONKeeps reports every field of an old document that the current one lost or
// changed. Added object fields are allowed, except in labels and selectors, where one
// more entry is wrong data. Arrays keep their length and order.
//
// A "reference" may gain a file: prefix: after v0.6.3 the CLI reports file stores
// in list, show and diff as file:ABS_PATH instead of the bare path.
func JSONKeeps(t testing.TB, at string, old, current any) {
	t.Helper()
	switch old := old.(type) {
	case map[string]any:
		object, ok := current.(map[string]any)
		if !ok {
			t.Errorf("%s: no longer an object", at)
			return
		}
		// In a tool schema, selectors is the description of an argument.
		exact := (strings.HasSuffix(at, ".labels") || strings.HasSuffix(at, "selectors")) && !strings.Contains(at, ".properties.")
		if exact && len(object) != len(old) {
			t.Errorf("%s: %v is now %v", at, old, object)
		}
		for key, value := range old {
			next, ok := object[key]
			if !ok {
				t.Errorf("%s.%s: field is gone", at, key)
				continue
			}
			if path, isText := value.(string); key == "reference" && isText && filepath.IsAbs(path) && next == "file:"+path {
				continue
			}
			JSONKeeps(t, at+"."+key, value, next)
		}
	case []any:
		list, ok := current.([]any)
		if !ok || len(list) != len(old) {
			t.Errorf("%s: array of %d is now %v", at, len(old), current)
			return
		}
		for i := range old {
			JSONKeeps(t, at+"["+strconv.Itoa(i)+"]", old[i], list[i])
		}
	default:
		if old != current {
			t.Errorf("%s: %#v is now %#v", at, old, current)
		}
	}
}
