package testutil

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"
)

var codeSpan = regexp.MustCompile("`([^`]+)`")

// StabilitySection returns the text under "## HEADING" of docs/stability.md, for
// tests in a package below internal. The page is the promise, so tests read it
// instead of repeating it.
func StabilitySection(t testing.TB, heading string) string {
	t.Helper()
	page, err := os.ReadFile(filepath.Join("..", "..", "docs", "stability.md"))
	if err != nil {
		t.Fatal(err)
	}
	text := strings.ReplaceAll(string(page), "\r\n", "\n")
	_, section, found := strings.Cut(text, "\n## "+heading+"\n")
	if !found {
		t.Fatalf("docs/stability.md has no section %q", heading)
	}
	section, _, _ = strings.Cut(section, "\n## ")
	return section
}

// StabilityTable maps each name in the first column of the section's table to the
// names in the second. "none" gives an empty list.
func StabilityTable(t testing.TB, heading string) map[string][]string {
	t.Helper()
	table := map[string][]string{}
	for _, line := range strings.Split(StabilitySection(t, heading), "\n") {
		cells := strings.Split(line, "|")
		if len(cells) != 4 || !strings.Contains(cells[1], "`") {
			continue
		}
		values := []string{}
		for _, match := range codeSpan.FindAllStringSubmatch(cells[2], -1) {
			values = append(values, match[1])
		}
		if (strings.TrimSpace(cells[2]) == "none") != (len(values) == 0) {
			t.Fatalf("docs/stability.md: neither names nor none in %q", line)
		}
		for _, match := range codeSpan.FindAllStringSubmatch(cells[1], -1) {
			if _, repeated := table[match[1]]; repeated {
				t.Fatalf("docs/stability.md lists %s twice", match[1])
			}
			table[match[1]] = values
		}
	}
	if len(table) == 0 {
		t.Fatalf("docs/stability.md has no table in section %q", heading)
	}
	return table
}

// StabilityExamples returns the decoded JSON blocks of a section in order.
func StabilityExamples(t testing.TB, heading string) []any {
	t.Helper()
	var examples []any
	blocks := strings.Split(StabilitySection(t, heading), "```")
	for i := 1; i < len(blocks); i += 2 {
		examples = append(examples, DecodeJSON(t, []byte(strings.TrimPrefix(blocks[i], "json\n"))))
	}
	return examples
}

// SameJSONShape reports every difference between a documented example and the JSON
// form of a Go type: missing or extra fields and other kinds of values. Lists in
// the example need one element.
func SameJSONShape(example any, kind reflect.Type) []string {
	return jsonShape("", example, kind)
}

func jsonShape(path string, example any, kind reflect.Type) []string {
	wrong := func(want string) []string {
		return []string{fmt.Sprintf("%s: the program has %s, the example %T", path, want, example)}
	}
	if kind == reflect.TypeFor[time.Time]() {
		text, _ := example.(string)
		if _, err := time.Parse(time.RFC3339, text); err != nil {
			return wrong("a time")
		}
		return nil
	}
	switch kind.Kind() {
	case reflect.Struct:
		object, ok := example.(map[string]any)
		if !ok {
			return wrong("an object")
		}
		var problems []string
		known := map[string]bool{}
		for _, field := range reflect.VisibleFields(kind) {
			name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
			if name == "" || name == "-" {
				continue
			}
			known[name] = true
			if value, present := object[name]; present {
				problems = append(problems, jsonShape(path+"."+name, value, field.Type)...)
			} else {
				problems = append(problems, path+"."+name+": not documented")
			}
		}
		for name := range object {
			if !known[name] {
				problems = append(problems, path+"."+name+": the program does not have it")
			}
		}
		return problems
	case reflect.Slice:
		list, ok := example.([]any)
		if !ok || len(list) == 0 {
			return wrong("a list")
		}
		return jsonShape(path+"[]", list[0], kind.Elem())
	case reflect.Map:
		object, ok := example.(map[string]any)
		if !ok {
			return wrong("an object")
		}
		var problems []string
		for name, value := range object {
			problems = append(problems, jsonShape(path+"."+name, value, kind.Elem())...)
		}
		return problems
	case reflect.String:
		if _, ok := example.(string); !ok {
			return wrong("a string")
		}
	case reflect.Bool:
		if _, ok := example.(bool); !ok {
			return wrong("a boolean")
		}
	case reflect.Int:
		if _, ok := example.(json.Number); !ok {
			return wrong("a number")
		}
	default:
		return wrong(kind.String())
	}
	return nil
}

// OptionalJSON names the fields below kind that JSON leaves out when they are empty.
func OptionalJSON(kind reflect.Type) []string {
	switch kind.Kind() {
	case reflect.Pointer, reflect.Slice, reflect.Map:
		return OptionalJSON(kind.Elem())
	case reflect.Struct:
		var names []string
		for _, field := range reflect.VisibleFields(kind) {
			name, options, _ := strings.Cut(field.Tag.Get("json"), ",")
			if name == "" || name == "-" {
				continue
			}
			if strings.Contains(options, "omit") {
				names = append(names, name)
			}
			names = append(names, OptionalJSON(field.Type)...)
		}
		return names
	}
	return nil
}
