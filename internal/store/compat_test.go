package store

import (
	"encoding/json"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/avhn/secret/internal/testutil"
)

// These tests read what release v0.6.3 wrote. A failure means that an existing
// installation would lose data on upgrade: fix the reader, never the fixture.

func TestCompatFileStore(t *testing.T) {
	fixtures := testutil.NewCompat(t, "v0.6.3")
	data, err := ReadFile(filepath.Join(fixtures.Root, "secrets", "app.secret"))
	if err != nil {
		t.Fatal(err)
	}
	var want struct {
		Records []struct {
			Key    string
			Labels map[string]string
			Line   int
			Length int
		}
		Warnings []Warning
	}
	if err := json.Unmarshal(fixtures.Read(t, "records.json"), &want); err != nil || len(want.Records) == 0 {
		t.Fatal("expected records", err)
	}
	records, warnings := Parse(data)
	names, nameWarnings := ParseMetadata(data)
	if !reflect.DeepEqual(warnings, want.Warnings) || !reflect.DeepEqual(nameWarnings, want.Warnings) {
		t.Fatalf("warnings: %v", warnings)
	}
	if len(records) != len(want.Records) || len(names) != len(want.Records) {
		t.Fatalf("records: %d and %d, want %d", len(records), len(names), len(want.Records))
	}
	for i, old := range want.Records {
		got := records[i]
		if got.Key != old.Key || !reflect.DeepEqual(got.Labels, old.Labels) || got.Line != old.Line || len(got.Value) != old.Length {
			t.Errorf("record %d: %s %v line %d length %d, want %+v", i, got.Key, got.Labels, got.Line, len(got.Value), old)
		}
		if old.Length != 0 && !strings.Contains(string(got.Value), "synthetic") {
			t.Errorf("record %d: value moved", i)
		}
		if names[i].Key != old.Key || !reflect.DeepEqual(names[i].Labels, old.Labels) || names[i].Line != old.Line {
			t.Errorf("metadata %d: %+v", i, names[i])
		}
	}
}

func TestCompatProviderManifests(t *testing.T) {
	fixtures := testutil.NewCompat(t, "v0.6.3")
	directory := filepath.Join(fixtures.Root, "secrets")
	for _, manifest := range []struct{ reference, file, digit string }{
		{"keychain:compat", "compat.keys", "1"},
		{"pass:compat", "compat.pass-keys", "2"},
		{"wincred:compat", "compat.wincred-keys", "3"},
		{"keychain:interrupted", "interrupted.keys", "4"},
	} {
		path, err := ManifestPath(directory, manifest.reference)
		if err != nil || path != filepath.Join(directory, manifest.file) {
			t.Fatalf("%s: path %s: %v", manifest.reference, path, err)
		}
		backend, _, _ := strings.Cut(manifest.reference, ":")
		records, err := ReadManifest(path, backend)
		want := []ManifestRecord{
			{Key: "PLAIN", Labels: map[string]string{}, Account: strings.Repeat(manifest.digit, 32)},
			{Key: "TOKEN", Labels: map[string]string{"env": "prod", "region": "eu"}, Account: strings.Repeat(manifest.digit, 31) + "a"},
		}
		if err != nil || !reflect.DeepEqual(records, want) {
			t.Errorf("%s: %+v: %v", manifest.reference, records, err)
		}
	}
}

func TestCompatRegisteredManifest(t *testing.T) {
	fixtures := testutil.NewCompat(t, "v0.6.3")
	records, err := ReadManifestV2(filepath.Join(fixtures.Root, "secrets", "vault.onepassword-keys"), "onepassword")
	if err != nil {
		t.Fatal(err)
	}
	uuid := func(c string) string { return strings.Repeat(c, 26) }
	record := func(labels map[string]string, id, item, field string) ManifestV2Record {
		return ManifestV2Record{Key: "OPTOKEN", Labels: labels, ID: strings.Repeat(id, 32), Provider: OnePasswordReference{Reference: "op://" + uuid("a") + "/" + uuid(item) + "/" + field, AccountUUID: uuid("c"), Auth: "service-account"}}
	}
	want := []ManifestV2Record{
		record(map[string]string{}, "d", "b", "password"),
		record(map[string]string{"env": "prod"}, "e", "d", "section/field-1"),
	}
	if !reflect.DeepEqual(records, want) {
		t.Fatalf("%+v", records)
	}
}

func TestCompatRecoveryRecord(t *testing.T) {
	fixtures := testutil.NewCompat(t, "v0.6.3")
	intent, err := ReadRecovery(filepath.Join(fixtures.Root, "secrets", "interrupted.keys"), "keychain")
	want := RecoveryIntent{Version: 1, Backend: "keychain",
		Prepared: []ManifestRecord{{Key: "PLAIN", Labels: map[string]string{}, Account: strings.Repeat("b", 32)}},
		Obsolete: []ManifestRecord{{Key: "TOKEN", Labels: map[string]string{"env": "prod"}, Account: strings.Repeat("c", 32)}},
	}
	if err != nil || !reflect.DeepEqual(intent, want) {
		t.Fatalf("%+v: %v", intent, err)
	}
}
