package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/avhn/secret/internal/feature"
	"github.com/avhn/secret/internal/store"
)

// Reports are readable by default and may change between releases. Scripts use
// --format=json, whose fields are stable.

func (c command) text(text string) int {
	if _, err := io.WriteString(c.out, text); err != nil {
		return c.fail("metadata output failed", 1)
	}
	return 0
}

// doctorStoreLimit is the number of references that one report accepts.
const doctorStoreLimit = 128

// doctor inspects stores, keystore programs and recovery records without reading
// a value. It succeeds whenever it can report, whatever it finds.
func (c command) doctor(args []string) int {
	options, names, err := featureOptions("doctor", args)
	if err != nil {
		return c.failure(err)
	}
	if err := checkFormat("doctor", options); err != nil {
		return c.failure(err)
	}
	for _, name := range []string{"--path", "--ripgrep-config"} {
		for _, path := range options[name] {
			if !cleanAbsolute(path) {
				return c.failure(usageError("doctor", name+" must be an absolute path without . or .. parts"))
			}
		}
	}
	cwd, err := os.Getwd()
	if err != nil {
		return c.fail("cannot locate the working directory", 1)
	}
	var refs []string
	var found []feature.DoctorCheck
	for _, name := range names {
		ref, err := c.loc.Resolve(name)
		if errors.Is(err, store.ErrNoHome) {
			return c.failure(err)
		}
		if err == nil {
			ref, err = reportReference(ref)
		}
		if err != nil || !explicitReference(ref) {
			if path := filepath.ToSlash(ref); strings.HasSuffix(path, "/") || strings.HasSuffix(path, "/.") {
				return c.failure(usageError("doctor", "a path that ends in / must be a folder"))
			}
			return c.failure(usageError("doctor", "REF must be a store name, a path, "+referenceForms))
		}
		refs = append(refs, ref)
	}
	if len(names) == 0 {
		if c.loc.NoDefaults {
			return c.failure(store.ErrNoHome)
		}
		refs, found = c.doctorStores(option(options, "--format") != "json")
	}
	report, err := feature.RunDoctor(feature.DoctorOptions{Home: c.loc.Home, Cwd: cwd, SecretsDir: c.dir, Paths: options["--path"], References: refs, RipgrepConfig: option(options, "--ripgrep-config")})
	if err != nil {
		return c.failure(requestError("doctor", err, "doctor needs absolute HOME and SECRETS_DIR, at most 128 REF and 128 --path, and paths without control characters"))
	}
	report.Checks = append(report.Checks, found...)
	if option(options, "--format") == "json" {
		return c.jsonDocument(report)
	}
	return c.text(doctorText(report, c.dir))
}

// reportReference turns a resolved file path into the file:ABS_PATH of reports.
func reportReference(ref string) (string, error) {
	if providerRef(ref) || ageRef(ref) {
		return ref, nil
	}
	return fileReference(strings.TrimPrefix(ref, "file:"))
}

// fileReference is for a path that is known to be one, whatever it looks like: a
// relative file may be named onepassword:team. Outside Windows, ".." after a symbolic
// link leads to the parent of its target, so the links before it are resolved
// instead of cutting "link/.." out of the text. A path that cannot be resolved, or
// that ends like a folder and is none, stays as it is and fails when it is read.
func fileReference(path string) (string, error) {
	parts := strings.Split(filepath.ToSlash(path), "/")
	if last := parts[len(parts)-1]; last == "" || last == "." {
		if info, err := os.Stat(path); err != nil || !info.IsDir() {
			return "file:" + path, nil
		}
	}
	if runtime.GOOS == "windows" || !slices.Contains(parts, "..") {
		path, err := filepath.Abs(path)
		return "file:" + path, err
	}
	if !filepath.IsAbs(path) {
		cwd, err := os.Getwd()
		if err != nil {
			return "", err
		}
		path = cwd + "/" + path
	}
	for strings.HasSuffix(path, "/") || strings.HasSuffix(path, "/.") {
		path = strings.TrimSuffix(strings.TrimSuffix(path, "."), "/")
	}
	parent, name := filepath.Split(path)
	if name == ".." {
		parent, name = path, ""
	}
	if resolved, err := filepath.EvalSymlinks(parent); err == nil {
		path = filepath.Join(resolved, name)
	}
	return "file:" + path, nil
}

// reportReferences prepares the stores of a JSON report. The caller reads the
// returned references, so that a report always names the file that it describes.
func reportReferences(refs []string) ([]string, error) {
	result := make([]string, len(refs))
	for i, ref := range refs {
		reported, err := reportReference(ref)
		if err != nil {
			return nil, feature.ErrMetadataRead
		}
		result[i] = reported
	}
	return result, nil
}

// doctorStores finds the stores that list shows. A manifest that makes list fail
// becomes a check with its path, because list does not say which one it was. Only
// the text report follows a link to SECRETS_DIR; without follow nothing behind one
// is listed or inspected. At most doctorStoreLimit entries are inspected.
func (c command) doctorStores(follow bool) (refs []string, found []feature.DoctorCheck) {
	type candidate struct {
		path string
		open func(path string) (string, error)
	}
	var candidates []candidate
	add := func(paths []string, open func(string) (string, error)) {
		for _, path := range paths {
			candidates = append(candidates, candidate{path, open})
		}
	}
	skipped := func(detail string) {
		found = append(found, feature.DoctorCheck{Kind: "discovery", Target: c.dir, Status: "skipped", Detail: detail})
	}
	loc := c.loc
	if follow || !feature.ThroughLink(c.dir) {
		add(c.keystoreManifests(), c.keystoreManifest)
		add(store.VisiblePaths(c.dir, ".wincred-keys"), c.wincredManifest)
	} else {
		skipped("the directory is reached through a symbolic link, so its stores were not checked")
		loc.Names = func(string) []string { return nil }
	}
	files, _ := loc.DefaultPaths()
	add(files, func(path string) (string, error) {
		if !loc.IsFile(path) {
			return "", nil // list leaves it out too.
		}
		return fileReference(path)
	})
	if len(candidates) > doctorStoreLimit {
		candidates = candidates[:doctorStoreLimit]
		skipped(fmt.Sprintf("only the first %d stores are checked at once", doctorStoreLimit))
	}
	for _, item := range candidates {
		// Whether a shell can quote the name matters only for a suggested command.
		if visible(item.path) != item.path {
			skipped("a store whose name has control or formatting characters was not checked")
			continue
		}
		ref, err := item.open(item.path)
		if err != nil {
			found = append(found, feature.DoctorCheck{Kind: "manifest", Target: item.path, Status: "invalid", Detail: err.Error()})
			continue
		}
		if ref != "" {
			refs = append(refs, ref)
		}
	}
	return refs, found
}

// doctorNotes explains the store checks that need more than "ok". An empty status
// leaves the check out, because another line already covers it.
func doctorNotes(check feature.DoctorCheck, secretsDir string) (status, note string) {
	switch check.Kind + " " + check.Status {
	case "mode private", "mode trusted_parent":
		return "ok", ""
	case "mode insecure":
		if runtime.GOOS == "windows" {
			return "fix", "Other accounts may read or change it; restrict it to your account."
		}
		if path, exact := quotePath(check.Target); exact {
			return "fix", "Other users can reach it. Run: chmod go-rwx " + path
		}
		return "fix", "Other users can reach it; remove the permissions of group and others."
	case "mode unsafe":
		return "fix", "Not a regular file or folder."
	case "alias missing":
		if check.Target == secretsDir {
			return "note", "Not created yet. secret stash creates it with the first key."
		}
		return "fix", "Not found."
	case "alias alias":
		return doctorLink(check.Target, secretsDir)
	case "alias inaccessible":
		return "fix", "Cannot be inspected; check the permissions of its folders."
	case "manifest invalid":
		return "fix", "Stops secret list: " + check.Detail + "."
	case "discovery skipped":
		return "note", "Skipped: " + check.Detail + "."
	case "recovery manual_verification":
		return "fix", "An interrupted change left the entries below to verify by hand."
	case "recovery unsafe", "recovery invalid":
		return "fix", "Its recovery record cannot be read; verify the keystore by hand."
	case "config_certification certified":
		return "ok", ""
	case "config_certification partial":
		return "fix", "Does not exclude every kind of secret file."
	case "config_certification unsafe":
		return "fix", "Cannot be relied on to exclude secret files."
	}
	return "", ""
}

// doctorLink follows a symbolic link, which the JSON report never does, so that a
// linked store or home directory still gets an answer.
func doctorLink(path, secretsDir string) (status, note string) {
	target, err := filepath.EvalSymlinks(path)
	if os.IsNotExist(err) {
		return doctorNotes(feature.DoctorCheck{Kind: "alias", Target: path, Status: "missing"}, secretsDir)
	}
	info, err := os.Stat(target)
	if err != nil || runtime.GOOS == "windows" {
		return "note", "Reached through a symbolic link, so its permissions were not checked."
	}
	switch {
	case !info.IsDir() && !info.Mode().IsRegular():
		return "fix", "Not a regular file or folder."
	case info.Mode().Perm()&0077 != 0:
		return doctorNotes(feature.DoctorCheck{Kind: "mode", Target: target, Status: "insecure"}, secretsDir)
	}
	return "ok", "Linked to " + visible(target)
}

// doctorText is the report for a person: each store with its problem and what to
// do about it, then the keystores of this machine.
func doctorText(report feature.DoctorReport, secretsDir string) string {
	sections := map[string]*strings.Builder{"stores": {}, "keystores": {}, "ripgrep": {}}
	problems := 0
	seen := make(map[string]bool)
	for _, check := range report.Checks {
		if id := check.Kind + " " + check.Target + " " + check.Detail; seen[id] {
			continue
		} else {
			seen[id] = true
		}
		if check.Kind == "backend" && !strings.Contains(check.Target, ":") {
			switch check.Status {
			case "present", "unverified":
				fmt.Fprintf(sections["keystores"], "  %-11s available, not tested\n", check.Target)
			case "unavailable":
				fmt.Fprintf(sections["keystores"], "  %-11s not installed\n", check.Target)
			}
			continue
		}
		status, note := doctorNotes(check, secretsDir)
		if status == "" {
			continue
		}
		if status == "fix" {
			problems++
		}
		section := sections["stores"]
		if check.Kind == "config_certification" {
			section = sections["ripgrep"]
		}
		fmt.Fprintf(section, "  %-5s %s\n", status, visible(check.Target))
		if note != "" {
			fmt.Fprintf(section, "        %s\n", note)
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Stores\n%s\nKeystores\n%s", sections["stores"], sections["keystores"])
	if sections["ripgrep"].Len() != 0 {
		fmt.Fprintf(&b, "\nRipgrep config\n%s", sections["ripgrep"])
	}
	if len(report.Candidates) != 0 {
		b.WriteString("\nVerify by hand\n")
		for _, item := range report.Candidates {
			fmt.Fprintf(&b, "  %s  %s, account %s (%s)\n", item.Reference, keyWithLabels(item.Key, item.Labels), item.Account, item.Phase)
		}
		b.WriteString("  Compare each account with the keystore before you remove anything.\n")
	}
	switch problems {
	case 0:
		b.WriteString("\nNo problems found.")
	case 1:
		b.WriteString("\n1 problem found.")
	default:
		fmt.Fprintf(&b, "\n%d problems found.", problems)
	}
	b.WriteString(" No value was read, and agent hooks are not checked here.\n")
	return b.String()
}

func keyWithLabels(key string, labels map[string]string) string {
	if text := store.CanonicalLabels(labels); text != "" {
		return key + " [" + text + "]"
	}
	return key
}

// table aligns tab-separated lines.
func table(lines string) string {
	var b strings.Builder
	writer := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
	_, _ = io.WriteString(writer, lines)
	_ = writer.Flush()
	return b.String()
}

// diffText says for each key which side has it, and under which labels.
func diffText(document feature.MetadataDiff) string {
	side := func(scope feature.MetadataScope) string {
		return keyWithLabels(visible(scope.Reference), scope.Selectors)
	}
	var lines strings.Builder
	for _, record := range document.Records {
		state := "neither"
		switch {
		case record.Left.Present && record.Right.Present:
			state = "both"
		case record.Left.Present:
			state = "left only"
		case record.Right.Present:
			state = "right only"
		}
		var matched []string
		if text := store.CanonicalLabels(record.Left.Labels); record.Left.Present && text != "" {
			matched = append(matched, "left ["+text+"]")
		}
		if text := store.CanonicalLabels(record.Right.Labels); record.Right.Present && text != "" {
			matched = append(matched, "right ["+text+"]")
		}
		fmt.Fprintf(&lines, "%s\t%s", record.Key, state)
		if len(matched) != 0 {
			fmt.Fprintf(&lines, "\t%s", strings.Join(matched, ", "))
		}
		lines.WriteByte('\n')
	}
	return fmt.Sprintf("left   %s\nright  %s\n\n%s", side(document.Left), side(document.Right), table(lines.String()))
}

// auditText prints one event per line, oldest first.
func auditText(document feature.AuditRecords) string {
	if len(document.Events) == 0 {
		return "No matching events.\n"
	}
	var lines strings.Builder
	lines.WriteString("TIME\tACTION\tOUTCOME\tSTORE\tKEYS\n")
	for _, event := range document.Events {
		target := event.Target
		if event.Source != "" {
			target = event.Source + " to " + target
		}
		fmt.Fprintf(&lines, "%s\t%s\t%s\t%s\t%s\n", event.Time.UTC().Format(time.RFC3339), event.Action, event.Outcome, target, keyWithLabels(strings.Join(event.Keys, ", "), event.Labels))
	}
	return table(lines.String())
}
