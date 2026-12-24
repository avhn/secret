package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/avhn/secret/internal/backend"
	"github.com/avhn/secret/internal/feature"
	"github.com/avhn/secret/internal/secure"
	"github.com/avhn/secret/internal/store"
)

// featureOptions accepts only the grammar on the command's help page. Errors name
// known options only, never other argument text. The legacy compatibility commands
// do not use it.
func featureOptions(sub string, args []string) (map[string][]string, []string, error) {
	page := findCommand(sub)
	options := make(map[string][]string)
	var positional []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			positional = append(positional, args[i+1:]...)
			break
		}
		if !strings.HasPrefix(arg, "-") {
			positional = append(positional, arg)
			continue
		}
		name, value, equal := strings.Cut(arg, "=")
		option := page.option(name)
		if option == nil {
			if knownOption(name) {
				return nil, nil, usageError(sub, sub+" does not support "+name)
			}
			return nil, nil, usageError(sub, "unsupported option for "+sub)
		}
		if len(options[name]) != 0 && option.kind != "*" {
			return nil, nil, usageError(sub, name+" may be given only once")
		}
		if option.kind == "?" {
			if equal {
				return nil, nil, usageError(sub, name+" takes no value")
			}
			value = "true"
		} else if !equal {
			if i+1 == len(args) {
				return nil, nil, usageError(sub, name+" needs a value")
			}
			i++
			value = args[i]
		}
		if value == "" {
			return nil, nil, usageError(sub, name+" needs a value")
		}
		options[name] = append(options[name], value)
	}
	return options, positional, nil
}

func option(options map[string][]string, name string) string {
	if len(options[name]) == 0 {
		return ""
	}
	return options[name][0]
}

// checkFormat accepts an absent --format or json.
func checkFormat(sub string, options map[string][]string) error {
	if format := option(options, "--format"); format != "" && format != "json" {
		return usageError(sub, "--format must be json")
	}
	return nil
}

// requestError replaces the generic request refusal of the feature layer, which
// has no option names, and keeps every other fixed error.
func requestError(sub string, err error, message string) error {
	if errors.Is(err, secure.ErrInvalidRequest) {
		return usageError(sub, message)
	}
	return err
}

// refusedRequest covers refusals that only the feature layer can detect.
func refusedRequest(sub string) string {
	if sub == "import" {
		return "import was refused; check the lines and values of the source, the references, key names, labels and limits, and that SECRETS_DIR is absolute"
	}
	return sub + " was refused; check the references, key names, labels and limits, and that SECRETS_DIR is absolute"
}

func cleanAbsolute(path string) bool { return filepath.IsAbs(path) && filepath.Clean(path) == path }

// explicitReference reports whether a reference is in one of referenceForms.
func explicitReference(reference string) bool {
	if path, ok := strings.CutPrefix(reference, "file:"); ok {
		return cleanAbsolute(path)
	}
	if !providerRef(reference) && !ageRef(reference) {
		return false
	}
	_, err := (store.Locator{}).Resolve(reference)
	return err == nil
}

func featureSelectors(sub string, options map[string][]string) (store.Selectors, error) {
	selectors := store.Selectors{}
	for _, name := range []string{"--env", "--label"} {
		for _, value := range options[name] {
			if err := selectors.AddSelector(name, value); err != nil {
				return nil, usageError(sub, name+" is not a valid label, or conflicts with another selector")
			}
		}
	}
	return selectors, nil
}

func (c command) jsonDocument(document any) int {
	if json.NewEncoder(c.out).Encode(document) != nil {
		return c.fail("metadata output failed", 1)
	}
	return 0
}

func (c command) featureCommand(sub string, args []string) (int, bool) {
	switch sub {
	case "register":
		return c.register(args), true
	case "import", "export", "rename", "rotate", "delete":
		return c.operate(sub, args), true
	case "diff":
		return c.diff(args), true
	case "doctor":
		return c.doctor(args), true
	case "completion":
		return c.completion(args), true
	case "audit":
		return c.audit(args), true
	case "mcp":
		return c.mcp(args), true
	case "list", "show":
		// Only opt into the new parser when format is explicitly requested. The
		// original text path, ordering, warnings and byte lengths stay unchanged.
		for _, arg := range args {
			if arg == "--format" || strings.HasPrefix(arg, "--format=") {
				return c.inventory(sub, args), true
			}
		}
	}
	return 0, false
}

func (c command) metadataReferences(names []string, discover bool) ([]string, error) {
	if len(names) == 0 && discover {
		return c.defaults()
	}
	refs := make([]string, 0, len(names))
	for _, name := range names {
		ref, err := c.loc.Resolve(name)
		if err != nil {
			return nil, feature.ErrMetadata
		}
		refs = append(refs, ref)
	}
	return refs, nil
}

func (c command) inventory(sub string, args []string) int {
	options, names, err := featureOptions(sub, args)
	if err != nil {
		return c.failure(err)
	}
	if err := checkFormat(sub, options); err != nil {
		return c.failure(err)
	}
	if sub == "list" && len(names) != 0 {
		return c.failure(usageError(sub, "list takes options only"))
	}
	sel, err := featureSelectors(sub, options)
	if err != nil {
		return c.failure(err)
	}
	refs, err := c.metadataReferences(names, true)
	if err != nil {
		return c.failure(err)
	}
	document, err := feature.LoadInventory(refs, c.dir, sel)
	if err != nil {
		return c.failure(err)
	}
	return c.jsonDocument(document)
}

func (c command) diff(args []string) int {
	options, names, err := featureOptions("diff", args)
	if err != nil {
		return c.failure(err)
	}
	if err := checkFormat("diff", options); err != nil {
		return c.failure(err)
	}
	if len(names) < 1 || len(names) > 2 {
		return c.failure(usageError("diff", "diff needs one or two REF arguments"))
	}
	left, right := store.Selectors{}, store.Selectors{}
	if envs := options["--env"]; len(envs) != 0 {
		if len(envs) != 2 {
			return c.failure(usageError("diff", "--env must be given twice, for the left and the right side"))
		}
		if left.AddSelector("--env", envs[0]) != nil || right.AddSelector("--env", envs[1]) != nil {
			return c.failure(usageError("diff", "--env is not a valid label value"))
		}
	}
	for _, side := range []struct {
		name      string
		selectors store.Selectors
	}{{"--left-label", left}, {"--right-label", right}} {
		for _, label := range options[side.name] {
			if side.selectors.AddSelector("--label", label) != nil {
				return c.failure(usageError("diff", side.name+" is not a valid label, or conflicts with another selector"))
			}
		}
	}
	refs, err := c.metadataReferences(names, false)
	if err != nil {
		return c.failure(err)
	}
	l, err := feature.ReadMetadata(refs[0], c.dir)
	if err != nil {
		return c.failure(err)
	}
	r := l
	if len(refs) == 2 {
		r, err = feature.ReadMetadata(refs[1], c.dir)
		if err != nil {
			return c.failure(err)
		}
	}
	document, err := feature.DiffMetadata(l, r, left, right)
	if err != nil {
		return c.failure(err)
	}
	if option(options, "--format") == "json" {
		return c.jsonDocument(document)
	}
	for _, record := range document.Records {
		if _, err := fmt.Fprintf(c.out, "%s left=%t [%s] right=%t [%s]\n", record.Key, record.Left.Present, store.CanonicalLabels(record.Left.Labels), record.Right.Present, store.CanonicalLabels(record.Right.Labels)); err != nil {
			return c.fail("metadata output failed", 1)
		}
	}
	return 0
}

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
	refs := make([]string, 0, len(names))
	for _, name := range names {
		ref, err := c.loc.Resolve(name)
		if err == nil && !providerRef(ref) && !ageRef(ref) && !strings.HasPrefix(ref, "file:") {
			// Names and plain paths resolve as in show; the report needs file:ABS_PATH.
			ref, err = filepath.Abs(ref)
			ref = "file:" + ref
		}
		if err != nil || !explicitReference(ref) {
			return c.failure(usageError("doctor", "REF must be a store name, a path, "+referenceForms))
		}
		refs = append(refs, ref)
	}
	report, err := feature.RunDoctor(feature.DoctorOptions{Home: c.loc.Home, Cwd: cwd, SecretsDir: c.dir, Paths: options["--path"], References: refs, RipgrepConfig: option(options, "--ripgrep-config")})
	if err != nil {
		return c.failure(requestError("doctor", err, "doctor needs absolute HOME and SECRETS_DIR, at most 128 REF and 128 --path, and paths without control characters"))
	}
	return c.jsonDocument(report)
}

func (c command) completion(args []string) int {
	options, rest, err := featureOptions("completion", args)
	if err != nil {
		return c.failure(err)
	}
	if len(rest) != 0 {
		return c.failure(usageError("completion", "completion takes options only"))
	}
	if name := option(options, "--command"); name != "" && findCommand(name) == nil {
		return c.failure(usageError("completion", "--command is not a secret command"))
	}
	switch option(options, "--flag") {
	case "", "reference", "--from", "--to", "--into", "--key", "--optional-key", "--label":
	default:
		return c.failure(usageError("completion", "--flag must be reference, --from, --to, --into, --key, --optional-key or --label"))
	}
	sel, err := featureSelectors("completion", options)
	if err != nil {
		return c.failure(err)
	}
	// Completion has no ambient discovery. Only explicit -f scopes may be read.
	refs, err := c.metadataReferences(options["-f"], false)
	if err != nil {
		return c.failure(err)
	}
	metadata := make([]store.Metadata, 0, len(refs))
	for _, ref := range refs {
		item, err := feature.ReadMetadata(ref, c.dir)
		if err != nil {
			return c.failure(err)
		}
		metadata = append(metadata, item)
	}
	candidates, err := feature.Complete(feature.CompletionRequest{Command: option(options, "--command"), Flag: option(options, "--flag"), Prefix: option(options, "--prefix"), Selectors: sel}, metadata)
	if err != nil {
		return c.failure(err)
	}
	for _, candidate := range candidates {
		if _, err := fmt.Fprintln(c.out, candidate); err != nil {
			return c.fail("metadata output failed", 1)
		}
	}
	return 0
}

func (c command) audit(args []string) int {
	options, rest, err := featureOptions("audit", args)
	if err != nil {
		return c.failure(err)
	}
	if err := checkFormat("audit", options); err != nil {
		return c.failure(err)
	}
	if len(rest) != 0 {
		return c.failure(usageError("audit", "audit takes options only"))
	}
	if option(options, "--directory") == "" {
		return c.failure(usageError("audit", "audit needs --directory"))
	}
	if !cleanAbsolute(option(options, "--directory")) {
		return c.failure(usageError("audit", "--directory must be an absolute path without . or .. parts"))
	}
	query := feature.AuditQuery{Action: store.OperatorAction(option(options, "--action")), Target: option(options, "--target"), Key: option(options, "--key"), Outcome: store.AuditOutcome(option(options, "--outcome"))}
	if query.Action != "" && !query.Action.Valid() {
		return c.failure(usageError("audit", "--action must be register, age-init, age-rekey, import, export, rotate, rename or delete"))
	}
	if query.Target != "" && !explicitReference(query.Target) {
		return c.failure(usageError("audit", "--target must be "+referenceForms))
	}
	if query.Key != "" && store.ValidateIdentity(query.Key, nil) != nil {
		return c.failure(usageError("audit", "--key is not a valid key name"))
	}
	switch query.Outcome {
	case "", store.AuditSuccess, store.AuditFailure, store.AuditDeclined, store.AuditRecovery:
	default:
		return c.failure(usageError("audit", "--outcome must be success, failure, declined or recovery_required"))
	}
	if value := option(options, "--limit"); value != "" {
		query.Limit, err = strconv.Atoi(value)
		if err != nil || query.Limit < 0 || query.Limit > 10000 {
			return c.failure(usageError("audit", "--limit must be a number up to 10000"))
		}
	}
	for _, bound := range []struct {
		name   string
		target *time.Time
	}{{"--since", &query.Since}, {"--until", &query.Until}} {
		if value := option(options, bound.name); value != "" {
			*bound.target, err = time.Parse(time.RFC3339, value)
			if err != nil {
				return c.failure(usageError("audit", bound.name+" must be an RFC3339 time, such as 2026-01-31T00:00:00Z"))
			}
		}
	}
	log, err := feature.OpenAudit(feature.AuditConfig{Enabled: true, Directory: option(options, "--directory")})
	if err != nil {
		return c.failure(err)
	}
	document, err := log.Query(query)
	if err != nil {
		return c.failure(err)
	}
	return c.jsonDocument(document)
}

func (c command) mcp(args []string) int {
	options, rest, err := featureOptions("mcp", args)
	if err != nil {
		return c.failure(err)
	}
	if len(rest) != 0 {
		return c.failure(usageError("mcp", "mcp takes options only"))
	}
	if len(options["--store"]) == 0 {
		return c.failure(usageError("mcp", "mcp needs --store"))
	}
	for _, reference := range options["--store"] {
		if !explicitReference(reference) {
			return c.failure(usageError("mcp", "--store must be "+referenceForms))
		}
	}
	server, err := feature.NewMCPServer(feature.MCPConfig{Enabled: true, Stores: options["--store"], Directory: c.dir, Version: Version})
	if errors.Is(err, feature.ErrMCPConfig) {
		return c.failure(usageError("mcp", "--store allows at most 64 different references, and keystores need an absolute SECRETS_DIR"))
	}
	if err != nil {
		return c.failure(err)
	}
	if err := server.Serve(c.in, c.out); err != nil {
		return c.failure(err)
	}
	return 0
}

// operatorRequests keeps exact labels separate, including heterogeneous export
// batches. Every identity is confirmed before the feature fetches any values.
func operatorRequests(result feature.OperatorResult) []OperatorRequest {
	requests := make([]OperatorRequest, 0, len(result.Records))
	for _, record := range result.Records {
		keys := []string{record.Key}
		if record.NewKey != "" {
			keys = append(keys, record.NewKey)
		}
		requests = append(requests, OperatorRequest{Action: result.Action, Source: result.Source, Target: result.Target, Keys: keys, Labels: record.Labels})
	}
	return requests
}

func recordOperatorEvents(sink store.AuditSink, result feature.OperatorResult, operationErr error) error {
	if sink == nil {
		return nil
	}
	outcome := store.AuditSuccess
	switch {
	case errors.Is(operationErr, secure.ErrConsent):
		outcome = store.AuditDeclined
	case errors.Is(operationErr, secure.ErrRecovery):
		outcome = store.AuditRecovery
	case operationErr != nil:
		outcome = store.AuditFailure
	}
	for _, request := range operatorRequests(result) {
		if err := sink.Record(store.AuditEvent{Version: store.MetadataVersion, Time: time.Now().UTC(), Action: request.Action, Source: request.Source, Target: request.Target, Keys: request.Keys, Labels: request.Labels, Outcome: outcome}); err != nil {
			return secure.ErrAudit
		}
	}
	return nil
}

func (c command) operate(sub string, args []string) int {
	if err := preflightOnePasswordOperator(args); err != nil {
		return c.failure(err)
	}
	// This gate precedes parsing, path resolution, metadata reads and audit setup.
	terminal, err := RequireOperatorTerminal(c.in, c.out)
	if err != nil {
		return c.failure(err)
	}
	defer terminal.Close()
	return c.operateTerminal(sub, args, terminal)
}

// checkOperands names the first missing or malformed operand before the feature
// layer, whose errors carry no option names, validates the whole request again.
func checkOperands(sub string, options map[string][]string, rest []string) error {
	references := map[string]string{}
	switch sub {
	case "import", "export":
		if len(rest) != 0 {
			return usageError(sub, sub+" takes options only")
		}
		target := "--into"
		if sub == "export" {
			target = "--to"
			references["--from"] = option(options, "--from")
		}
		for _, name := range []string{"--from", target} {
			if option(options, name) == "" {
				return usageError(sub, sub+" needs "+name)
			}
		}
		references[target] = option(options, target)
	default:
		operands := []string{"REF", "KEY"}
		if sub == "rename" {
			operands = []string{"REF", "OLD", "NEW"}
		}
		if len(rest) != len(operands) {
			return usageError(sub, sub+" needs "+strings.Join(operands, " "))
		}
		references["REF"] = rest[0]
		for i, key := range rest[1:] {
			if store.ValidateIdentity(key, nil) != nil {
				return usageError(sub, operands[i+1]+" is not a valid key name")
			}
		}
	}
	for _, name := range []string{"--from", "--into", "--to", "REF"} {
		if reference, ok := references[name]; ok && !explicitReference(reference) {
			return usageError(sub, name+" must be "+referenceForms)
		}
	}
	switch sub {
	case "import":
		kind, item, ok := strings.Cut(option(options, "--from"), ":")
		if !ok || item == "" || (kind != "dotenv" && kind != "op" && kind != "bw") || (kind == "dotenv" && !cleanAbsolute(item)) {
			return usageError(sub, "--from must be dotenv:ABS_PATH, op:ID or bw:ID")
		}
		if kind != "dotenv" && len(options["--map"]) == 0 {
			return usageError(sub, "import from op or bw needs --map")
		}
		for _, mapping := range options["--map"] {
			if _, key, ok := strings.Cut(mapping, "="); !ok || store.ValidateIdentity(key, nil) != nil {
				return usageError(sub, "--map must be FIELD=KEY")
			}
		}
	case "export":
		if strings.HasPrefix(option(options, "--to"), "file:") {
			return usageError(sub, "--to must be a keystore or age reference, never a file")
		}
		if option(options, "--on-conflict") != "fail" {
			return usageError(sub, "export needs --on-conflict=fail")
		}
		for _, key := range options["--key"] {
			if store.ValidateIdentity(key, nil) != nil {
				return usageError(sub, "--key is not a valid key name")
			}
		}
	}
	return nil
}

func (c command) operateTerminal(sub string, args []string, terminal *OperatorTerminal) int {
	options, rest, err := featureOptions(sub, args)
	if err != nil {
		return c.failure(err)
	}
	c.ageIdentity = option(options, "--age-identity")
	if c.ageIdentity != "" && !backend.ValidateAgeIdentityPath(c.loc.Home, c.ageIdentity) {
		return c.failure(usageError(sub, "--age-identity"+ageKeyPathRule))
	}
	sel, err := featureSelectors(sub, options)
	if err != nil {
		return c.failure(err)
	}
	if err := checkOperands(sub, options, rest); err != nil {
		return c.failure(err)
	}
	var audit *feature.AuditLog
	var auditErr error
	operator := feature.Operator{SecretsDir: c.dir, Age: c.ageConfig(), Confirm: func(result feature.OperatorResult) error {
		// Validate and open opt-in persistence before mutation. Invalid or dry-run
		// requests never create audit files. Declines are recorded after return.
		if directory := option(options, "--audit-dir"); directory != "" {
			audit, auditErr = feature.OpenAudit(feature.AuditConfig{Enabled: true, Directory: directory})
			if auditErr != nil {
				return auditErr
			}
		}
		for _, request := range operatorRequests(result) {
			if err := terminal.Confirm(request); err != nil {
				return err
			}
		}
		return nil
	}}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	dryRun := option(options, "--dry-run") != ""
	var result feature.OperatorResult
	switch sub {
	case "import":
		mappings := make([]feature.FieldMapping, 0, len(options["--map"]))
		for _, mapping := range options["--map"] {
			field, key, _ := strings.Cut(mapping, "=")
			mappings = append(mappings, feature.FieldMapping{Field: field, Key: key})
		}
		result, err = operator.Import(ctx, feature.ImportRequest{Source: option(options, "--from"), Target: option(options, "--into"), Labels: sel, Mappings: mappings, DryRun: dryRun})
	case "export":
		result, err = operator.Export(ctx, feature.ExportRequest{Source: option(options, "--from"), Target: option(options, "--to"), Selectors: sel, Keys: options["--key"], OnConflict: option(options, "--on-conflict"), DryRun: dryRun})
	default:
		request := feature.LifecycleRequest{Action: store.OperatorAction(sub), Reference: rest[0], Key: rest[1], Labels: sel}
		if sub == "rename" {
			request.NewKey = rest[2]
		}
		var readValue func() ([]byte, error)
		if sub == "rotate" {
			readValue = terminal.ReadValue
		}
		result, err = operator.Lifecycle(request, readValue)
	}
	if auditErr != nil {
		return c.failure(secure.ErrAudit)
	}
	if audit != nil {
		if recordErr := recordOperatorEvents(audit, result, err); recordErr != nil {
			if err == nil {
				return c.fail("operation completed; audit recording failed (no rollback claimed)", 1)
			}
			fmt.Fprintln(c.errOut, "secret: audit recording failed")
		}
	}
	if dryRun && (err == nil || errors.Is(err, secure.ErrConflict)) {
		for _, record := range result.Records {
			if _, writeErr := fmt.Fprintf(c.out, "dry-run %s %s %s [%s] conflict=%t\n", result.Action, result.Target, record.Key, store.CanonicalLabels(record.Labels), record.Conflict); writeErr != nil {
				return c.fail("operator output failed", 1)
			}
		}
	}
	if err != nil {
		return c.failure(requestError(sub, err, refusedRequest(sub)))
	}
	if !dryRun {
		if _, err := fmt.Fprintf(c.out, "%s completed: %s\n", result.Action, result.Target); err != nil {
			return c.fail("operator output failed", 1)
		}
	}
	return 0
}
