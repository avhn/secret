package cli

import (
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/avhn/secret/internal/backend"
	"github.com/avhn/secret/internal/feature"
	"github.com/avhn/secret/internal/secure"
	"github.com/avhn/secret/internal/store"
)

const ageKeyPathRule = " must be an absolute path under HOME/.secrets/.age-keys"

func ageRef(reference string) bool { return strings.HasPrefix(reference, "age:") }
func (c command) ageConfig() backend.AgeConfig {
	return backend.AgeConfig{Home: c.loc.Home, SecretsDir: c.dir, IdentityFile: c.ageIdentity}
}

// ageIdentityOption removes only our option, never anything after a child marker.
// It performs syntax checks only. Key files are opened solely by value workflows.
func ageIdentityOption(sub string, args []string, home string) ([]string, string, error) {
	var result []string
	identity := ""
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			result = append(result, args[i:]...)
			break
		}
		if arg != "--age-identity" && !strings.HasPrefix(arg, "--age-identity=") {
			result = append(result, arg)
			continue
		}
		if identity != "" {
			return nil, "", usageError(sub, "--age-identity may be given only once")
		}
		_, value, equal := strings.Cut(arg, "=")
		if !equal {
			i++
			if i == len(args) {
				return nil, "", errOptionArgument
			}
			value = args[i]
		}
		if !backend.ValidateAgeIdentityPath(home, value) {
			return nil, "", usageError(sub, "--age-identity"+ageKeyPathRule)
		}
		identity = value
	}
	return result, identity, nil
}
func (c command) ageNames(reference string) ([]store.ManifestRecord, error) {
	path, err := store.AgePath(c.dir, reference)
	if err != nil {
		return nil, store.ErrAge
	}
	envelope, err := store.ReadAgeEnvelope(path)
	if err != nil {
		return nil, store.ErrAge
	}
	return envelope.Records, nil
}
func (c command) ageList(args []string) int {
	options, rest, err := featureOptions("list", args)
	if err != nil {
		return c.failure(err)
	}
	if err := checkFormat("list", options); err != nil {
		return c.failure(err)
	}
	if option(options, "--backend") != "age" {
		return c.failure(usageError("list", "--backend must be age"))
	}
	if len(rest) != 0 {
		return c.failure(usageError("list", "list takes options only"))
	}
	refs, err := c.ageReferences()
	if err != nil {
		return c.failure(err)
	}
	if option(options, "--format") == "json" {
		document, err := feature.LoadInventory(refs, c.dir, nil)
		if err != nil {
			return c.failure(err)
		}
		return c.jsonDocument(document)
	}
	for _, ref := range refs {
		fmt.Fprintln(c.out, ref)
	}
	return 0
}

// ageReferences validates every envelope in SECRETS_DIR rather than silently
// leaving an invalid one out. A directory that does not exist yet has no stores.
func (c command) ageReferences() ([]string, error) {
	root, err := store.OpenPrivateDirectory(c.dir)
	if errors.Is(err, store.ErrAge) {
		if _, statErr := os.Lstat(c.dir); os.IsNotExist(statErr) {
			return nil, nil
		}
	}
	if err != nil {
		return nil, err
	}
	defer root.Close()
	directory, err := root.Open(".")
	if err != nil {
		return nil, store.ErrAge
	}
	defer directory.Close()
	entries, err := directory.ReadDir(-1)
	if err != nil {
		return nil, store.ErrAge
	}
	var refs []string
	for _, entry := range entries {
		// No store name starts with a dot; macOS leaves ._ companions on some volumes.
		if !strings.HasSuffix(entry.Name(), ".secret.age") || strings.HasPrefix(entry.Name(), ".") {
			continue
		}
		ref := "age:" + strings.TrimSuffix(entry.Name(), ".secret.age")
		if _, err := c.ageNames(ref); err != nil {
			return nil, err
		}
		refs = append(refs, ref)
	}
	// Keep filesystem order out of this explicit inventory.
	sort.Strings(refs)
	return refs, nil
}

func (c command) ageOperate(sub string, args []string) int {
	terminal, err := RequireOperatorTerminal(c.in, c.out)
	if err != nil {
		return c.failure(err)
	}
	defer terminal.Close()
	return c.ageOperateTerminal(sub, args, terminal)
}

func (c command) ageOperateTerminal(sub string, args []string, terminal *OperatorTerminal) int {
	options, rest, err := featureOptions(sub, args)
	if err != nil {
		return c.failure(err)
	}
	if len(rest) != 1 || !ageRef(rest[0]) {
		return c.failure(usageError(sub, sub+" needs one age:NAME"))
	}
	if _, err := store.AgePath(c.dir, rest[0]); err != nil {
		return c.failure(usageError(sub, "age:NAME needs a simple name and an absolute SECRETS_DIR"))
	}
	required := []string{"--age-identity", "--age-recipients"}
	if sub == "age-rekey" {
		required = append(required, "--age-new-identity")
	}
	for _, name := range required {
		if option(options, name) == "" {
			return c.failure(usageError(sub, sub+" needs "+name))
		}
		if !backend.ValidateAgeIdentityPath(c.loc.Home, option(options, name)) {
			return c.failure(usageError(sub, name+ageKeyPathRule))
		}
	}
	request := OperatorRequest{Action: store.OperatorAction(sub), Target: rest[0]}
	// No identity or recipient file is touched before exact target confirmation.
	err = terminal.Confirm(request)
	var audit *feature.AuditLog
	if directory := option(options, "--audit-dir"); directory != "" {
		var openErr error
		audit, openErr = feature.OpenAudit(feature.AuditConfig{Enabled: true, Directory: directory})
		if openErr != nil {
			return c.failure(openErr)
		}
	}
	if err == nil {
		config := c.ageConfig()
		config.IdentityFile = option(options, "--age-identity")
		if sub == "age-init" {
			if err = store.InitializeAgeDirectories(c.loc.Home, c.dir); err == nil {
				err = config.Init(rest[0], option(options, "--age-recipients"))
			}
		} else {
			err = config.Rekey(rest[0], option(options, "--age-recipients"), option(options, "--age-new-identity"))
		}
	}
	if audit != nil {
		outcome := store.AuditSuccess
		if err == secure.ErrConsent {
			outcome = store.AuditDeclined
		} else if err != nil {
			outcome = store.AuditFailure
		}
		if audit.Record(store.AuditEvent{Version: store.AuditEventVersion, Time: time.Now().UTC(), Action: request.Action, Target: request.Target, Outcome: outcome}) != nil {
			if err == nil {
				return c.fail("operation completed; audit recording failed (no rollback claimed)", 1)
			}
			return c.failure(secure.ErrAudit)
		}
	}
	if err != nil {
		return c.failure(requestError(sub, err, "the name in age:NAME is too long"))
	}
	fmt.Fprintf(c.out, "%s completed: %s\n", sub, rest[0])
	return 0
}
