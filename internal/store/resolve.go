package store

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/avhn/secret/internal/secure"
)

// ErrInvalidKeystoreName reports a store name or reference that is refused.
var ErrInvalidKeystoreName = errors.New("invalid keystore name")

// ErrNoHome reports that nothing says where the default stores are.
var ErrNoHome = errors.New("cannot find the home directory; set HOME or SECRETS_DIR")
var backendName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]*$`)

// Locator injects environment and filesystem observations for pure resolution.
type Locator struct {
	Home, SecretsEnv, SecretsDir string
	IsFile                       func(string) bool
	// NoDefaults is set when neither Home nor SecretsDir is known. Only explicit
	// paths resolve then.
	NoDefaults bool
	// Names replaces DirectoryNames in tests.
	Names func(dir string) []string
}

func (l Locator) names(dir string) []string {
	if l.Names != nil {
		return l.Names(dir)
	}
	return DirectoryNames(dir)
}

func (l Locator) envFile() string {
	if l.SecretsEnv != "" || l.Home == "" {
		return l.SecretsEnv
	}
	return filepath.Join(l.Home, ".secrets.env")
}
func (l Locator) dir() string {
	if l.SecretsDir != "" {
		return l.SecretsDir
	}
	return filepath.Join(l.Home, ".secrets")
}

// Resolve preserves explicit paths and validates provider references before use.
func (l Locator) Resolve(name string) (string, error) {
	if ProviderReference(name) || strings.HasPrefix(name, "onepassword:") || strings.HasPrefix(name, "age:") {
		if !backendName.MatchString(name[strings.IndexByte(name, ':')+1:]) {
			return "", ErrInvalidKeystoreName
		}
		if l.NoDefaults {
			return "", ErrNoHome
		}
		return name, nil
	}
	if strings.HasPrefix(name, "file:") {
		if secure.ValidateStorePath(strings.TrimPrefix(name, "file:")) != nil {
			return "", ErrInvalidKeystoreName
		}
		return name, nil
	}
	if secure.ValidateStorePath(name) != nil {
		return "", ErrInvalidKeystoreName
	}
	if secure.ExplicitStorePath(name) || l.IsFile(name) {
		return name, nil
	}
	if l.NoDefaults {
		return "", ErrNoHome
	}
	if secure.ValidateStorePath(l.dir()) != nil {
		return "", ErrInvalidKeystoreName
	}
	visible := filepath.Join(l.dir(), name+".secret")
	hidden := filepath.Join(l.dir(), "."+name+".secret")
	if l.IsFile(visible) || !l.IsFile(hidden) {
		return visible, nil
	}
	return hidden, nil
}

// DirectoryNames lists dir in byte order. A missing or unreadable directory has no
// names, as for a shell glob without matches. It cleans dir first because
// filepath.Join does, so "link/.." names the same directory in both places. An empty dir
// is an unknown one, not the working directory.
func DirectoryNames(dir string) []string {
	if dir == "" {
		return nil
	}
	dir = filepath.Clean(dir)
	// Opening a FIFO would wait for a writer.
	if info, err := os.Stat(dir); err != nil || !info.IsDir() {
		return nil
	}
	handle, err := os.Open(dir)
	if err != nil {
		return nil
	}
	defer handle.Close()
	// Names only: os.ReadDir would stop at the first entry it cannot inspect.
	names, _ := handle.Readdirnames(-1)
	sort.Strings(names)
	return names
}

// VisiblePaths returns what a shell's "$dir"/*suffix matches: never dot files, and
// pattern characters in dir are literal. filepath.Glob differs in both.
func VisiblePaths(dir, suffix string) []string {
	var paths []string
	for _, name := range DirectoryNames(dir) {
		if !strings.HasPrefix(name, ".") && strings.HasSuffix(name, suffix) {
			paths = append(paths, filepath.Join(dir, name))
		}
	}
	return paths
}

// Defaults lists the default file stores in the Bash CLI's order: the env file, then visible and
// hidden *.secret files in the secrets directory. It does not list provider manifests; the CLI adds
// those.
func (l Locator) Defaults() ([]string, error) {
	paths, err := l.DefaultPaths()
	var files []string
	for _, path := range paths {
		if l.IsFile(path) {
			files = append(files, path)
		}
	}
	return files, err
}

// DefaultPaths is Defaults before it inspects the *.secret entries, which may also be directories
// or broken links.
func (l Locator) DefaultPaths() ([]string, error) {
	if l.NoDefaults {
		return nil, ErrNoHome
	}
	env := l.envFile()
	if env != "" && secure.ValidateStorePath(env) != nil || secure.ValidateStorePath(l.dir()) != nil {
		return nil, ErrInvalidKeystoreName
	}
	var files []string
	if env != "" && l.IsFile(env) {
		files = append(files, env)
	}
	// Visible names first, then hidden ones: "$dir"/*.secret "$dir"/.*.secret.
	names := l.names(l.dir())
	for _, hidden := range []bool{false, true} {
		for _, name := range names {
			visible, dotted := strings.CutPrefix(name, ".")
			if dotted != hidden || !strings.HasSuffix(visible, ".secret") {
				continue
			}
			files = append(files, filepath.Join(l.dir(), name))
		}
	}
	return files, nil
}
