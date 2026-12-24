// Package backend stores and fetches values in external keystores (macOS Keychain, libsecret, pass,
// Windows Credential Manager, 1Password) and in encrypted age files. The CLI and package feature
// call it.
//
// The rule to keep: value bytes never appear in argv or errors, and a keystore is addressed only by
// an exact service and account, never by enumerating it.
package backend

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/avhn/secret/internal/secure"
	"github.com/avhn/secret/internal/store"
)

// Provider accesses one value by an exact service and account pair. Names come from manifests,
// never from the provider.
type Provider interface {
	// Get returns bytes that the caller owns and must clear.
	Get(service, account string) ([]byte, error)
	// Put borrows value for the duration of the call. label is a names-only display name.
	Put(service, account, label string, value []byte) error
	// Delete removes exactly one pair.
	Delete(service, account string) error
}

// ErrUnsupported reports a backend that this platform or build does not provide.
var ErrUnsupported = errors.New("backend not yet supported in the Go build")

// ErrLookup reports that a keystore did not return a value that a manifest lists. The provider's
// own message is never part of it.
var ErrLookup = errors.New("backend lookup failed")

var providerPair = regexp.MustCompile(`^secret/[A-Za-z0-9_][A-Za-z0-9_.-]*$`)
var providerAccount = regexp.MustCompile(`^[0-9a-f]{32}$`)

// validProviderPair rejects option injection even for direct provider calls.
func validProviderPair(service, account string) bool {
	return providerPair.MatchString(service) && providerAccount.MatchString(account)
}

// commandRunner carries provider input on stdin and retains output only in memory.
// Callers must never include provider output or command errors in returned errors.
type commandRunner func(name string, args []string, input []byte) ([]byte, []byte, error)

const providerOutputLimit = 1 << 20

// limitedOutput cancels the provider as soon as either captured stream exceeds the bound.
type limitedOutput struct {
	bytes.Buffer
	cancel   context.CancelFunc
	exceeded bool
}

func (w *limitedOutput) Write(p []byte) (int, error) {
	if len(p) > providerOutputLimit-w.Len() {
		w.exceeded = true
		w.cancel()
		return 0, errors.New("provider output limit exceeded")
	}
	return w.Buffer.Write(p)
}

// ReadFrom routes exec's optimized pipe copy through the same output bound.
func (w *limitedOutput) ReadFrom(r io.Reader) (int64, error) {
	chunk := make([]byte, 8192)
	defer secure.Clear(chunk)
	var total int64
	for {
		n, err := r.Read(chunk)
		if n > 0 {
			written, writeErr := w.Write(chunk[:n])
			total += int64(written)
			if writeErr != nil {
				return total, writeErr
			}
		}
		if err == io.EOF {
			return total, nil
		}
		if err != nil {
			return total, err
		}
	}
}

// runProvider bounds provider lifetime, inherited pipes, and captured output.
func runProvider(name string, args []string, input []byte) ([]byte, []byte, error) {
	return runProviderEnv(name, args, input, nil)
}

// runProviderEnv supplies an explicit environment without changing legacy transports.
func runProviderEnv(name string, args []string, input []byte, environment []string) ([]byte, []byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = environment
	configureProviderProcess(cmd)
	cmd.WaitDelay = 250 * time.Millisecond
	cmd.Stdin = bytes.NewReader(input)
	stdout := &limitedOutput{cancel: cancel}
	stderr := &limitedOutput{cancel: cancel}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	err := cmd.Run()
	if errors.Is(err, exec.ErrWaitDelay) {
		stopProviderProcess(cmd)
	}
	if stdout.exceeded || stderr.exceeded || err != nil {
		secure.Clear(stdout.Bytes())
		secure.Clear(stderr.Bytes())
		if stdout.exceeded || stderr.exceeded {
			return nil, nil, errors.New("provider output limit exceeded")
		}
		return nil, nil, errors.New("provider call failed")
	}
	return stdout.Bytes(), stderr.Bytes(), nil
}

// Dispatch validates the reference and selects the provider. Only the
// secretstub test build can select a directory provider through the environment.
func Dispatch(ref string) (Provider, string, string, error) { return DispatchWith(ref, nil) }

// DispatchWith permits explicit test injection, not environment activation.
func DispatchWith(ref string, provider Provider) (Provider, string, string, error) {
	if strings.HasPrefix(ref, "onepassword:") {
		return nil, "", "", ErrUnsupported
	}
	backend, name, ok := strings.Cut(ref, ":")
	if !ok || !store.ProviderReference(ref) {
		return nil, "", "", store.ErrInvalidKeystoreName
	}
	if _, err := store.ManifestPath("", ref); err != nil {
		return nil, "", "", err
	}
	if provider == nil {
		provider = testProvider(backend)
	}
	if provider == nil {
		if backend == "pass" || backend == "wincred" {
			var err error
			if backend == "pass" {
				provider, err = newPass()
			} else {
				provider, err = newWincred()
			}
			if err != nil {
				return nil, "", "", err
			}
		} else if backend == "libsecret" {
			provider = libsecret{run: runProvider}
		} else {
			selected := newKeychain(runProvider)
			if !selected.valid {
				return nil, "", "", errors.New("SECRET_KEYCHAIN must be an absolute path without spaces or quoting")
			}
			provider = selected
		}
	}
	return provider, backend, "secret/" + name, nil
}

// ListNames reads the names-only manifest of a provider reference without contacting the provider.
// A missing manifest is os.ErrNotExist. onepassword: references are refused with ErrUnsupported
// while that backend is disabled.
func ListNames(dir, ref string) ([]store.ManifestRecord, error) {
	if strings.HasPrefix(ref, "onepassword:") {
		if !OnePasswordEnabled() {
			return nil, ErrUnsupported
		}
		if _, err := (store.Locator{}).Resolve(ref); err != nil {
			return nil, err
		}
		_, name, _ := strings.Cut(ref, ":")
		records, err := store.ReadManifestV2(filepath.Join(dir, name+".onepassword-keys"), "onepassword")
		return store.ProjectManifestV2(records), err
	}
	path, err := store.ManifestPath(dir, ref)
	if err != nil {
		return nil, err
	}
	kind, _, _ := strings.Cut(ref, ":")
	return store.ReadManifest(path, kind)
}

// Stash writes one value: it puts the bytes, reads them back and only then records the names in the
// manifest. A failed publish can leave an unlisted item in the provider, never a manifest entry
// without a value. pass: references go through Transaction instead. A nil provider selects the real
// one; value stays the caller's to clear.
func Stash(dir, ref, key string, labels map[string]string, value []byte, provider Provider) error {
	if strings.HasPrefix(ref, "pass:") {
		// Report why the provider is unavailable; the transaction does not say.
		if _, _, _, err := DispatchWith(ref, provider); err != nil {
			return err
		}
		return (Transaction{SecretsDir: dir, Reference: ref, Provider: provider}).Apply([]store.Mutation{{Kind: store.MutationPut, Key: key, Labels: labels, Value: value}})
	}
	return stashWithPublish(dir, ref, key, labels, value, provider, store.UpdateManifestLocked)
}

// stashWithPublish injects only the publish step for failure-path tests.
func stashWithPublish(dir, ref, key string, labels map[string]string, value []byte, provider Provider, publish func(string, string, string, map[string]string, string) error) error {
	if err := ReadOnlyReference(ref); err != nil {
		return err
	}
	normalized, err := store.NormalizeValue(value)
	defer secure.Clear(normalized)
	if err != nil {
		return err
	}
	p, backend, service, err := DispatchWith(ref, provider)
	if err != nil {
		return err
	}
	if err := store.ValidateIdentity(key, labels); err != nil {
		return err
	}
	_, name, _ := strings.Cut(ref, ":")
	path, err := store.ManifestPath(dir, ref)
	if err != nil {
		return err
	}
	return store.WithWriteLock(dir, func() error {
		records, err := store.ReadManifest(path, backend)
		if err != nil && !os.IsNotExist(err) {
			return err
		}
		account := ""
		wanted := store.CanonicalLabels(labels)
		for _, r := range records {
			if r.Key == key && store.CanonicalLabels(r.Labels) == wanted {
				account = r.Account
				break
			}
		}
		if account == "" {
			account, err = store.NewAccount()
			if err != nil {
				return err
			}
		}
		label := "secret/" + name + "/" + key
		if backend == "libsecret" {
			label = "secret " + name + " " + key
			if wanted != "" {
				label += " [" + wanted + "]"
			}
		} else if wanted != "" {
			label += "/" + wanted
		}
		if err = p.Put(service, account, label, normalized); err != nil {
			if errors.Is(err, ErrUnsupported) || errors.Is(err, ErrValueTooLarge) {
				return err
			}
			return errors.New("backend put failed")
		}
		got, err := p.Get(service, account)
		defer secure.Clear(got)
		if err != nil || !bytes.Equal(got, normalized) {
			return ErrLookup
		}
		if err := stubPublishFailure(p); err != nil {
			return errors.New("manifest publish failed")
		}
		if err := publish(path, backend, key, labels, account); err != nil {
			return errors.New("manifest publish failed")
		}
		return nil
	})
}
