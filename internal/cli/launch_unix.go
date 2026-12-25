//go:build !windows

package cli

import (
	"errors"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/avhn/secret/internal/transport"
	"golang.org/x/sys/unix"
)

var errLaunch = errors.New("child launch failed")

func launchTemplateUnsupported() bool { return false }

// childPath looks up bare names in the constructed environment, not the parent's PATH.
// Its result always contains a slash, so that nothing searches a PATH again, and
// keeps ".." as written, which may follow a symbolic link. Only a regular file, also
// through a link, is a candidate.
func childPath(name string, env []string) (string, error) {
	if strings.ContainsRune(name, '/') {
		return name, nil
	}
	path := "/bin:/usr/bin"
	for _, entry := range env {
		if strings.HasPrefix(entry, "PATH=") {
			path = strings.TrimPrefix(entry, "PATH=")
		}
	}
	if name == "" {
		return "", transport.ErrCommandNotFound
	}
	failure := transport.ErrCommandNotFound
	// An empty component, also the only one, is the current directory.
	for _, dir := range strings.Split(path, ":") {
		if dir == "" {
			dir = "."
		}
		if !filepath.IsAbs(dir) {
			if cwd, err := os.Getwd(); err == nil {
				dir = cwd + "/" + dir
			}
		}
		candidate := dir + "/" + name
		info, err := os.Stat(candidate)
		if err == nil && info.Mode().IsRegular() {
			// Root needs an execute bit too, whatever the access check says.
			if info.Mode().Perm()&0111 != 0 && unix.Faccessat(unix.AT_FDCWD, candidate, unix.X_OK, unix.AT_EACCESS) == nil {
				return candidate, nil
			}
			failure = transport.ErrCommandNotExecutable
		}
	}
	return "", failure
}

// startError tells a missing command from one that cannot run. A shortage, or
// arguments and variables that are too large, are not the fault of the command.
func startError(path string, err error) error {
	var code syscall.Errno
	if !errors.As(err, &code) {
		return errLaunch
	}
	switch code {
	case syscall.E2BIG, syscall.EAGAIN, syscall.ENOMEM, syscall.EMFILE, syscall.ENFILE, syscall.EIO:
		return errLaunch
	case syscall.ENOENT, syscall.ENOTDIR, syscall.ENAMETOOLONG:
		// The same codes report a missing interpreter of an existing file.
		if _, err := os.Stat(path); err != nil {
			return transport.ErrCommandNotFound
		}
	}
	return transport.ErrCommandNotExecutable
}

func (c command) execChild(args, env []string) int {
	path, e := childPath(args[0], env)
	if e != nil {
		return launchFailure(e, c.runFailure)
	}
	return launchFailure(startError(path, syscall.Exec(path, args, env)), c.runFailure)
}

func childStatus(e error) int {
	if e == nil {
		return 0
	}
	var exit *exec.ExitError
	if errors.As(e, &exit) {
		if status, ok := exit.Sys().(syscall.WaitStatus); ok && status.Signaled() {
			return 128 + int(status.Signal())
		}
		return exit.ExitCode()
	}
	return 1
}

func (c command) runChild(args, env []string, values [][]byte) int {
	signals := make(chan os.Signal, 4)
	signal.Notify(signals, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT)
	defer signal.Stop(signals)
	return c.runTemplateChild(args, env, values, signals)
}

func (c command) runTemplateChild(args, env []string, values [][]byte, signals <-chan os.Signal) int {
	matcher, e := transport.NewMatcher(values)
	if e != nil {
		return c.runFailure(e.Error())
	}
	path, e := childPath(args[0], env)
	if e != nil {
		return launchFailure(e, c.runFailure)
	}
	cmd := exec.Command(path, args[1:]...)
	cmd.Args[0] = args[0]
	cmd.Env = env
	cmd.Stdin = c.in
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	stdout, outWrite, e := os.Pipe()
	if e != nil {
		return c.runFailure("redaction filter failed")
	}
	stderr, errWrite, e := os.Pipe()
	if e != nil {
		stdout.Close()
		outWrite.Close()
		return c.runFailure("redaction filter failed")
	}
	cmd.Stdout = outWrite
	cmd.Stderr = errWrite
	select {
	case s := <-signals:
		stdout.Close()
		stderr.Close()
		outWrite.Close()
		errWrite.Close()
		return 128 + int(s.(syscall.Signal))
	default:
	}
	if e = cmd.Start(); e != nil {
		stdout.Close()
		stderr.Close()
		outWrite.Close()
		errWrite.Close()
		return launchFailure(startError(path, e), c.runFailure)
	}
	outWrite.Close()
	errWrite.Close()
	process := supervisedProcess{
		wait:    func() int { return childStatus(cmd.Wait()) },
		kill:    func() { _ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) },
		forward: func(s os.Signal) { _ = syscall.Kill(-cmd.Process.Pid, s.(syscall.Signal)) },
	}
	return c.superviseChild(process, stdout, stderr, matcher.Filter, signals, 2*time.Second)
}
