//go:build windows

package transport

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ErrWindowsProcess covers every failure to start, wait for or stop a Windows child.
var ErrWindowsProcess = errors.New("Windows child supervision failed")

// PROC_THREAD_ATTRIBUTE_JOB_LIST is ProcThreadAttributeValue(13, false, true, false).
// x/sys does not currently declare this Windows 10 process-creation attribute.
const procThreadAttributeJobList = 0x0002000d

// WindowsExecutable resolves using only the constructed child PATH/PATHEXT.
// There is no implicit shell, application-directory, system-directory or cwd
// search. Relative PATH entries are skipped; explicit relative image paths work.
// Only .exe/.com images are accepted; .bat/.cmd require an explicit shell command.
func WindowsExecutable(name string, env []string) (string, error) {
	if name == "" || !utf8.ValidString(name) || strings.ContainsAny(name, "\x00\"") {
		return "", ErrCommandNotFound
	}
	path, extensions := "", ".COM;.EXE"
	for _, entry := range env {
		key, ok := WindowsEnvironmentKey(entry)
		if !ok {
			return "", ErrWindowsEnvironment
		}
		switch strings.ToUpper(key) {
		case "PATH":
			path = entry[len(key)+1:]
		case "PATHEXT":
			extensions = entry[len(key)+1:]
		}
	}
	var suffixes []string
	if filepath.Ext(name) != "" {
		suffixes = []string{""}
	} else {
		for _, extension := range strings.Split(extensions, ";") {
			if strings.EqualFold(extension, ".EXE") || strings.EqualFold(extension, ".COM") {
				suffixes = append(suffixes, extension)
			}
		}
	}
	directories := filepath.SplitList(path)
	explicit := strings.ContainsAny(name, `\/:`)
	if explicit {
		// Drive-relative and volume-less rooted names depend on hidden drive cwd
		// state. Reject those ambiguities rather than resolve against the parent.
		if filepath.VolumeName(name) != "" && !filepath.IsAbs(name) || strings.HasPrefix(name, `\`) && !filepath.IsAbs(name) || strings.HasPrefix(name, "/") && !filepath.IsAbs(name) {
			return "", ErrWindowsProcess
		}
		directories = []string{""}
	}
	unusable := false // The name exists, but not as an image that can start.
	for _, dir := range directories {
		if !explicit && (!WindowsSearchDirectory(dir) || !filepath.IsAbs(dir)) {
			continue
		}
		for _, suffix := range suffixes {
			candidate := filepath.Join(dir, name+suffix)
			ext := filepath.Ext(candidate)
			if !strings.EqualFold(ext, ".EXE") && !strings.EqualFold(ext, ".COM") {
				continue
			}
			info, err := os.Stat(candidate)
			if err == nil && info.Mode().IsRegular() {
				absolute, err := filepath.Abs(candidate)
				if err == nil {
					return absolute, nil
				}
			}
		}
		if info, err := os.Stat(filepath.Join(dir, name)); err == nil && (explicit || info.Mode().IsRegular()) {
			unusable = true
		}
	}
	if unusable {
		return "", ErrCommandNotExecutable
	}
	return "", ErrCommandNotFound
}

// WindowsProcess owns a non-inheritable kill-on-close Job. Every process is
// enrolled by CreateProcess itself, never by AssignProcessToJobObject or a
// suspended-process fallback. Descendants cannot opt out through breakaway.
// Only duplicated stdio handles can be inherited, never the Job handle.
// Wait reports the full native uint32 exit code as int on supported Windows amd64.
// Close must complete before a caller removes any child-visible private payload.
type WindowsProcess struct {
	mu        sync.Mutex
	members   map[uint32]windows.Handle // Pin descendant identities before initiating termination.
	memberErr error
	job       windows.Handle
	handle    windows.Handle // Retain process identity until Job cleanup and forwarding finish.
	pid       uint32
	done      chan struct{}
	status    int
	err       error
}

// StartWindowsProcess starts args[0] with exactly env and the three given files inside a new
// kill-on-close Job. It does not close the files. The caller must Wait and then Close the returned
// process.
func StartWindowsProcess(args, env []string, stdin, stdout, stderr *os.File) (*WindowsProcess, error) {
	return startWindowsProcess(args, env, stdin, stdout, stderr, nil)
}

// boundary is a test-only observation seam, never a substitute for enrollment.
// It lets a separate synthetic parent be killed immediately before/after the
// native call, without adding environment-controlled pauses to production.
func startWindowsProcess(args, env []string, stdin, stdout, stderr *os.File, boundary func(string)) (*WindowsProcess, error) {
	block, err := WindowsEnvironment(env)
	if err != nil {
		return nil, err
	}
	defer clear(block)
	if len(args) == 0 {
		return nil, ErrWindowsProcess
	}
	for _, arg := range args {
		if !utf8.ValidString(arg) || strings.ContainsRune(arg, 0) {
			return nil, ErrWindowsProcess
		}
	}
	path, err := WindowsExecutable(args[0], env)
	if err != nil {
		return nil, err
	}
	application, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, ErrWindowsProcess
	}
	commandLine, err := windows.UTF16FromString(windows.ComposeCommandLine(args))
	if err != nil {
		return nil, ErrWindowsProcess
	}
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return nil, ErrWindowsProcess
	}
	ok := false
	defer func() {
		if !ok {
			windows.CloseHandle(job)
		}
	}()
	limits := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	limits.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&limits)), uint32(unsafe.Sizeof(limits))); err != nil {
		return nil, ErrWindowsProcess
	}
	attributes, err := windows.NewProcThreadAttributeList(2)
	if err != nil {
		return nil, ErrWindowsProcess
	}
	defer attributes.Delete()
	if err := attributes.Update(procThreadAttributeJobList, unsafe.Pointer(&job), unsafe.Sizeof(job)); err != nil {
		return nil, ErrWindowsProcess
	}
	files := []*os.File{stdin, stdout, stderr}
	handles := make([]windows.Handle, 0, 3)
	defer func() {
		for _, handle := range handles {
			windows.CloseHandle(handle)
		}
	}()
	for _, file := range files {
		if file == nil {
			return nil, ErrWindowsProcess
		}
		var handle windows.Handle
		err := windows.DuplicateHandle(windows.CurrentProcess(), windows.Handle(file.Fd()), windows.CurrentProcess(), &handle, 0, true, windows.DUPLICATE_SAME_ACCESS)
		runtime.KeepAlive(file)
		if err != nil {
			return nil, ErrWindowsProcess
		}
		handles = append(handles, handle)
	}
	if err := attributes.Update(windows.PROC_THREAD_ATTRIBUTE_HANDLE_LIST, unsafe.Pointer(&handles[0]), uintptr(len(handles))*unsafe.Sizeof(handles[0])); err != nil {
		return nil, ErrWindowsProcess
	}
	startup := windows.StartupInfoEx{}
	startup.Cb = uint32(unsafe.Sizeof(startup))
	startup.Flags = windows.STARTF_USESTDHANDLES
	startup.StdInput, startup.StdOutput, startup.StdErr = handles[0], handles[1], handles[2]
	startup.ProcThreadAttributeList = attributes.List()
	var info windows.ProcessInformation
	if boundary != nil {
		boundary("before creation")
	}
	flags := uint32(windows.EXTENDED_STARTUPINFO_PRESENT | windows.CREATE_UNICODE_ENVIRONMENT | windows.CREATE_NEW_PROCESS_GROUP)
	err = windows.CreateProcess(application, &commandLine[0], nil, nil, true, flags, &block[0], nil, &startup.StartupInfo, &info)
	runtime.KeepAlive(handles)
	runtime.KeepAlive(job)
	switch err {
	case nil:
	case windows.ERROR_FILE_NOT_FOUND, windows.ERROR_PATH_NOT_FOUND:
		return nil, ErrCommandNotFound
	case windows.ERROR_BAD_EXE_FORMAT, windows.ERROR_EXE_MACHINE_TYPE_MISMATCH, windows.ERROR_INVALID_EXE_SIGNATURE, windows.ERROR_ELEVATION_REQUIRED:
		return nil, ErrCommandNotExecutable
	default:
		// Includes incompatible enclosing Jobs: no retry outside containment. They
		// also report ERROR_ACCESS_DENIED, so that code does not blame the command.
		return nil, ErrWindowsProcess
	}
	if boundary != nil {
		boundary("after creation")
	}
	windows.CloseHandle(info.Thread)
	process := &WindowsProcess{job: job, handle: info.Process, pid: info.ProcessId, done: make(chan struct{})}
	ok = true
	go func() {
		defer close(process.done)
		result, err := windows.WaitForSingleObject(info.Process, windows.INFINITE)
		var code uint32
		if err != nil || result != windows.WAIT_OBJECT_0 || windows.GetExitCodeProcess(info.Process, &code) != nil {
			process.status, process.err = 1, ErrWindowsProcess
			return
		}
		process.status = int(code)
	}()
	return process, nil
}

// Wait blocks until the direct child exits and returns its exit code. Descendants may still be
// running until Close. It is safe to call more than once.
func (process *WindowsProcess) Wait() (int, error) {
	<-process.done
	return process.status, process.err
}

// retainMembers runs under mu before each termination request, including Kill
// calls made by the stream supervisor before Close. Job accounting reaching zero
// is not a wait on each descendant's process object. Retain those identities so
// Close also waits for native termination, not just the accounting transition.
func (process *WindowsProcess) retainMembers(deadline time.Time) {
	// JOBOBJECT_BASIC_PROCESS_ID_LIST has two DWORDs followed by ULONG_PTRs.
	// Grow on ERROR_MORE_DATA: the Job may gain members during enumeration.
	type header struct{ assigned, count uint32 }
	words := int(unsafe.Sizeof(header{}) / unsafe.Sizeof(uintptr(0)))
	buffer := make([]uintptr, words+64)
	var ids []uintptr
	for {
		list := (*header)(unsafe.Pointer(&buffer[0]))
		err := windows.QueryInformationJobObject(process.job, windows.JobObjectBasicProcessIdList, uintptr(unsafe.Pointer(&buffer[0])), uint32(len(buffer))*uint32(unsafe.Sizeof(buffer[0])), nil)
		if err == nil && int(list.count) <= len(buffer)-words && list.assigned <= list.count {
			ids = buffer[words : words+int(list.count)]
			break
		}
		if err != nil && err != windows.ERROR_MORE_DATA || !time.Now().Before(deadline) {
			process.memberErr = ErrWindowsProcess
			return
		}
		buffer = make([]uintptr, words+max(int(list.assigned), 2*(len(buffer)-words)))
	}
	if process.members == nil {
		process.members = make(map[uint32]windows.Handle)
	}
	for _, id := range ids {
		pid := uint32(id)
		if pid == process.pid || process.members[pid] != 0 {
			continue
		}
		handle, err := windows.OpenProcess(windows.SYNCHRONIZE, false, pid)
		if err == windows.ERROR_INVALID_PARAMETER {
			// The process object has already gone away, so termination completed.
			continue
		}
		if err != nil {
			process.memberErr = ErrWindowsProcess
			continue
		}
		process.members[pid] = handle
	}
}

// Kill terminates everything in the Job without waiting. It is safe after Close.
func (process *WindowsProcess) Kill() {
	process.mu.Lock()
	defer process.mu.Unlock()
	if process.job != 0 {
		process.retainMembers(time.Now().Add(2 * time.Second))
		_ = windows.TerminateJobObject(process.job, 1)
	}
}

// CTRL_C cannot be scoped to CREATE_NEW_PROCESS_GROUP children. Forward console
// cancellation as CTRL_BREAK to that group, never broadcast to the parent's
// console. A supervisor escalates to Job termination after a bounded grace.
func (process *WindowsProcess) ForwardInterrupt() {
	process.mu.Lock()
	defer process.mu.Unlock()
	if process.job != 0 {
		_ = windows.GenerateConsoleCtrlEvent(windows.CTRL_BREAK_EVENT, process.pid)
	}
}

// Close terminates the Job and waits up to about two seconds for its processes to end. An error
// means termination could not be confirmed. Calling it again does nothing.
func (process *WindowsProcess) Close() error {
	process.mu.Lock()
	defer process.mu.Unlock()
	if process.job == 0 {
		return nil
	}
	defer func() {
		windows.CloseHandle(process.job)
		process.job = 0
		for _, handle := range process.members {
			windows.CloseHandle(handle)
		}
		process.members = nil
		// Never close a handle underneath an outstanding native wait. A failed
		// shutdown still closes the kill-on-close Job immediately; the waiter
		// releases the process handle when the kernel confirms termination.
		select {
		case <-process.done:
			windows.CloseHandle(process.handle)
		default:
			go func() {
				<-process.done
				windows.CloseHandle(process.handle)
			}()
		}
	}()
	deadline := time.Now().Add(2 * time.Second)
	process.retainMembers(deadline)
	if windows.TerminateJobObject(process.job, 1) != nil {
		return ErrWindowsProcess
	}
	for {
		// Include any member created between the pre-termination snapshot and
		// the kernel making the Job terminating (which blocks new enrollment).
		process.retainMembers(deadline)
		var accounting struct {
			Times                                                            [4]int64
			PageFaults, TotalProcesses, ActiveProcesses, TerminatedProcesses uint32
		}
		err := windows.QueryInformationJobObject(process.job, windows.JobObjectBasicAccountingInformation, uintptr(unsafe.Pointer(&accounting)), uint32(unsafe.Sizeof(accounting)), nil)
		if err != nil {
			return ErrWindowsProcess
		}
		if accounting.ActiveProcesses == 0 {
			for _, handle := range process.members {
				remaining := time.Until(deadline)
				if remaining <= 0 {
					return ErrWindowsProcess
				}
				result, err := windows.WaitForSingleObject(handle, uint32((remaining+time.Millisecond-1)/time.Millisecond))
				if err != nil || result != windows.WAIT_OBJECT_0 {
					return ErrWindowsProcess
				}
			}
			select {
			case <-process.done:
				return process.memberErr
			case <-time.After(time.Until(deadline)):
				return ErrWindowsProcess
			}
		}
		if !time.Now().Before(deadline) {
			return ErrWindowsProcess
		}
		time.Sleep(10 * time.Millisecond)
	}
}
