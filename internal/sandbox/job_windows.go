//go:build windows

package sandbox

import (
	"errors"
	"fmt"
	"os/exec"
	"sync"
	"syscall"
	"unsafe"
)

const (
	createSuspended = 0x00000004

	jobObjectLimitActiveProcess   = 0x00000008
	jobObjectLimitKillOnJobClose  = 0x00002000
	jobObjectExtendedLimitInfoCls = 9

	processTerminate     = 0x0001
	processSetQuota      = 0x0100
	processSuspendResume = 0x0800
)

var (
	kernel32                     = syscall.NewLazyDLL("kernel32.dll")
	ntdll                        = syscall.NewLazyDLL("ntdll.dll")
	procCreateJobObjectW         = kernel32.NewProc("CreateJobObjectW")
	procSetInformationJobObject  = kernel32.NewProc("SetInformationJobObject")
	procAssignProcessToJobObject = kernel32.NewProc("AssignProcessToJobObject")
	procOpenProcess              = kernel32.NewProc("OpenProcess")
	procNtResumeProcess          = ntdll.NewProc("NtResumeProcess")
)

type ioCounters struct {
	ReadOperationCount, WriteOperationCount, OtherOperationCount uint64
	ReadTransferCount, WriteTransferCount, OtherTransferCount    uint64
}

type basicLimitInformation struct {
	PerProcessUserTimeLimit int64
	PerJobUserTimeLimit     int64
	LimitFlags              uint32
	MinimumWorkingSetSize   uintptr
	MaximumWorkingSetSize   uintptr
	ActiveProcessLimit      uint32
	Affinity                uintptr
	PriorityClass           uint32
	SchedulingClass         uint32
}

type extendedLimitInformation struct {
	BasicLimitInformation basicLimitInformation
	IoInfo                ioCounters
	ProcessMemoryLimit    uintptr
	JobMemoryLimit        uintptr
	PeakProcessMemoryUsed uintptr
	PeakJobMemoryUsed     uintptr
}

// job wraps a Windows Job Object with KILL_ON_JOB_CLOSE, no breakaway and an
// active process limit.
type job struct {
	mu     sync.Mutex
	handle syscall.Handle
}

func newJob(maxProcesses int) (*job, error) {
	if err := kernel32.Load(); err != nil {
		return nil, err
	}
	h, _, e := procCreateJobObjectW.Call(0, 0)
	if h == 0 {
		return nil, fmt.Errorf("CreateJobObject: %w", e)
	}
	var info extendedLimitInformation
	// No JOB_OBJECT_LIMIT_BREAKAWAY_OK / SILENT_BREAKAWAY_OK: children cannot escape the job.
	info.BasicLimitInformation.LimitFlags = jobObjectLimitKillOnJobClose | jobObjectLimitActiveProcess
	info.BasicLimitInformation.ActiveProcessLimit = uint32(maxProcesses)
	r, _, e := procSetInformationJobObject.Call(h, jobObjectExtendedLimitInfoCls,
		uintptr(unsafe.Pointer(&info)), unsafe.Sizeof(info))
	if r == 0 {
		_ = syscall.CloseHandle(syscall.Handle(h))
		return nil, fmt.Errorf("SetInformationJobObject: %w", e)
	}
	return &job{handle: syscall.Handle(h)}, nil
}

// configure makes the child start suspended so it cannot spawn grandchildren
// before it is inside the job.
func (j *job) configure(cmd *exec.Cmd) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.CreationFlags |= createSuspended
}

func (j *job) started(cmd *exec.Cmd) error {
	if cmd.Process == nil {
		return errors.New("process not started")
	}
	h, _, e := procOpenProcess.Call(processSetQuota|processTerminate|processSuspendResume, 0, uintptr(cmd.Process.Pid))
	if h == 0 {
		return fmt.Errorf("OpenProcess: %w", e)
	}
	defer syscall.CloseHandle(syscall.Handle(h))

	j.mu.Lock()
	jh := j.handle
	j.mu.Unlock()
	if jh == 0 {
		return errors.New("job object already closed")
	}
	if r, _, e := procAssignProcessToJobObject.Call(uintptr(jh), h); r == 0 {
		return fmt.Errorf("AssignProcessToJobObject: %w", e)
	}
	// NtResumeProcess resumes all threads of the suspended process.
	if err := ntdll.Load(); err != nil {
		return err
	}
	if st, _, _ := procNtResumeProcess.Call(h); st != 0 {
		return fmt.Errorf("NtResumeProcess: NTSTATUS 0x%x", st)
	}
	return nil
}

// close terminates every process in the job by closing the last handle.
func (j *job) close() {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.handle != 0 {
		_ = syscall.CloseHandle(j.handle)
		j.handle = 0
	}
}
