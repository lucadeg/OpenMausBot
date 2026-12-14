"""Windows-only resource containment candidate for trusted local launchers.

No remote interface, authentication, filesystem sandbox, or arbitrary PID admission.
One new process per job, assigned while suspended; descendants inherit the job.
Optional stdio inheritance is restricted to three explicitly duplicated handles.
Kernel limits are not security isolation.
"""
import ctypes as C
from ctypes import wintypes as W
import os
from pathlib import Path
import subprocess
import time
import sys
import _winapi
import msvcrt

if os.name != "nt":
    raise ImportError("Windows Job Objects require Windows")

class JobError(RuntimeError):
    pass

K = C.WinDLL("kernel32", use_last_error=True)
SIZE = C.c_size_t
I64 = C.c_longlong
U64 = C.c_ulonglong
HANDLE = W.HANDLE
DWORD = W.DWORD

class BasicLimits(C.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", I64), ("PerJobUserTimeLimit", I64),
        ("LimitFlags", DWORD), ("MinimumWorkingSetSize", SIZE),
        ("MaximumWorkingSetSize", SIZE), ("ActiveProcessLimit", DWORD),
        ("Affinity", SIZE), ("PriorityClass", DWORD), ("SchedulingClass", DWORD),
    ]

class IoCounters(C.Structure):
    _fields_ = [(name, U64) for name in (
        "ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
        "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]

class ExtendedLimits(C.Structure):
    _fields_ = [
        ("BasicLimitInformation", BasicLimits), ("IoInfo", IoCounters),
        ("ProcessMemoryLimit", SIZE), ("JobMemoryLimit", SIZE),
        ("PeakProcessMemoryUsed", SIZE), ("PeakJobMemoryUsed", SIZE),
    ]

class Accounting(C.Structure):
    _fields_ = [(name, I64) for name in (
        "TotalUserTime", "TotalKernelTime", "ThisPeriodTotalUserTime",
        "ThisPeriodTotalKernelTime")] + [(name, DWORD) for name in (
        "TotalPageFaultCount", "TotalProcesses", "ActiveProcesses",
        "TotalTerminatedProcesses")]

class CpuRate(C.Structure):
    _fields_ = [("ControlFlags", DWORD), ("CpuRate", DWORD)]

class StartupInfo(C.Structure):
    _fields_ = [
        ("cb", DWORD), ("lpReserved", W.LPWSTR), ("lpDesktop", W.LPWSTR),
        ("lpTitle", W.LPWSTR), ("dwX", DWORD), ("dwY", DWORD),
        ("dwXSize", DWORD), ("dwYSize", DWORD), ("dwXCountChars", DWORD),
        ("dwYCountChars", DWORD), ("dwFillAttribute", DWORD),
        ("dwFlags", DWORD), ("wShowWindow", W.WORD), ("cbReserved2", W.WORD),
        ("lpReserved2", C.POINTER(C.c_ubyte)),
        ("hStdInput", HANDLE), ("hStdOutput", HANDLE), ("hStdError", HANDLE),
    ]

class ProcessInfo(C.Structure):
    _fields_ = [("hProcess", HANDLE), ("hThread", HANDLE),
                ("dwProcessId", DWORD), ("dwThreadId", DWORD)]

def api(name, restype, *args):
    f = getattr(K, name)
    f.restype = restype
    f.argtypes = args
    return f

create_job = api("CreateJobObjectW", HANDLE, C.c_void_p, W.LPCWSTR)
set_info = api("SetInformationJobObject", W.BOOL, HANDLE, C.c_int, C.c_void_p, DWORD)
query_info = api("QueryInformationJobObject", W.BOOL, HANDLE, C.c_int, C.c_void_p, DWORD, C.POINTER(DWORD))
create_process = api("CreateProcessW", W.BOOL, W.LPCWSTR, W.LPWSTR, C.c_void_p, C.c_void_p, W.BOOL, DWORD, C.c_void_p, W.LPCWSTR, C.POINTER(StartupInfo), C.POINTER(ProcessInfo))
assign = api("AssignProcessToJobObject", W.BOOL, HANDLE, HANDLE)
resume = api("ResumeThread", DWORD, HANDLE)
close_handle = api("CloseHandle", W.BOOL, HANDLE)
terminate_process = api("TerminateProcess", W.BOOL, HANDLE, C.c_uint)
terminate_job = api("TerminateJobObject", W.BOOL, HANDLE, C.c_uint)
wait_handle = api("WaitForSingleObject", DWORD, HANDLE, DWORD)
exit_code = api("GetExitCodeProcess", W.BOOL, HANDLE, C.POINTER(DWORD))

def checked(value, operation):
    if not value:
        raise JobError(f"{operation}: WinError {C.get_last_error()}")
    return value

def set_value(h, kind, value):
    checked(set_info(h, kind, C.byref(value), C.sizeof(value)), "SetInformationJobObject")

def query_value(h, kind, typ):
    value = typ()
    checked(query_info(h, kind, C.byref(value), C.sizeof(value), None), "QueryInformationJobObject")
    return value

def bounded_integer(value, low, high, name):
    if type(value) is not int or not low <= value <= high:
        raise ValueError(name)
    return value

class Job:
    """Single-launch, single-threaded local API; never accept untrusted callers."""
    def __init__(self, workspace, *, max_processes=8, memory_bytes=256*1024*1024, cpu_percent=100):
        self._job = None
        self._process = None
        self._started = False
        root = Path(workspace)
        if not root.is_absolute() or not root.is_dir() or root.is_symlink() or root.is_junction():
            raise ValueError("workspace")
        self.root = root.resolve(strict=True)
        bounded_integer(max_processes, 1, 64, "max_processes")
        bounded_integer(memory_bytes, 32*1024*1024, 8*1024*1024*1024, "memory_bytes")
        bounded_integer(cpu_percent, 1, 100, "cpu_percent")
        h = checked(create_job(None, None), "CreateJobObjectW")
        try:
            limits = ExtendedLimits()
            limits.BasicLimitInformation.LimitFlags = 0x2000 | 0x8 | 0x200
            limits.BasicLimitInformation.ActiveProcessLimit = max_processes
            limits.JobMemoryLimit = memory_bytes
            set_value(h, 9, limits)
            rate = CpuRate(0x1 | 0x4, cpu_percent * 100)
            set_value(h, 15, rate)
        except BaseException:
            close_handle(h)
            raise
        self._job = h

    def _require(self):
        if not self._job:
            raise JobError("JOB_CLOSED")
        return self._job

    def start(self, executable, args, *, inherit_stdio=False):
        h = self._require()
        if self._started:
            raise JobError("ALREADY_STARTED")
        exe = Path(executable)
        if not exe.is_absolute() or not exe.is_file() or exe.suffix.lower() != ".exe":
            raise ValueError("executable")
        if not isinstance(args, (list, tuple)) or len(args) > 128 or any(not isinstance(a,str) or "\0" in a for a in args):
            raise ValueError("args")
        exe = str(exe.resolve(strict=True))
        command = subprocess.list2cmdline([exe, *args])
        if len(command.encode("utf-16-le")) // 2 >= 32767:
            raise ValueError("command too long")
        env = {k:v for k in ("SystemRoot","WINDIR","LANG","LC_ALL") if (v := os.environ.get(k))}
        block = C.create_unicode_buffer("\0".join(f"{k}={env[k]}" for k in sorted(env,key=str.upper)) + "\0\0")
        si = StartupInfo()
        si.cb = C.sizeof(si)
        pi = ProcessInfo()
        self._started = True
        if inherit_stdio is True:
            # STARTUPINFOEX with explicit handle list. No global inheritance of
            # the Job Object, process handles or other ambient descriptors.
            handles = []
            current = _winapi.GetCurrentProcess()
            try:
                for stream in (sys.stdin, sys.stdout, sys.stderr):
                    handles.append(_winapi.DuplicateHandle(
                        current, msvcrt.get_osfhandle(stream.fileno()), current,
                        0, True, _winapi.DUPLICATE_SAME_ACCESS))
                startup = subprocess.STARTUPINFO()
                startup.dwFlags = subprocess.STARTF_USESTDHANDLES
                startup.hStdInput, startup.hStdOutput, startup.hStdError = handles
                startup.lpAttributeList = {"handle_list": handles}
                hp, ht, pid, tid = _winapi.CreateProcess(
                    exe, command, None, None, True,
                    0x4 | 0x400 | 0x08000000, env, str(self.root), startup)
                pi.hProcess, pi.hThread, pi.dwProcessId, pi.dwThreadId = hp, ht, pid, tid
            finally:
                for handle in handles:
                    _winapi.CloseHandle(handle)
        elif inherit_stdio is False:
            checked(create_process(exe, C.create_unicode_buffer(command), None, None, False,
                                   0x4 | 0x400 | 0x08000000, C.cast(block,C.c_void_p),
                                   str(self.root), C.byref(si), C.byref(pi)), "CreateProcessW")
        else:
            raise ValueError("inherit_stdio")
        assigned = False
        try:
            checked(assign(h, pi.hProcess), "AssignProcessToJobObject")
            assigned = True
            if resume(pi.hThread) == 0xFFFFFFFF:
                raise JobError(f"ResumeThread: WinError {C.get_last_error()}")
            self._process = pi.hProcess
            return int(pi.dwProcessId)
        except BaseException:
            if assigned:
                terminate_job(h, 125)
            else:
                terminate_process(pi.hProcess, 125)
            wait_handle(pi.hProcess, 5000)
            close_handle(pi.hProcess)
            raise
        finally:
            close_handle(pi.hThread)

    def accounting(self):
        h = self._require()
        a = query_value(h, 1, Accounting)
        l = query_value(h, 9, ExtendedLimits)
        c = query_value(h, 15, CpuRate)
        return {
            "active_processes": int(a.ActiveProcesses),
            "total_processes": int(a.TotalProcesses),
            "terminated_processes": int(a.TotalTerminatedProcesses),
            "user_time_100ns": int(a.TotalUserTime),
            "kernel_time_100ns": int(a.TotalKernelTime),
            "peak_job_memory_bytes": int(l.PeakJobMemoryUsed),
            "memory_limit_bytes": int(l.JobMemoryLimit),
            "cpu_rate": int(c.CpuRate),
            "cpu_control_flags": int(c.ControlFlags),
        }

    def wait(self, timeout_ms):
        self._require()
        bounded_integer(timeout_ms, 0, 60000, "timeout_ms")
        if not self._process:
            raise JobError("NO_PROCESS")
        result = wait_handle(self._process, timeout_ms)
        if result == 258:
            return None
        if result != 0:
            raise JobError(f"WaitForSingleObject: {result}")
        value = DWORD()
        checked(exit_code(self._process, C.byref(value)), "GetExitCodeProcess")
        return int(value.value)

    def wait_empty(self, timeout_ms):
        bounded_integer(timeout_ms, 0, 60000, "timeout_ms")
        deadline = time.monotonic() + timeout_ms / 1000
        while True:
            if self.accounting()["active_processes"] == 0:
                return True
            if time.monotonic() >= deadline:
                return False
            time.sleep(min(.025, max(0, deadline - time.monotonic())))

    def terminate(self):
        h = self._require()
        if self.accounting()["active_processes"]:
            checked(terminate_job(h, 125), "TerminateJobObject")

    def close(self):
        if not self._job:
            return
        try:
            self.terminate()
            if not self.wait_empty(5000):
                raise JobError("TERMINATION_UNCONFIRMED")
        finally:
            # Kill-on-close remains a second line of defense.
            if self._process:
                close_handle(self._process)
                self._process = None
            h, self._job = self._job, None
            checked(close_handle(h), "CloseHandle")

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()
