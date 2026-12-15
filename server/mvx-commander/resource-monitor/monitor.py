"""Read-only local resource telemetry for trusted callers.

Windows: kernel host times, memory status and identity-bound process handles.
Linux: /proc host counters and process start ticks, with boot identity.
Host metrics are OS-visible scope (not necessarily physical machine or job).
No GPU provider, agent authorization, remote listener or quota enforcement.
"""
import os
import sys
import time
import copy
from collections import deque
from pathlib import Path
from datetime import datetime, timezone

class MonitorError(RuntimeError):
    pass

def bounded(n, lo, hi):
    return type(n) is int and lo <= n <= hi

def cpu_percent(busy_before, busy_after, total_before, total_after):
    busy, total = busy_after-busy_before, total_after-total_before
    if total <= 0 or busy < 0 or busy > total:
        return None
    return 100*busy/total

def assess(sample, *, cpu_threshold=85, memory_threshold=85):
    for threshold in (cpu_threshold,memory_threshold):
        if type(threshold) not in (int,float) or not 0 < threshold <= 100:
            raise ValueError("INVALID_THRESHOLD")
    cpu=sample.get("cpu_percent")
    total=sample.get("memory_total_bytes")
    used=sample.get("memory_used_bytes")
    mem=100*used/total if type(total) is int and total>0 and type(used) is int and 0<=used<=total else None
    cpu=cpu if type(cpu) in (int,float) and 0<=cpu<=100 else None
    reasons=[]
    if cpu is not None and cpu>=cpu_threshold:
        reasons.append("CPU")
    if mem is not None and mem>=memory_threshold:
        reasons.append("MEMORY")
    return {"state":"PRESSURE" if reasons else "UNKNOWN" if cpu is None or mem is None else "NORMAL","reasons":reasons,"memory_percent":mem}

def now():
    return datetime.now(timezone.utc).isoformat()

if sys.platform=="win32":
    import ctypes as C
    from ctypes import wintypes as W
    K=C.WinDLL("kernel32",use_last_error=True)
    P=C.WinDLL("psapi",use_last_error=True)
    def api(dll,name,result,*args):
        f=getattr(dll,name); f.restype=result; f.argtypes=args
        return f
    class MemStatus(C.Structure):
        _fields_=[("dwLength",W.DWORD),("dwMemoryLoad",W.DWORD)]+[(k,C.c_ulonglong) for k in ("ullTotalPhys","ullAvailPhys","ullTotalPageFile","ullAvailPageFile","ullTotalVirtual","ullAvailVirtual","ullAvailExtendedVirtual")]
    class ProcessMem(C.Structure):
        _fields_=[("cb",W.DWORD),("PageFaultCount",W.DWORD)]+[(k,C.c_size_t) for k in ("PeakWorkingSetSize","WorkingSetSize","QuotaPeakPagedPoolUsage","QuotaPagedPoolUsage","QuotaPeakNonPagedPoolUsage","QuotaNonPagedPoolUsage","PagefileUsage","PeakPagefileUsage","PrivateUsage")]
    FT=C.POINTER(W.FILETIME)
    system_times=api(K,"GetSystemTimes",W.BOOL,FT,FT,FT)
    memory_status=api(K,"GlobalMemoryStatusEx",W.BOOL,C.POINTER(MemStatus))
    open_process=api(K,"OpenProcess",W.HANDLE,W.DWORD,W.BOOL,W.DWORD)
    close_handle=api(K,"CloseHandle",W.BOOL,W.HANDLE)
    wait_handle=api(K,"WaitForSingleObject",W.DWORD,W.HANDLE,W.DWORD)
    process_times=api(K,"GetProcessTimes",W.BOOL,W.HANDLE,FT,FT,FT,FT)
    process_memory=api(P,"GetProcessMemoryInfo",W.BOOL,W.HANDLE,C.POINTER(ProcessMem),W.DWORD)
    def checked(ok,operation):
        if not ok:
            raise MonitorError(f"{operation}: WinError {C.get_last_error()}")
    def ft(value):
        return (value.dwHighDateTime<<32)|value.dwLowDateTime
    def host_raw():
        idle,kernel,user=W.FILETIME(),W.FILETIME(),W.FILETIME()
        checked(system_times(C.byref(idle),C.byref(kernel),C.byref(user)),"GetSystemTimes")
        total=ft(kernel)+ft(user)
        mem=MemStatus();mem.dwLength=C.sizeof(mem)
        checked(memory_status(C.byref(mem)),"GlobalMemoryStatusEx")
        return total-ft(idle),total,int(mem.ullTotalPhys),int(mem.ullAvailPhys)
    class NativeProcess:
        def __init__(self,pid):
            # query + synchronize, no write, debug, injection or termination rights
            self.handle=open_process(0x1000|0x100000,False,pid)
            checked(self.handle,"OpenProcess")
        def read(self):
            if wait_handle(self.handle,0)!=258:
                raise MonitorError("PROCESS_EXITED_OR_UNAVAILABLE")
            create,exit,kernel,user=[W.FILETIME() for _ in range(4)]
            checked(process_times(self.handle,*[C.byref(x) for x in (create,exit,kernel,user)]),"GetProcessTimes")
            mem=ProcessMem();mem.cb=C.sizeof(mem)
            checked(process_memory(self.handle,C.byref(mem),mem.cb),"GetProcessMemoryInfo")
            if wait_handle(self.handle,0)!=258:
                raise MonitorError("PROCESS_EXITED_OR_UNAVAILABLE")
            return f"windows:{ft(create)}",(ft(kernel)+ft(user))/10000000,int(mem.WorkingSetSize)
        def close(self):
            if self.handle:
                h,self.handle=self.handle,None
                checked(close_handle(h),"CloseHandle")
elif sys.platform=="linux":
    def host_raw():
        parts=Path("/proc/stat").read_text().splitlines()[0].split()
        if parts[0]!="cpu" or len(parts)<9:
            raise MonitorError("CPU_COUNTERS_UNAVAILABLE")
        # Guest and guest_nice are already included in user/nice.
        values=list(map(int,parts[1:9]))
        total=sum(values);idle=values[3]+values[4]
        mem={}
        for line in Path("/proc/meminfo").read_text().splitlines():
            key,raw=line.split(":",1)
            if key in ("MemTotal","MemAvailable"):
                fields=raw.split()
                if len(fields)!=2 or fields[1]!="kB":
                    raise MonitorError("MEMORY_COUNTERS_UNAVAILABLE")
                mem[key]=int(fields[0])*1024
        if not {"MemTotal","MemAvailable"}<=mem.keys():
            raise MonitorError("MEMORY_COUNTERS_UNAVAILABLE")
        return total-idle,total,mem["MemTotal"],mem["MemAvailable"]
    class NativeProcess:
        def __init__(self,pid):
            self.pid=pid
            self.boot=Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        def read(self):
            try:
                raw=Path(f"/proc/{self.pid}/stat").read_text()
                # comm can contain spaces and parentheses.
                fields=raw[raw.rfind(")")+2:].split()
                if len(fields)<22 or fields[0] in ("Z","X","x"):
                    raise MonitorError("PROCESS_EXITED_OR_UNAVAILABLE")
                return f"linux:{self.boot}:{fields[19]}",(int(fields[11])+int(fields[12]))/os.sysconf("SC_CLK_TCK"),int(fields[21])*os.sysconf("SC_PAGE_SIZE")
            except (OSError,ValueError,IndexError) as e:
                raise MonitorError("PROCESS_EXITED_OR_UNAVAILABLE") from e
        def close(self):
            pass
else:
    def host_raw():
        raise MonitorError("PLATFORM_UNSUPPORTED")
    class NativeProcess:
        def __init__(self,pid):
            raise MonitorError("PLATFORM_UNSUPPORTED")

class HostMonitor:
    def __init__(self, *, history_size=120):
        if not bounded(history_size,1,1000):
            raise ValueError("history_size")
        self._history=deque(maxlen=history_size)
        self._previous=None
    def sample(self):
        try:
            busy,total,mem,available=host_raw()
        except (OSError,ValueError,IndexError) as e:
            raise MonitorError("HOST_COUNTERS_UNAVAILABLE") from e
        if not 0<=available<=mem or mem<=0:
            raise MonitorError("MEMORY_COUNTERS_INVALID")
        before=self._previous
        self._previous=(busy,total)
        result={"timestamp":now(),"scope":"os_visible_host","platform":sys.platform,
                "logical_cpus":os.cpu_count() or 1,
                "cpu_percent":None if before is None else cpu_percent(before[0],busy,before[1],total),
                "memory_total_bytes":mem,"memory_available_bytes":available,"memory_used_bytes":mem-available,
                "gpu":{"status":"UNAVAILABLE","reason":"NO_VALIDATED_PROVIDER","utilization_percent":None,"vram_used_bytes":None,"vram_total_bytes":None}}
        result["pressure"]=assess(result)
        self._history.append(copy.deepcopy(result))
        return result
    def history(self):
        return copy.deepcopy(list(self._history))

class ProcessMonitor:
    def __init__(self,pid,*,expected_identity=None):
        if not bounded(pid,1,0x7fffffff):
            raise ValueError("pid")
        self.pid=pid
        self._native=NativeProcess(pid)
        self._closed=False
        self._previous=None
        try:
            self.identity,_,_=self._native.read()
            if expected_identity is not None and expected_identity!=self.identity:
                raise MonitorError("PROCESS_IDENTITY_MISMATCH")
        except BaseException:
            self.close()
            raise
    def sample(self):
        if self._closed:
            raise MonitorError("MONITOR_CLOSED")
        identity,cpu,resident=self._native.read()
        if identity!=self.identity:
            self.close()
            raise MonitorError("PROCESS_IDENTITY_MISMATCH")
        t=time.monotonic()
        before=self._previous
        self._previous=(t,cpu)
        usage=None
        if before is not None and t>before[0] and cpu>=before[1]:
            usage=100*(cpu-before[1])/(t-before[0])
        return {"timestamp":now(),"pid":self.pid,"identity":identity,
                "cpu_time_seconds":cpu,"cpu_percent_one_core":usage,"resident_bytes":resident}
    def close(self):
        if not self._closed:
            self._closed=True
            self._native.close()
    def __enter__(self):
        return self
    def __exit__(self,*_):
        self.close()
