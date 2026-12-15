"""Linux cgroup v2 candidate; requires an explicitly delegated trusted parent.

Resource containment only, not a security sandbox. A trusted bootstrap blocks
before exec until the supervisor places its PID in the new cgroup. The
supervisor must remain outside that cgroup. No automatic kill on supervisor
crash: external service lifecycle/reconciliation is a separate release gate.
"""
import os
import sys
import time
import uuid
import subprocess
from pathlib import Path


class CgroupError(RuntimeError):
    pass


def validate_limits(max_processes, memory_bytes, cpu_percent):
    for value, low, high in ((max_processes, 1, 256),
                             (memory_bytes, 32*1024*1024, 8*1024**3),
                             (cpu_percent, 1, 100)):
        if type(value) is not int or not low <= value <= high:
            raise ValueError("INVALID_LIMIT")
    # Percentage of one logical CPU, not percentage of total host capacity.
    return max_processes, memory_bytes, f"{cpu_percent*1000} 100000"


def read_control(path):
    return path.read_text(encoding="ascii").strip()


def write_control(path, value):
    # No creation or truncation of ordinary files if a controller is absent.
    fd = os.open(path, os.O_WRONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    try:
        data = str(value).encode("ascii")
        if os.write(fd, data) != len(data):
            raise CgroupError("SHORT_CONTROL_WRITE")
    finally:
        os.close(fd)


def verify_delegation(parent):
    if sys.platform != "linux":
        raise CgroupError("LINUX_REQUIRED")
    try:
        parent = Path(parent)
        resolved = parent.resolve(strict=True)
        mount = Path("/sys/fs/cgroup")
        if not parent.is_absolute() or parent != resolved or not resolved.is_dir():
            raise CgroupError("INVALID_CGROUP_PARENT")
        if not resolved.is_relative_to(mount) or resolved == mount:
            raise CgroupError("CGROUP_DELEGATION_REQUIRED")
        # Verify the filesystem type for the longest enclosing mount point.
        mounts = []
        for line in Path("/proc/self/mountinfo").read_text().splitlines():
            left, right = line.split(" - ", 1)
            target = Path(left.split()[4].replace("\\040", " "))
            if resolved.is_relative_to(target):
                mounts.append((len(target.parts), right.split()[0]))
        if not mounts or max(mounts)[1] != "cgroup2":
            raise CgroupError("CGROUP_V2_REQUIRED")
        if os.statvfs(resolved).f_flag & os.ST_RDONLY:
            raise CgroupError("CGROUP_DELEGATION_REQUIRED")
        if read_control(resolved / "cgroup.type") != "domain":
            raise CgroupError("CGROUP_DOMAIN_REQUIRED")
        if not {"cpu", "memory", "pids"} <= set(read_control(resolved / "cgroup.subtree_control").split()):
            raise CgroupError("CGROUP_CONTROLLERS_NOT_DELEGATED")
        if not os.access(resolved, os.W_OK | os.X_OK):
            raise CgroupError("CGROUP_DELEGATION_REQUIRED")
        return resolved
    except OSError as exc:
        raise CgroupError("CGROUP_DELEGATION_REQUIRED") from exc


def gate_exec(fd, executable, args, env, cwd):
    """Trusted bootstrap: EOF or any byte except G cannot launch the workload."""
    try:
        release = os.read(fd, 1)
    finally:
        os.close(fd)
    if release != b"G":
        return 125
    try:
        os.chdir(cwd)
        os.execve(executable, [executable, *args], env)
    except OSError:
        return 126


class Cgroup:
    """Single-threaded, single-launch adapter; caller must be trusted."""
    def __init__(self, parent, *, max_processes=8, memory_bytes=256*1024*1024, cpu_percent=100):
        limits = validate_limits(max_processes, memory_bytes, cpu_percent)
        parent = verify_delegation(parent)
        self.path = parent / ("mvx-commander-" + uuid.uuid4().hex)
        self._closed = False
        self._started = False
        self.process = None
        self.path.mkdir(mode=0o700)
        try:
            for name, value in (("pids.max", limits[0]), ("memory.max", limits[1]),
                                ("cpu.max", limits[2]), ("memory.oom.group", 1)):
                write_control(self.path / name, value)
                if read_control(self.path / name) != str(value):
                    raise CgroupError("CONTROL_READBACK_MISMATCH")
            if (self.path / "memory.swap.max").exists():
                write_control(self.path / "memory.swap.max", 0)
                if read_control(self.path / "memory.swap.max") != "0":
                    raise CgroupError("CONTROL_READBACK_MISMATCH")
            if not (self.path / "cgroup.kill").exists():
                raise CgroupError("CGROUP_KILL_REQUIRED")
        except BaseException:
            self.path.rmdir()
            raise

    def _require(self):
        if self._closed:
            raise CgroupError("CGROUP_CLOSED")

    def start(self, executable, args, workspace):
        self._require()
        if self._started:
            raise CgroupError("ALREADY_STARTED")
        exe = Path(executable)
        cwd = Path(workspace)
        if not exe.is_absolute() or not exe.is_file() or not os.access(exe, os.X_OK):
            raise ValueError("executable")
        if not cwd.is_absolute() or not cwd.is_dir() or cwd.is_symlink():
            raise ValueError("workspace")
        if not isinstance(args, (list, tuple)) or len(args) > 128 or any(not isinstance(a,str) or "\0" in a for a in args):
            raise ValueError("args")
        exe = str(exe.resolve(strict=True))
        cwd = cwd.resolve(strict=True)
        env = {k:os.environ[k] for k in ("LANG", "LC_ALL", "TZ") if k in os.environ}
        r,w = os.pipe()
        self._started = True
        try:
            try:
                self.process = subprocess.Popen(
                    [sys.executable, "-I", "-S", str(Path(__file__).resolve()),
                     "--gate", str(r), exe, str(cwd), *args],
                    pass_fds=(r,), close_fds=True, env=env,
                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL, cwd=str(cwd))
            finally:
                os.close(r)
            write_control(self.path / "cgroup.procs", self.process.pid)
            if self.process.poll() is not None or str(self.process.pid) not in read_control(self.path / "cgroup.procs").split():
                raise CgroupError("CGROUP_MEMBERSHIP_UNCONFIRMED")
            if os.write(w, b"G") != 1:
                raise CgroupError("GATE_RELEASE_FAILED")
            return self.process
        except BaseException:
            # Unreleased bootstrap exits on EOF. Kill the owned Popen if needed.
            if self.process is not None and self.process.poll() is None:
                self.process.kill()
                self.process.wait(timeout=5)
            raise
        finally:
            os.close(w)

    def accounting(self):
        self._require()
        p = self.path
        events = dict(line.split() for line in read_control(p / "cgroup.events").splitlines())
        cpu = dict(line.split() for line in read_control(p / "cpu.stat").splitlines())
        return {"populated": int(events["populated"]),
                "pids_current": int(read_control(p / "pids.current")),
                "pids_max": int(read_control(p / "pids.max")),
                "memory_current": int(read_control(p / "memory.current")),
                "memory_max": int(read_control(p / "memory.max")),
                "cpu_max": read_control(p / "cpu.max"),
                "cpu_usage_usec": int(cpu["usage_usec"])}

    def wait_empty(self, timeout_ms):
        if type(timeout_ms) is not int or not 0 <= timeout_ms <= 60000:
            raise ValueError("timeout_ms")
        deadline = time.monotonic() + timeout_ms / 1000
        while True:
            if self.process is not None:
                self.process.poll()
            if not self.accounting()["populated"]:
                return True
            if time.monotonic() >= deadline:
                return False
            time.sleep(min(.025, max(0, deadline - time.monotonic())))

    def terminate(self):
        self._require()
        write_control(self.path / "cgroup.kill", 1)

    def close(self):
        if self._closed:
            return
        self.terminate()
        if not self.wait_empty(5000):
            raise CgroupError("CGROUP_DRAIN_UNCONFIRMED")
        if self.process is not None:
            self.process.wait(timeout=5)
        self.path.rmdir()
        self._closed = True


if __name__ == "__main__":
    if len(sys.argv) < 5 or sys.argv[1] != "--gate":
        sys.exit(125)
    sys.exit(gate_exec(int(sys.argv[2]), sys.argv[3], sys.argv[5:], dict(os.environ), Path(sys.argv[4])))
