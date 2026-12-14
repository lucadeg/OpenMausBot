"""Trusted local launcher for one contained native terminal host. No network API."""
import argparse
import json
from pathlib import Path
import sys
import time
from job import Job, JobError

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--node", required=True)
    parser.add_argument("--host", required=True)
    parser.add_argument("--workspace", required=True)
    parser.add_argument("--config", required=True)
    parser.add_argument("--timeout-seconds", type=int, default=90)
    parser.add_argument("--memory-mib", type=int, default=512)
    parser.add_argument("--cpu-percent", type=int, default=100)
    parser.add_argument("--max-processes", type=int, default=16)
    a = parser.parse_args()
    if not 5 <= a.timeout_seconds <= 600:
        parser.error("timeout out of range")
    host = Path(a.host)
    config = Path(a.config)
    if not host.is_absolute() or host.name != "contained-host.mjs" or not host.is_file():
        parser.error("invalid host")
    if not config.is_absolute() or not config.is_file():
        parser.error("invalid config")
    with Job(Path(a.workspace), max_processes=a.max_processes,
             memory_bytes=a.memory_mib*1024*1024, cpu_percent=a.cpu_percent) as j:
        j.start(a.node, [str(host.resolve()), str(config.resolve())], inherit_stdio=True)
        deadline = time.monotonic() + a.timeout_seconds
        code = None
        while code is None and time.monotonic() < deadline:
            code = j.wait(200)
        if code is None:
            j.terminate()
            j.wait_empty(5000)
            raise JobError("HOST_DEADLINE")
        if not j.wait_empty(5000):
            j.terminate()
            j.wait_empty(5000)
            raise JobError("HOST_LEFT_DESCENDANTS")
        print("MVC_JOB_FINAL " + json.dumps(j.accounting(), separators=(",",":")),
              file=sys.stderr, flush=True)
        return code if 0 <= code <= 255 else 1

if __name__ == "__main__":
    try:
        sys.exit(main())
    except (JobError, OSError, ValueError) as e:
        print("MVC_JOB_ERROR " + str(e), file=sys.stderr, flush=True)
        sys.exit(1)
