import os
import sys
import time
import tempfile
import unittest
from pathlib import Path
from job import Job, JobError

class JobTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.addCleanup(self.temp.cleanup)

    def job(self, **kw):
        j = Job(self.root, **kw)
        self.addCleanup(j.close)
        return j

    def test_normal_exit_and_accounting(self):
        j = self.job()
        j.start(sys.executable, ["-c", "sum(range(100000));raise SystemExit(7)"])
        self.assertEqual(j.wait(10000), 7)
        a = j.accounting()
        self.assertEqual(a["active_processes"], 0)
        self.assertGreaterEqual(a["total_processes"], 1)
        self.assertGreaterEqual(a["user_time_100ns"], 0)
        self.assertGreater(a["peak_job_memory_bytes"], 0)

    def test_assign_before_resume(self):
        j = self.job()
        j.start(sys.executable, ["-c", "import ctypes;from ctypes import wintypes;k=ctypes.WinDLL('kernel32');b=wintypes.BOOL();assert k.IsProcessInJob(k.GetCurrentProcess(),None,ctypes.byref(b)) and b.value"])
        self.assertEqual(j.wait(10000), 0)

    def test_descendants_are_counted_and_terminated(self):
        j = self.job()
        code = "import subprocess,sys,time;subprocess.Popen([sys.executable,'-c','import time;time.sleep(60)']);time.sleep(60)"
        j.start(sys.executable, ["-c", code])
        deadline = time.monotonic() + 8
        while j.accounting()["active_processes"] < 2 and time.monotonic() < deadline:
            time.sleep(.05)
        self.assertGreaterEqual(j.accounting()["active_processes"], 2)
        j.terminate()
        self.assertTrue(j.wait_empty(5000))
        self.assertEqual(j.accounting()["active_processes"], 0)

    def test_active_process_limit(self):
        j = self.job(max_processes=1)
        code = "import subprocess,sys;subprocess.Popen([sys.executable,'-c','pass'])"
        j.start(sys.executable, ["-c", code])
        self.assertNotEqual(j.wait(10000), 0)
        self.assertEqual(j.accounting()["active_processes"], 0)

    def test_memory_limit_enforced(self):
        j = self.job(memory_bytes=64*1024*1024)
        code = "try:\n a=bytearray(160*1024*1024)\nexcept MemoryError:\n raise SystemExit(42)\nraise SystemExit(0)"
        j.start(sys.executable, ["-c", code])
        self.assertNotEqual(j.wait(10000), 0)
        self.assertLessEqual(j.accounting()["peak_job_memory_bytes"], 64*1024*1024)

    def test_cpu_rate_configured(self):
        j = self.job(cpu_percent=20)
        j.start(sys.executable, ["-c", "sum(range(1000000))"])
        self.assertEqual(j.wait(10000), 0)
        self.assertEqual(j.accounting()["cpu_rate"], 2000)

    def test_wait_timeout_does_not_cancel(self):
        j = self.job()
        j.start(sys.executable, ["-c", "import time;time.sleep(60)"])
        self.assertIsNone(j.wait(20))
        self.assertEqual(j.accounting()["active_processes"], 1)
        j.terminate()
        self.assertTrue(j.wait_empty(5000))

    def test_close_cleans_live_job_and_is_idempotent(self):
        j = self.job()
        j.start(sys.executable, ["-c", "import time;time.sleep(60)"])
        j.close()
        j.close()
        with self.assertRaises(JobError):
            j.accounting()

    def test_invalid_configuration_rejected(self):
        for opts in ({"max_processes":0},{"memory_bytes":1},{"cpu_percent":0},{"cpu_percent":101}):
            with self.assertRaises((ValueError,JobError)):
                Job(self.root,**opts)

    def test_no_second_launch(self):
        j = self.job()
        j.start(sys.executable, ["-c", "pass"])
        self.assertEqual(j.wait(10000),0)
        with self.assertRaises(JobError):
            j.start(sys.executable, ["-c", "pass"])

    def test_environment_is_minimal(self):
        os.environ["MVC_TEST_SECRET"]="not-for-child"
        self.addCleanup(os.environ.pop,"MVC_TEST_SECRET",None)
        j=self.job()
        j.start(sys.executable, ["-c","import os;assert 'MVC_TEST_SECRET' not in os.environ"])
        self.assertEqual(j.wait(10000),0)

if __name__ == "__main__":
    unittest.main(verbosity=2)
