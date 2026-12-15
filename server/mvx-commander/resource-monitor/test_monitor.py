import os
import sys
import time
import subprocess
import unittest
from monitor import HostMonitor, ProcessMonitor, MonitorError, cpu_percent, assess

class MonitorTests(unittest.TestCase):
    def test_cpu_delta_and_reset(self):
        self.assertAlmostEqual(cpu_percent(100, 150, 1000, 1100), 50)
        self.assertIsNone(cpu_percent(100, 99, 1000, 1100))
        self.assertIsNone(cpu_percent(100, 150, 1000, 1000))
        self.assertIsNone(cpu_percent(100, 250, 1000, 1100))

    def test_host_real_sample(self):
        m = HostMonitor()
        a = m.sample()
        time.sleep(.15)
        b = m.sample()
        self.assertGreater(a["memory_total_bytes"], 0)
        self.assertTrue(0 <= b["memory_used_bytes"] <= b["memory_total_bytes"])
        self.assertGreaterEqual(b["logical_cpus"], 1)
        self.assertIsNone(a["cpu_percent"])
        self.assertIsNotNone(b["cpu_percent"])
        self.assertTrue(0 <= b["cpu_percent"] <= 100)
        self.assertEqual(b["gpu"]["status"], "UNAVAILABLE")
        self.assertIsNone(b["gpu"]["utilization_percent"])

    def test_history_bound_and_copy(self):
        m = HostMonitor(history_size=2)
        for _ in range(3):
            m.sample()
            time.sleep(.05)
        h = m.history()
        self.assertEqual(len(h),2)
        h[0]["gpu"]["status"]="changed"
        self.assertEqual(m.history()[0]["gpu"]["status"],"UNAVAILABLE")

    def test_own_process_identity_memory_cpu(self):
        with ProcessMonitor(os.getpid()) as m:
            a = m.sample()
            sum(range(2000000))
            time.sleep(.1)
            b = m.sample()
            self.assertEqual(a["identity"],b["identity"])
            self.assertEqual(b["pid"],os.getpid())
            self.assertGreater(b["resident_bytes"],0)
            self.assertGreaterEqual(b["cpu_time_seconds"],a["cpu_time_seconds"])
            self.assertIsNone(a["cpu_percent_one_core"])
            self.assertGreaterEqual(b["cpu_percent_one_core"],0)

    def test_real_child_exit_does_not_follow_reused_pid(self):
        p = subprocess.Popen([sys.executable,"-c","import time;time.sleep(30)"])
        try:
            with ProcessMonitor(p.pid) as m:
                self.assertEqual(m.sample()["pid"],p.pid)
                p.terminate()
                p.wait(timeout=10)
                with self.assertRaises(MonitorError):
                    m.sample()
        finally:
            if p.poll() is None:
                p.kill()
                p.wait(timeout=5)

    def test_wrong_expected_identity_rejected(self):
        with self.assertRaises(MonitorError):
            ProcessMonitor(os.getpid(),expected_identity="incorrect")

    def test_close_is_idempotent(self):
        m=ProcessMonitor(os.getpid())
        m.close()
        m.close()
        with self.assertRaises(MonitorError):
            m.sample()

    def test_invalid_settings(self):
        for pid in (0,-1,True,"12"):
            with self.assertRaises(ValueError):
                ProcessMonitor(pid)
        for n in (0,1001,True):
            with self.assertRaises(ValueError):
                HostMonitor(history_size=n)

    def test_pressure_thresholds_and_unknown(self):
        self.assertEqual(assess({"cpu_percent":90,"memory_used_bytes":50,"memory_total_bytes":100})["state"],"PRESSURE")
        self.assertEqual(assess({"cpu_percent":30,"memory_used_bytes":90,"memory_total_bytes":100})["reasons"],["MEMORY"])
        self.assertEqual(assess({"cpu_percent":None,"memory_used_bytes":50,"memory_total_bytes":100})["state"],"UNKNOWN")
        self.assertEqual(assess({"cpu_percent":20,"memory_used_bytes":50,"memory_total_bytes":100})["state"],"NORMAL")

if __name__=="__main__":
    unittest.main(verbosity=2)
