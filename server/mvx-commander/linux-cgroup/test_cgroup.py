import os
import sys
import time
import tempfile
import subprocess
import unittest
from pathlib import Path
from unittest.mock import patch
from cgroup import Cgroup, CgroupError, validate_limits, gate_exec, write_control

class LocalTests(unittest.TestCase):
    def test_limit_validation(self):
        self.assertEqual(validate_limits(8, 64*1024*1024, 20), (8, 67108864, "20000 100000"))
        for values in [(0,67108864,20),(8,1,20),(8,67108864,0),(8,67108864,101),(True,67108864,20)]:
            with self.assertRaises(ValueError):
                validate_limits(*values)

    def test_non_cgroup_path_denied(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(CgroupError):
                Cgroup(Path(d))

    def test_unavailable_delegation_fails_closed(self):
        with patch("cgroup.verify_delegation", side_effect=CgroupError("CGROUP_DELEGATION_REQUIRED")):
            with self.assertRaisesRegex(CgroupError,"CGROUP_DELEGATION_REQUIRED"):
                Cgroup(Path("/sys/fs/cgroup"))

    def test_gate_requires_exact_release_byte(self):
        for byte in (b"", b"X"):
            r,w=os.pipe()
            try:
                os.write(w,byte)
                os.close(w)
                w=None
                with patch("os.execve") as execute:
                    self.assertEqual(gate_exec(r,sys.executable,["-c","pass"],{},Path.cwd()),125)
                    execute.assert_not_called()
            finally:
                if w is not None:
                    os.close(w)

    def test_gate_exec_only_after_release(self):
        r,w=os.pipe()
        os.write(w,b"G")
        os.close(w)
        with patch("os.execve",side_effect=OSError("test")) as execute:
            self.assertEqual(gate_exec(r,sys.executable,["-c","pass"],{},Path.cwd()),126)
            execute.assert_called_once_with(sys.executable,[sys.executable,"-c","pass"],{})

    def test_missing_control_is_not_created(self):
        with tempfile.TemporaryDirectory() as d:
            control=Path(d)/"cgroup.procs"
            with self.assertRaises(FileNotFoundError):
                write_control(control,123)
            self.assertFalse(control.exists())

    def test_real_bootstrap_release_and_eof(self):
        helper=Path(__file__).with_name("cgroup.py").resolve()
        for release,expected in ((b"G",0),(b"",125),(b"X",125)):
            with self.subTest(release=release), tempfile.TemporaryDirectory() as d:
                root=Path(d)
                marker=root/"launched"
                r,w=os.pipe()
                p=None
                try:
                    p=subprocess.Popen([sys.executable,"-I","-S",str(helper),
                        "--gate",str(r),sys.executable,str(root),"-c",
                        "from pathlib import Path;Path('launched').write_text('ok')"],
                        pass_fds=(r,),close_fds=True,env={})
                    os.close(r)
                    r=None
                    time.sleep(.1)
                    self.assertIsNone(p.poll())
                    self.assertFalse(marker.exists())
                    if release:
                        os.write(w,release)
                    os.close(w)
                    w=None
                    self.assertEqual(p.wait(timeout=5),expected)
                    self.assertEqual(marker.exists(),release==b"G")
                finally:
                    if r is not None:
                        os.close(r)
                    if w is not None:
                        os.close(w)
                    if p is not None and p.poll() is None:
                        p.kill()
                        p.wait(timeout=5)

    def test_live_kernel_read_only_rejection(self):
        root=Path("/sys/fs/cgroup")
        if not root.exists() or not (os.statvfs(root).f_flag & os.ST_RDONLY):
            self.skipTest("requires read-only cgroup mount")
        with self.assertRaises(CgroupError):
            Cgroup(root)

@unittest.skipUnless(os.environ.get("MVC_TEST_CGROUP_ROOT"),"requires explicitly delegated writable cgroup v2 parent")
class LiveTests(unittest.TestCase):
    def setUp(self):
        self.root=Path(os.environ["MVC_TEST_CGROUP_ROOT"])
        self.workspace=tempfile.TemporaryDirectory()
        self.addCleanup(self.workspace.cleanup)

    def group(self, **kw):
        g=Cgroup(self.root,**kw)
        self.addCleanup(g.close)
        return g

    def test_kernel_limits_and_exit(self):
        g=self.group(max_processes=8,memory_bytes=64*1024*1024,cpu_percent=20)
        p=g.start(sys.executable,["-c","raise SystemExit(7)"],Path(self.workspace.name))
        self.assertEqual(p.wait(timeout=10),7)
        self.assertTrue(g.wait_empty(5000))
        self.assertEqual(g.accounting()["memory_max"],67108864)
        self.assertEqual(g.accounting()["cpu_max"],"20000 100000")
        self.assertEqual(g.accounting()["pids_max"],8)

    def test_descendants_killed(self):
        g=self.group()
        g.start(sys.executable,["-c","import subprocess,sys,time;subprocess.Popen([sys.executable,'-c','import time;time.sleep(30)']);time.sleep(30)"],Path(self.workspace.name))
        end=time.monotonic()+5
        while g.accounting()["pids_current"]<2 and time.monotonic()<end:
            time.sleep(.025)
        self.assertGreaterEqual(g.accounting()["pids_current"],2)
        g.terminate()
        self.assertTrue(g.wait_empty(5000))

    def test_memory_limit_denies_allocation(self):
        g=self.group(memory_bytes=64*1024*1024)
        p=g.start(sys.executable,["-c","a=bytearray(160*1024*1024)"],Path(self.workspace.name))
        self.assertNotEqual(p.wait(timeout=10),0)
        self.assertTrue(g.wait_empty(5000))

    def test_pid_limit_denies_child(self):
        g=self.group(max_processes=1)
        p=g.start(sys.executable,["-c","import subprocess,sys;subprocess.run([sys.executable,'-c','pass'],check=True)"],Path(self.workspace.name))
        self.assertNotEqual(p.wait(timeout=10),0)
        self.assertTrue(g.wait_empty(5000))

if __name__=="__main__":
    unittest.main(verbosity=2)
