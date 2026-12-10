"""Tests for the auto-start installer (Startup folder + Scheduled Task).

Uses temp dirs / monkeypatched paths — never touches the real Startup folder
or registers a real scheduled task.
"""
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from cybershield.agent import installer


class InstallerTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        self._old = {
            "PROJECT_ROOT": installer.PROJECT_ROOT,
            "STARTUP_DIR": installer.STARTUP_DIR,
            "STARTUP_LINK": installer.STARTUP_LINK,
            "LAUNCHER_CMD": installer.LAUNCHER_CMD,
            "_TASK_CACHE": installer._TASK_CACHE,
        }
        installer.PROJECT_ROOT = root
        installer.STARTUP_DIR = root / "Startup"
        installer.STARTUP_LINK = installer.STARTUP_DIR / "CyberShieldAI.vbs"
        installer.LAUNCHER_CMD = root / "run_service.cmd"
        installer._TASK_CACHE = (False, 0.0)
        # fake project marker so install() doesn't refuse
        (root / "cybershield").mkdir()
        # never touch the real Task Scheduler from tests
        self._st = mock.patch.object(
            installer, "_run_schtasks", return_value=(1, "not found")
        )
        self._st.start()

    def tearDown(self):
        self._st.stop()
        for k, v in self._old.items():
            setattr(installer, k, v)
        self._tmp.cleanup()

    def test_install_creates_startup_entry_and_launcher(self):
        res = installer.install()
        self.assertTrue(res["ok"], res)
        self.assertTrue(installer.STARTUP_LINK.exists())
        self.assertTrue(installer.LAUNCHER_CMD.exists())
        self.assertTrue(installer.is_installed())
        st = installer.status()
        self.assertTrue(st["installed"])
        self.assertTrue(st["entry_exists"])
        self.assertFalse(st["task_installed"])  # task=False by default

    def test_uninstall_removes_everything(self):
        installer.install()
        res = installer.uninstall()
        self.assertTrue(res["ok"], res)
        self.assertFalse(installer.STARTUP_LINK.exists())
        self.assertFalse(installer.LAUNCHER_CMD.exists())
        self.assertFalse(installer.is_installed())

    def test_uninstall_when_nothing_installed(self):
        res = installer.uninstall()
        self.assertTrue(res["ok"], res)
        self.assertIn("Nothing", res["message"])

    def test_install_task_falls_back_when_schtasks_fails(self):
        with mock.patch.object(installer, "_run_schtasks", return_value=(1, "access denied")):
            res = installer.install(task=True)
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["task"], "fallback")
        self.assertIn("task_error", res)
        # Startup folder path still worked
        self.assertTrue(installer.STARTUP_LINK.exists())

    def test_install_task_registers_when_schtasks_ok(self):
        with mock.patch.object(installer, "_run_schtasks", return_value=(0, "success")):
            res = installer.install(task=True)
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["task"], "registered")
        self.assertEqual(res["task_name"], installer.TASK_NAME)

    def test_task_installed_queries_schtasks(self):
        with mock.patch.object(installer, "_run_schtasks", return_value=(0, "")) as run:
            self.assertTrue(installer.task_installed(refresh=True))
            run.assert_called_once()
            self.assertEqual(run.call_args[0][0][:2], ["/Query", "/TN"])

    def test_vbs_and_cmd_templates_render(self):
        vbs = installer.build_vbs_script()
        self.assertIn(str(installer.LAUNCHER_CMD), vbs)
        cmd = installer.build_cmd_script()
        self.assertIn("cybershield.agent.cli", cmd)


if __name__ == "__main__":
    unittest.main()
