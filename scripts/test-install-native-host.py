import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).with_name("install-native-host.py")
spec = importlib.util.spec_from_file_location("native_installer", SCRIPT)
installer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(installer)


class InstallerTests(unittest.TestCase):
    def test_install_discovers_id_and_limits_origin(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            extension = root / "extension"
            prefs = root / "config/BraveSoftware/Brave-Browser/Default/Preferences"
            prefs.parent.mkdir(parents=True)
            extension_id = "abcdefghijklmnop" * 2
            prefs.write_text(json.dumps({"extensions": {"settings": {extension_id: {"path": str(extension)}}}}))
            command = [sys.executable, str(SCRIPT), "--platform", "linux", "--config-home", str(root / "config"), "--install-dir", str(root / "bin"), "--binary", sys.executable, "--extension-dir", str(extension)]
            subprocess.run(command + ["--dry-run"], check=True, capture_output=True)
            self.assertFalse((root / "bin").exists())
            subprocess.run(command, check=True, capture_output=True)
            manifest = json.loads((prefs.parent.parent / "NativeMessagingHosts/com.aegis.bridge.json").read_text())
            self.assertEqual(manifest["allowed_origins"], [f"chrome-extension://{extension_id}/"])
            self.assertEqual(Path(manifest["path"]).resolve(), (root / "bin/aegis-native-host").resolve())
            if os.name != "nt":
                self.assertEqual((root / "bin/aegis-native-host").stat().st_mode & 0o777, 0o700)

    def test_atomic_install_preserves_destination_on_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            dest = root / "host"
            dest.write_bytes(b"original")
            def fail(stream):
                stream.write(b"partial")
                raise OSError("fixture failure")
            with self.assertRaises(OSError):
                installer.atomic_install(dest, 0o700, fail)
            self.assertEqual(dest.read_bytes(), b"original")
            self.assertEqual(list(root.iterdir()), [dest])

    def test_atomic_install_ignores_predictable_temp_name(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            dest = root / "host"
            unrelated = root / "host.tmp"
            unrelated.write_bytes(b"preserve")
            installer.atomic_install(dest, 0o700, lambda stream: stream.write(b"new"))
            self.assertEqual(dest.read_bytes(), b"new")
            self.assertEqual(unrelated.read_bytes(), b"preserve")

    def test_rejects_invalid_or_missing_id(self):
        with tempfile.TemporaryDirectory() as directory:
            command = [sys.executable, str(SCRIPT), "--config-home", directory, "--install-dir", str(Path(directory) / "bin"), "--binary", sys.executable]
            for extra in ([], ["--extension-id", "*"]):
                result = subprocess.run(command + extra, capture_output=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse((Path(directory) / "bin").exists())
    def test_macos_install_uses_application_support_manifest(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            extension_id = "abcdefghijklmnop" * 2
            command = [sys.executable, str(SCRIPT), "--platform", "darwin", "--browser", "chrome", "--extension-id", extension_id,
                       "--config-home", str(root / "config"), "--install-dir", str(root / "bin"), "--binary", sys.executable]
            subprocess.run(command, check=True, capture_output=True)
            manifest = json.loads((root / "config/Google/Chrome/NativeMessagingHosts/com.aegis.bridge.json").read_text())
            self.assertEqual(manifest["allowed_origins"], [f"chrome-extension://{extension_id}/"])
            self.assertEqual(Path(manifest["path"]).resolve(), (root / "bin/aegis-native-host").resolve())

    def test_windows_dry_run_reports_hkcu_and_executable(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            command = [sys.executable, str(SCRIPT), "--platform", "windows", "--browser", "chrome", "--extension-id", "abcdefghijklmnop" * 2,
                       "--config-home", str(root / "config"), "--install-dir", str(root / "bin"), "--binary", sys.executable, "--dry-run"]
            result = subprocess.run(command, check=True, capture_output=True, text=True)
            self.assertIn(r"Software\Google\Chrome\NativeMessagingHosts\com.aegis.bridge", result.stdout)
            self.assertIn("aegis-native-host.exe", result.stdout)
            self.assertFalse((root / "bin").exists())


if __name__ == "__main__":
    unittest.main()
