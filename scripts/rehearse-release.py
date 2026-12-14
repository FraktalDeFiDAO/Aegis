#!/usr/bin/env python3
"""Offline release rehearsal, using only an isolated local bridge and fixture ID.

No store account, installed browser profile, registry registration, external
submission, or actual publisher identity is accessed. A passing report is not
production acceptance.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path, PurePosixPath
import queue
import re
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import urllib.error
import urllib.request
import zipfile

ROOT = Path(__file__).resolve().parents[1]
FIXTURE_ID = "abcdefghijklmnop" * 2
PNG_MAGIC = b"\x89PNG\r\n\x1a\n"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def verify_release(directory):
    files = {p.name for p in directory.iterdir() if p.is_file()}
    suffix = ".exe" if sys.platform == "win32" else ""
    expected = {"aegis" + suffix, "aegis-native-host" + suffix,
                "aegis-connector-chrome.zip", "aegis-connector-firefox.zip",
                "install-native-host.py", "INSTALL.md", "SHA256SUMS"}
    require(files == expected and all(p.is_file() and not p.is_symlink()
            for p in directory.iterdir()), "unexpected release inventory")
    entries = {}
    for line in (directory / "SHA256SUMS").read_text().splitlines():
        digest, sep, name = line.partition("  ")
        require(sep and re.fullmatch("[0-9a-f]{64}", digest)
                and name in expected - {"SHA256SUMS"} and name not in entries,
                "invalid checksum entry")
        entries[name] = digest
    require(set(entries) == expected - {"SHA256SUMS"}, "incomplete checksum inventory")
    for name, digest in entries.items():
        require(hashlib.sha256((directory / name).read_bytes()).hexdigest() == digest,
                "checksum mismatch: " + name)
    return entries


def verify_extension_archives(directory):
    spec = importlib.util.spec_from_file_location(
        "verify_package", ROOT / "scripts/verify-extension-package.py")
    verifier = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(verifier)
    chrome = verifier.verify(directory / "aegis-connector-chrome.zip")
    with zipfile.ZipFile(directory / "aegis-connector-firefox.zip") as archive:
        names = archive.namelist()
        require(len(names) == len(set(names)) and archive.testzip() is None,
                "Firefox archive has duplicates or invalid CRC")
        for name in names:
            part = PurePosixPath(name)
            require(not part.is_absolute() and ".." not in part.parts
                    and "\\" not in name and not any(p.startswith(".") for p in part.parts),
                    "unsafe Firefox archive entry")
        manifest = json.loads(archive.read("manifest.json"))
        require(manifest["manifest_version"] == 2 and manifest["version"] == chrome["version"],
                "Firefox manifest/version mismatch")
        refs = manifest["background"]["scripts"] + [
            manifest["browser_action"]["default_popup"], "popup.js"]
        refs += list(manifest["browser_action"]["default_icon"].values())
        for content in manifest["content_scripts"]:
            refs += content["js"]
        require(all(name in names and archive.read(name) for name in refs),
                "missing Firefox manifest asset")
    return {"version": chrome["version"], "firefox": "unsigned archive structure only"}


def review_store_documents(directory):
    docs = ROOT / "docs/chrome-web-store"
    listing = (docs / "README.md").read_text()
    policy = (docs / "privacy-policy.md").read_text()
    table = (docs / "permissions.md").read_text()
    with zipfile.ZipFile(directory / "aegis-connector-chrome.zip") as archive:
        manifest = json.loads(archive.read("manifest.json"))
    reviewed = set(re.findall(r"^\|\s*`?([^|`]+?)`?\s*\|", table, re.M))
    permissions = set(manifest["permissions"] + manifest.get("host_permissions", []))
    require(permissions <= reviewed, "missing documented permission rationale: " +
            ", ".join(sorted(permissions - reviewed)))
    require(manifest["name"] in listing and manifest["version"] in listing,
            "listing version/name mismatch")
    for term in ("cookies", "screenshots", "downstream", "deletion", "publisher"):
        require(term in policy.lower(), "privacy draft missing topic: " + term)
    img = (docs / "assets/screenshot-01.png").read_bytes()
    require(img.startswith(PNG_MAGIC) and img[12:16] == b"IHDR",
            "invalid screenshot header")
    width, height = struct.unpack(">II", img[16:24])
    require((width, height) == (1280, 800), "unexpected screenshot dimensions")
    return {"documented_permissions": sorted(permissions),
            "screenshot_dimensions": [width, height],
            "scope": "structural checks only; not legal, visual or store policy approval"}


def installer_dry_run(directory, fixture):
    binary = directory / ("aegis-native-host.exe" if sys.platform == "win32" else "aegis-native-host")
    install = fixture / "install"
    config = fixture / "config"
    result = subprocess.run([sys.executable, str(directory / "install-native-host.py"),
        "--browser", "chrome", "--extension-id", FIXTURE_ID, "--binary", str(binary),
        "--config-home", str(config), "--install-dir", str(install), "--dry-run"],
        check=True, capture_output=True, text=True, timeout=30)
    require(FIXTURE_ID in result.stdout and not install.exists() and not config.exists(),
            "installer dry-run did not preserve fixture directories")
    return {"fixture_extension_id": FIXTURE_ID, "registered": False}


def read_frame(stream):
    raw = stream.read(4)
    require(len(raw) == 4, "native host exited before a complete header")
    size, = struct.unpack("=I", raw)
    require(0 < size <= 65536, "invalid native response size")
    body = stream.read(size)
    require(len(body) == size, "incomplete native response")
    return json.loads(body)


def native_smoke(directory, fixture):
    binary = directory / ("aegis-native-host.exe" if sys.platform == "win32" else "aegis-native-host")
    config = fixture / "native-config"
    env = dict(os.environ, XDG_CONFIG_HOME=str(config))
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    results = queue.Queue()
    proc = subprocess.Popen([str(binary)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, env=env, cwd=fixture)
    def reader():
        try:
            results.put(read_frame(proc.stdout))
        except Exception:
            results.put(None)
    worker = threading.Thread(target=reader, daemon=True)
    try:
        worker.start()
        message = json.dumps({"type": "start", "port": port}).encode()
        proc.stdin.write(struct.pack("=I", len(message)) + message)
        proc.stdin.flush()
        response = results.get(timeout=20)
        require(response and response.get("type") == "ready"
                and response.get("host") == "127.0.0.1"
                and not response.get("reused") and response.get("token"),
                "native host did not start a fresh fixture bridge")
        state = config / "aegis/connector/runtime.json"
        require(state.is_file(), "native bridge discovery state missing")
        url = "http://127.0.0.1:" + str(int(response["port"]))
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(url + "/health", timeout=5) as res:
            health = json.load(res)
        require(health.get("status") == "waiting_for_extension"
                and health.get("extensionConnected") is False, "unexpected bridge state")
        try:
            with opener.open(url + "/info", timeout=5):
                raise ValueError("unauthenticated info unexpectedly succeeded")
        except urllib.error.HTTPError as exc:
            require(exc.code == 401, "unexpected unauthenticated status")
            exc.close()
        req = urllib.request.Request(url + "/info",
            headers={"Authorization": "Bearer " + response["token"]})
        with opener.open(req, timeout=5) as res:
            info = json.load(res)
        require(info.get("protocolVersion") == health.get("protocolVersion"),
                "authenticated info inconsistent")
        proc.stdin.close()
        require(proc.wait(timeout=15) == 0, "native host shutdown failed")
        require(not state.exists(), "native bridge discovery state remained after shutdown")
        return {"native_stdio": "passed", "local_auth": "passed", "owned_shutdown": "passed",
                "real_browser_registration": False}
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=10)
        if not proc.stdin.closed:
            proc.stdin.close()
        worker.join(timeout=2)
        proc.stdout.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--release-root", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    report = {"kind": "non-publishing release rehearsal", "platform": sys.platform,
              "commit": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
              "checks": {}, "manual_acceptance": {
                  "store_assigned_id": "not verified", "live_store_install": "not verified",
                  "publisher_identity": "not verified", "legal_review": "not verified",
                  "human_screenshot_review": "not verified", "firefox_live": "not verified",
                  "browser_native_registration": "not verified", "windows_acl": "not verified",
                  "branch_protection": "not verified", "public_submission": "not performed"}}
    args.report.parent.mkdir(parents=True, exist_ok=True)
    try:
        candidates = list(args.release_root.glob("aegis-connector-*"))
        require(len(candidates) == 1 and candidates[0].is_dir(), "expected one release directory")
        directory = candidates[0].resolve()
        with tempfile.TemporaryDirectory(prefix="aegis-rehearsal-") as temporary:
            fixture = Path(temporary).resolve()
            checks = [("checksums", lambda: verify_release(directory)),
                      ("extension_archives", lambda: verify_extension_archives(directory)),
                      ("store_document_structure", lambda: review_store_documents(directory)),
                      ("installer_dry_run", lambda: installer_dry_run(directory, fixture)),
                      ("native_host_process", lambda: native_smoke(directory, fixture))]
            for name, check in checks:
                try:
                    report["checks"][name] = {"status": "passed", "evidence": check()}
                except Exception as exc:
                    report["checks"][name] = {"status": "failed", "error_type": type(exc).__name__}
                    # Do not print process output, credentials, or discovery data.
                    print("FAILED:", name, type(exc).__name__, file=sys.stderr)
        return int(any(c["status"] != "passed" for c in report["checks"].values()))
    finally:
        args.report.write_text(json.dumps(report, indent=2) + "\n")
        print("Rehearsal report:", args.report)


if __name__ == "__main__":
    sys.exit(main())
