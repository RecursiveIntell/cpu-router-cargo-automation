"""Production admission tests for external Cargo path dependencies.

These tests exercise cargo_wrapper._build_remote_snapshot, the exact helper now called by
cargo_wrapper.main, rather than only testing a snapshot constructor in isolation.
"""

import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from cpu_router import cargo_wrapper, config, snapshot, worker


def _git(cwd: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(cwd), *args], check=True, capture_output=True, text=True
    ).stdout.strip()


def _commit_repo(root: Path, origin: str) -> str:
    _git(root, "init", "-q")
    _git(root, "add", ".")
    _git(root, "-c", "user.email=test@example.invalid", "-c", "user.name=test", "commit", "-qm", "fixture")
    _git(root, "remote", "add", "origin", origin)
    return _git(root, "rev-parse", "HEAD")


def _toy_workspace(parent: Path):
    libraries = parent / "Libraries"
    helper = libraries / "helper"
    (helper / "src").mkdir(parents=True)
    (helper / "Cargo.toml").write_text(
        '[package]\nname="helper"\nversion="0.1.0"\nedition="2021"\n'
    )
    (helper / "src/lib.rs").write_text("pub fn answer() -> u32 { 42 }\n")
    libraries_sha = _commit_repo(libraries, "https://example.invalid/RecursiveIntell/Libraries.git")

    app = parent / "app"
    (app / "src").mkdir(parents=True)
    (app / "Cargo.toml").write_text(
        '[package]\nname="app"\nversion="0.1.0"\nedition="2021"\n'
        '[dependencies]\nhelper={path="../Libraries/helper"}\n'
    )
    (app / "Cargo.lock").write_text(
        'version = 4\n\n[[package]]\nname = "app"\nversion = "0.1.0"\n'
        'dependencies = ["helper"]\n\n[[package]]\nname = "helper"\nversion = "0.1.0"\n'
    )
    (app / "src/main.rs").write_text("fn main() { assert_eq!(helper::answer(), 42); }\n")
    _commit_repo(app, "https://example.invalid/RecursiveIntell/app.git")

    files = sorted(
        p.relative_to(libraries).as_posix()
        for p in libraries.rglob("*")
        if p.is_file() and ".git" not in p.parts
    )
    tree_sha = snapshot.sibling_tree_digest(libraries, files)
    source = config.SourceTree(
        name="Libraries",
        path="../Libraries",
        origin="https://example.invalid/RecursiveIntell/Libraries.git",
        commit=libraries_sha,
        include=("helper",),
        tree_sha256=tree_sha,
    )
    settings = config.Config(
        receipt_dir=parent / "receipts",
        real_cargo=Path("/usr/bin/cargo"),
        nodes={},
        source_siblings=(source,),
    )
    return app, libraries, settings


class ProductionSourceAdmissionTests(unittest.TestCase):
    def _vendor_workspace(self, parent: Path):
        vendor = parent / "cargo-vendor"
        crate = vendor / "left-pad-1.0.0"
        (crate / "src").mkdir(parents=True)
        cargo_toml = b'''[package]
name="left-pad"
version="1.0.0"
edition="2021"
'''
        lib_rs = b"pub fn pad() -> usize { 7 }\n"
        package_checksum = hashlib.sha256(b"fixture crate archive").hexdigest()
        (crate / "Cargo.toml").write_bytes(cargo_toml)
        (crate / "src/lib.rs").write_bytes(lib_rs)
        checksum = {
            "files": {
                "Cargo.toml": hashlib.sha256(cargo_toml).hexdigest(),
                "src/lib.rs": hashlib.sha256(lib_rs).hexdigest(),
            },
            "package": package_checksum,
        }
        (crate / ".cargo-checksum.json").write_text(json.dumps(checksum, sort_keys=True))
        vendor_sha = _commit_repo(vendor, "https://example.invalid/RecursiveIntell/cargo-vendor.git")

        app = parent / "vendor-app"
        (app / "src").mkdir(parents=True)
        (app / "Cargo.toml").write_text('''[package]
name="vendor-app"
version="0.1.0"
edition="2021"
[dependencies]
left-pad="1.0.0"
''')
        (app / "Cargo.lock").write_text(f'''version = 4

[[package]]
name = "vendor-app"
version = "0.1.0"
dependencies = ["left-pad"]

[[package]]
name = "left-pad"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "{package_checksum}"
''')
        (app / "src/main.rs").write_text("fn main() { assert_eq!(left_pad::pad(), 7); }\n")
        _commit_repo(app, "https://example.invalid/RecursiveIntell/vendor-app.git")
        files = sorted(p.relative_to(vendor).as_posix() for p in vendor.rglob("*") if p.is_file() and ".git" not in p.parts)
        source = config.SourceTree(
            name="cargo-vendor", path="../cargo-vendor",
            origin="https://example.invalid/RecursiveIntell/cargo-vendor.git",
            commit=vendor_sha, include=("left-pad-1.0.0",),
            tree_sha256=snapshot.sibling_tree_digest(vendor, files),
        )
        return app, config.Config(parent / "receipts", Path("/usr/bin/cargo"), {}, vendor_source=source)

    def test_vendor_snapshot_builds_registry_dependency_offline(self):
        cargo = shutil.which("cargo")
        if cargo is None:
            self.skipTest("Cargo is unavailable")
        with tempfile.TemporaryDirectory() as tmp:
            app, settings = self._vendor_workspace(Path(tmp))
            admitted = cargo_wrapper._build_remote_snapshot(app, settings)
            source = Path(tmp) / "extracted"
            result = snapshot.verify_and_extract(admitted.envelope(), source)
            cargo_home = Path(tmp) / "cargo-home"
            cargo_home.mkdir()
            worker.configure_vendor_source(cargo_home, source, result["vendor_root"])
            env = os.environ.copy()
            env.update({
                "CARGO_HOME": str(cargo_home),
                "CARGO_TARGET_DIR": str(Path(tmp) / "target"),
                "CARGO_NET_OFFLINE": "true",
                "CPU_ROUTER_LOCAL": "1",
            })
            proc = subprocess.run(
                [cargo, "check", "--locked", "--offline"],
                cwd=source / result["cargo_root"], env=env,
                capture_output=True, text=True, timeout=180,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr[-4000:])

    def test_external_path_dependency_is_refused_without_source_pin(self):
        with tempfile.TemporaryDirectory() as tmp:
            app, _libraries, settings = _toy_workspace(Path(tmp))
            settings = config.Config(settings.receipt_dir, settings.real_cargo, {})
            with self.assertRaisesRegex(ValueError, "require pinned source_siblings"):
                cargo_wrapper._build_remote_snapshot(app, settings)

    def test_pinned_sibling_is_in_production_snapshot_and_keeps_relative_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            app, _libraries, settings = _toy_workspace(Path(tmp))
            built = cargo_wrapper._build_remote_snapshot(app, settings)
            with tempfile.TemporaryDirectory() as output:
                extracted = Path(output) / "source"
                result = snapshot.verify_and_extract(built.envelope(), extracted)
                cargo_root = extracted / result["cargo_root"]
                resolved = (cargo_root / "../Libraries/helper/Cargo.toml").resolve()
                self.assertEqual(resolved, extracted / "_workspace/Libraries/helper/Cargo.toml")
                self.assertTrue(resolved.is_file())

    def test_main_dispatches_the_sibling_aware_snapshot(self):
        with tempfile.TemporaryDirectory() as tmp:
            app, _libraries, base = _toy_workspace(Path(tmp))
            node = config.Node(
                architecture="x86_64", node="owner", host="owner.invalid", port=22,
                user="builder", identity_file=Path(tmp) / "key",
                known_hosts_file=Path(tmp) / "known_hosts", toolchain="pinned",
                expected_worker_sha256="a" * 64,
            )
            settings = config.Config(
                receipt_dir=Path(tmp) / "receipts", real_cargo=Path(tmp) / "cargo",
                nodes={"x86_64": node}, source_siblings=base.source_siblings,
            )
            captured = {}
            real_run = subprocess.run

            def dispatch(_config, _architecture, _task, value, **_kwargs):
                captured["value"] = value
                envelope = value["snapshot"]
                result = {
                    "manifest_sha256": envelope["manifest_sha256"],
                    "archive_sha256": envelope["archive_sha256"],
                    "stdout_tail": "",
                    "stderr_tail": "",
                }
                return (
                    {"status": "verified-transport-identity-and-worker-module"},
                    {"result": result},
                    Path(tmp) / "receipt.json",
                )

            def route_run(command, *args, **kwargs):
                if command == ["git", "rev-parse", "--show-toplevel"]:
                    return SimpleNamespace(returncode=0, stdout=str(app))
                return real_run(command, *args, **kwargs)

            with (
                mock.patch("cpu_router.cargo_wrapper.load_config", return_value=settings),
                mock.patch("cpu_router.cargo_wrapper.local_node", return_value="client"),
                mock.patch("cpu_router.cargo_wrapper.subprocess.run", side_effect=route_run),
                mock.patch("cpu_router.cargo_wrapper.dispatch", side_effect=dispatch),
                mock.patch("cpu_router.cargo_wrapper.sys.argv", ["cpu-cargo", "check"]),
            ):
                self.assertEqual(cargo_wrapper.main(), 0)

            envelope = captured["value"]["snapshot"]
            paths = {entry["path"] for entry in envelope["manifest"]}
            self.assertIn("_workspace/Libraries/helper/Cargo.toml", paths)
            self.assertEqual(envelope["provenance"]["cargo_root"], "_workspace/app")

    def test_main_rebinds_sibling_after_remote_job_and_refuses_changed_source(self):
        with tempfile.TemporaryDirectory() as tmp:
            app, libraries, base = _toy_workspace(Path(tmp))
            node = config.Node(
                architecture="x86_64", node="owner", host="owner.invalid", port=22,
                user="builder", identity_file=Path(tmp) / "key",
                known_hosts_file=Path(tmp) / "known_hosts", toolchain="pinned",
                expected_worker_sha256="a" * 64,
            )
            settings = config.Config(
                receipt_dir=Path(tmp) / "receipts", real_cargo=Path(tmp) / "cargo",
                nodes={"x86_64": node}, source_siblings=base.source_siblings,
            )
            real_run = subprocess.run

            def dispatch(_config, _architecture, _task, value, **_kwargs):
                envelope = value["snapshot"]
                (libraries / "helper/src/lib.rs").write_text("pub fn changed() {}\n")
                result = {
                    "manifest_sha256": envelope["manifest_sha256"],
                    "archive_sha256": envelope["archive_sha256"],
                    "stdout_tail": "",
                    "stderr_tail": "",
                }
                return (
                    {"status": "verified-transport-identity-and-worker-module"},
                    {"result": result},
                    Path(tmp) / "receipt.json",
                )

            def route_run(command, *args, **kwargs):
                if command == ["git", "rev-parse", "--show-toplevel"]:
                    return SimpleNamespace(returncode=0, stdout=str(app))
                return real_run(command, *args, **kwargs)

            with (
                mock.patch("cpu_router.cargo_wrapper.load_config", return_value=settings),
                mock.patch("cpu_router.cargo_wrapper.local_node", return_value="client"),
                mock.patch("cpu_router.cargo_wrapper.subprocess.run", side_effect=route_run),
                mock.patch("cpu_router.cargo_wrapper.dispatch", side_effect=dispatch),
                mock.patch("cpu_router.cargo_wrapper.sys.argv", ["cpu-cargo", "check"]),
            ):
                self.assertEqual(cargo_wrapper.main(), 1)

    def test_dirty_sibling_source_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            app, libraries, settings = _toy_workspace(Path(tmp))
            (libraries / "helper/src/lib.rs").write_text("pub fn changed() {}\n")
            with self.assertRaisesRegex(ValueError, "is dirty"):
                cargo_wrapper._build_remote_snapshot(app, settings)


if __name__ == "__main__":
    unittest.main()
