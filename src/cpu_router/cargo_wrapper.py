"""Cargo integration boundary: remote admitted work, explicit local passthrough."""

from __future__ import annotations

import base64
import gzip
import hashlib
import json
import os
import subprocess
import sys
import time
import tomllib
import uuid
from pathlib import Path, PurePosixPath
from typing import NoReturn

from .client import dispatch, local_node
from .config import Config, SourceTree, load_config
from .protocol import ELF_MACHINES
from .snapshot import (
    build_snapshot_with_siblings,
    excluded_path,
    git_snapshot,
    read_regular_file_no_follow,
    sibling_tree_digest,
    validate_cargo_request,
    validate_relative_path,
)

TARGET_ARCHITECTURES = {
    "x86_64-unknown-linux-gnu": "x86_64",
    "aarch64-unknown-linux-gnu": "aarch64",
}
REMOTE_ACTIONS = {"check", "test", "build"}
# Tauri commands may depend on local application and frontend tooling, so they
# are intentionally excluded from the remote Cargo job protocol.
LOCAL_ONLY_SUBCOMMANDS = {"tauri"}
RETRY_DELAYS = (0.0, 0.25, 0.5, 1.0, 2.0, 4.0)


def passthrough(config: Config, arguments: list[str], reason: str) -> NoReturn:
    print(f"[cpu-router] local Cargo: {reason}", file=sys.stderr)
    if not config.real_cargo.is_file():
        raise SystemExit(f"real Cargo is unavailable: {config.real_cargo}")
    environment = os.environ.copy()
    sibling_rustc = config.real_cargo.with_name("rustc")
    if sibling_rustc.is_file():
        # A directly invoked rustup toolchain Cargo otherwise launches the
        # ambient rustc proxy, which can honor a dependency-local toolchain
        # override and pair a new Cargo with an incompatible old compiler.
        environment["RUSTC"] = str(sibling_rustc)
    os.execve(
        config.real_cargo,
        [str(config.real_cargo), *arguments],
        environment,
    )


def requested_architecture(arguments: list[str]) -> tuple[str, list[str], str | None]:
    target = None
    stripped: list[str] = []
    index = 0
    while index < len(arguments):
        value = arguments[index]
        if value == "--target":
            if index + 1 >= len(arguments) or target is not None:
                raise ValueError("invalid or duplicate --target")
            target = arguments[index + 1]
            index += 2
            continue
        if value.startswith("--target="):
            if target is not None:
                raise ValueError("duplicate --target")
            target = value.split("=", 1)[1]
            index += 1
            continue
        stripped.append(value)
        index += 1
    if target is None:
        return "x86_64", stripped, None
    if target not in TARGET_ARCHITECTURES:
        raise ValueError(f"target is not an admitted native owner: {target}")
    return TARGET_ARCHITECTURES[target], stripped, target


def is_local_only_command(arguments: list[str]) -> bool:
    """Return whether Cargo's top-level command requires local execution."""
    return bool(arguments) and arguments[0] in LOCAL_ONLY_SUBCOMMANDS


def promote_artifact(
    root: Path, artifact: object, architecture: str, target: str | None
) -> Path:
    expected = {
        "name",
        "bytes",
        "sha256",
        "gzip_bytes",
        "gzip_sha256",
        "gzip_b64",
        "elf_machine",
    }
    if not isinstance(artifact, dict) or set(artifact) != expected:
        raise ValueError("invalid build artifact envelope")
    compressed = base64.b64decode(artifact["gzip_b64"], validate=True)
    if (
        len(compressed) != artifact["gzip_bytes"]
        or hashlib.sha256(compressed).hexdigest() != artifact["gzip_sha256"]
    ):
        raise ValueError("compressed artifact mismatch")
    data = gzip.decompress(compressed)
    if (
        len(data) != artifact["bytes"]
        or hashlib.sha256(data).hexdigest() != artifact["sha256"]
    ):
        raise ValueError("artifact mismatch")
    if (
        len(data) < 20
        or data[:4] != b"\x7fELF"
        or int.from_bytes(data[18:20], "little") != ELF_MACHINES[architecture]
    ):
        raise ValueError("artifact architecture mismatch")
    output_root = root / "target"
    if target:
        output_root /= target
    output = output_root / "release" / artifact["name"]
    output.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    temporary = output.with_name(output.name + ".cpu-router-new")
    with temporary.open("xb") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())
    temporary.chmod(0o755)
    temporary.replace(output)
    return output


def _path_values(value):
    """Yield every TOML value named `path`, including target/workspace dependency tables."""
    if isinstance(value, dict):
        for key, item in value.items():
            if key == "path" and isinstance(item, str):
                yield item
            else:
                yield from _path_values(item)
    elif isinstance(value, list):
        for item in value:
            yield from _path_values(item)


def _external_cargo_paths(root: Path, base_snapshot) -> set[Path]:
    external: set[Path] = set()
    for entry in base_snapshot.manifest:
        relative = entry["path"]
        if PurePosixPath(relative).name != "Cargo.toml":
            continue
        data, _ = read_regular_file_no_follow(root, validate_relative_path(relative))
        try:
            manifest = tomllib.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
            raise ValueError(f"Cargo manifest is not valid TOML: {relative}") from exc
        manifest_dir = root / PurePosixPath(relative).parent
        for path_value in _path_values(manifest):
            path = PurePosixPath(path_value)
            if path.is_absolute() or any(part == ".." for part in path.parts):
                candidate = (manifest_dir / Path(path_value)).resolve(strict=False)
                if not candidate.is_relative_to(root):
                    external.add(candidate)
    return external


def _resolve_source_tree(app_root: Path, tree: SourceTree) -> dict:
    source_root = (app_root / tree.path).resolve(strict=True)
    git_root = Path(subprocess.check_output(
        ["git", "-C", str(source_root), "rev-parse", "--show-toplevel"], text=True
    ).strip()).resolve(strict=True)
    if git_root != source_root:
        raise ValueError(f"source tree {tree.name} is not a Git root")
    head = subprocess.check_output(
        ["git", "-C", str(source_root), "rev-parse", "HEAD"], text=True
    ).strip()
    if head != tree.commit:
        raise ValueError(f"source tree {tree.name} commit does not match its pin")
    origin = subprocess.check_output(
        ["git", "-C", str(source_root), "remote", "get-url", "origin"], text=True
    ).strip()
    if origin != tree.origin:
        raise ValueError(f"source tree {tree.name} origin does not match its pin")
    status = subprocess.check_output([
        "git", "-C", str(source_root), "status", "--porcelain=v1", "--untracked-files=all"
    ])
    if status:
        raise ValueError(f"source tree {tree.name} is dirty")
    tracked = subprocess.check_output(["git", "-C", str(source_root), "ls-files", "-z"])
    candidates = [item for item in tracked.decode().split("\0") if item]
    files = sorted({
        item for item in candidates
        if any(item == prefix or item.startswith(prefix + "/") for prefix in tree.include)
        and not excluded_path(item)
    })
    missing = [prefix for prefix in tree.include if not any(
        item == prefix or item.startswith(prefix + "/") for item in files
    )]
    if missing:
        raise ValueError(f"source tree {tree.name} include prefixes are absent: {missing}")
    if not files:
        raise ValueError(f"source tree {tree.name} admits no files")
    digest = sibling_tree_digest(source_root, files)
    if digest != tree.tree_sha256:
        raise ValueError(f"source tree {tree.name} tree digest does not match its pin")
    return {"root": str(source_root), "files": files, "tree_sha256": tree.tree_sha256}


def _build_remote_snapshot(root: Path, config: Config):
    base = git_snapshot(root)
    external = _external_cargo_paths(root, base)
    siblings = {
        tree.name: _resolve_source_tree(root, tree) for tree in config.source_siblings
    }
    vendor = (
        None
        if config.vendor_source is None
        else _resolve_source_tree(root, config.vendor_source)
    )
    if external and not siblings:
        raise ValueError("external Cargo path dependencies require pinned source_siblings config")
    for target in external:
        covered = False
        for tree in config.source_siblings:
            source_root = (root / tree.path).resolve(strict=True)
            if target.is_relative_to(source_root):
                relative = target.relative_to(source_root).as_posix()
                if any(relative == prefix or relative.startswith(prefix + "/") for prefix in tree.include):
                    covered = True
                    break
        if not covered:
            raise ValueError(f"external Cargo path dependency is not covered by a pinned source: {target}")
    if siblings or vendor is not None:
        return build_snapshot_with_siblings(root, siblings, vendor=vendor)
    return base


def main() -> int:
    config = load_config()
    arguments = sys.argv[1:]
    if is_local_only_command(arguments):
        passthrough(
            config,
            arguments,
            "Tauri commands are intentionally excluded from the remote Cargo job protocol",
        )
    if not arguments or arguments[0] not in REMOTE_ACTIONS:
        passthrough(config, arguments, "subcommand is not an admitted remote action")
    action = arguments[0]
    try:
        architecture, cargo_arguments, target = requested_architecture(arguments[1:])
        validate_cargo_request(action, cargo_arguments)
    except ValueError as exc:
        passthrough(config, arguments, f"request outside remote contract ({exc})")
    node = config.nodes[architecture]
    if local_node() == node.node or os.environ.get("CPU_ROUTER_LOCAL") == "1":
        passthrough(
            config, arguments, "local execution explicitly selected or already on owner"
        )
    root_result = subprocess.run(
        ["git", "rev-parse", "--show-toplevel"],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    if root_result.returncode:
        print("[cpu-router] remote Cargo requires a Git worktree", file=sys.stderr)
        return 1
    root = Path(root_result.stdout.strip()).resolve(strict=True)
    try:
        snapshot = _build_remote_snapshot(root, config)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        print(f"[cpu-router] source admission failed: {exc}", file=sys.stderr)
        return 1
    value = {
        "snapshot": snapshot.envelope(),
        "action": action,
        "arguments": cargo_arguments,
        "toolchain": node.toolchain,
    }
    print(
        f"[cpu-router] {action} -> {node.node}; {len(snapshot.manifest)} files, snapshot {snapshot.manifest_sha256[:16]}",
        file=sys.stderr,
    )
    job_key = str(uuid.uuid4())
    receipt = response = path = None
    for delay in RETRY_DELAYS:
        if delay:
            time.sleep(delay)
        receipt, response, path = dispatch(
            config, architecture, "cargo-job", value, idempotency_key=job_key
        )
        if receipt["status"] not in {"busy", "in-progress"}:
            break
    assert receipt is not None and path is not None
    if (
        receipt["status"] != "verified-transport-identity-and-worker-module"
        or response is None
    ):
        print(
            f"[cpu-router] remote Cargo failed without local fallback; receipt: {path}",
            file=sys.stderr,
        )
        print(receipt.get("error", "unknown failure"), file=sys.stderr)
        return 1
    result = response["result"]
    if (
        result.get("manifest_sha256") != snapshot.manifest_sha256
        or result.get("archive_sha256") != snapshot.archive_sha256
    ):
        print("[cpu-router] remote source identity mismatch", file=sys.stderr)
        return 1
    if result.get("stdout_tail"):
        print(
            result["stdout_tail"],
            end="" if result["stdout_tail"].endswith("\n") else "\n",
        )
    if result.get("stderr_tail"):
        print(
            result["stderr_tail"],
            end="" if result["stderr_tail"].endswith("\n") else "\n",
            file=sys.stderr,
        )
    try:
        after = _build_remote_snapshot(root, config)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        print(f"[cpu-router] source re-binding failed: {exc}", file=sys.stderr)
        return 1
    if (
        after.manifest_sha256 != snapshot.manifest_sha256
        or after.archive_sha256 != snapshot.archive_sha256
    ):
        print("[cpu-router] admitted source changed during remote job", file=sys.stderr)
        return 1
    if action == "build":
        output = promote_artifact(root, result.get("artifact"), architecture, target)
        print(f"[cpu-router] verified artifact: {output}", file=sys.stderr)
    print(f"[cpu-router] verified receipt: {path}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
