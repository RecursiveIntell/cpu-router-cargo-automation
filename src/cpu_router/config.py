"""Strict client configuration loading."""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from .protocol import ELF_MACHINES, SHA256_RE


@dataclass(frozen=True)
class Node:
    architecture: str
    node: str
    host: str
    port: int
    user: str
    identity_file: Path
    known_hosts_file: Path
    toolchain: str
    expected_worker_sha256: str


@dataclass(frozen=True)
class SourceTree:
    name: str
    path: str
    origin: str
    commit: str
    include: tuple[str, ...]
    tree_sha256: str


@dataclass(frozen=True)
class Config:
    receipt_dir: Path
    real_cargo: Path
    nodes: dict[str, Node]
    source_siblings: tuple[SourceTree, ...] = ()
    vendor_source: SourceTree | None = None


def expanded(value: str) -> Path:
    return Path(os.path.expandvars(os.path.expanduser(value))).resolve()


def _parse_source_tree(value: object, *, sibling: bool) -> SourceTree:
    expected = {"name", "path", "origin", "commit", "include", "tree_sha256"}
    if not isinstance(value, dict) or set(value) != expected:
        raise ValueError("source tree keys must be name, path, origin, commit, include, tree_sha256")
    name, path, origin, commit, include, digest = (
        value["name"], value["path"], value["origin"], value["commit"], value["include"], value["tree_sha256"]
    )
    if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", name):
        raise ValueError("source tree name is invalid")
    if not isinstance(path, str) or len(path) > 512:
        raise ValueError("source tree path is invalid")
    parsed = PurePosixPath(path)
    if parsed.is_absolute() or str(parsed) != path:
        raise ValueError("source tree path must be normalized and relative")
    if parsed.parts != ("..", name):
        kind = "sibling" if sibling else "vendor"
        raise ValueError(f"{kind} path must be exactly ../<name>")
    if not isinstance(origin, str) or not origin.startswith("https://") or "@" in origin:
        raise ValueError("source tree origin must be an HTTPS URL without credentials")
    if not isinstance(commit, str) or not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError("source tree commit must be a full lowercase Git SHA")
    if not isinstance(digest, str) or not SHA256_RE.fullmatch(digest):
        raise ValueError("source tree digest must be a SHA-256")
    if not isinstance(include, list) or not include:
        raise ValueError("source tree include must be a non-empty list")
    includes = []
    for item in include:
        if not isinstance(item, str) or not item:
            raise ValueError("source tree include path is invalid")
        rel = PurePosixPath(item)
        if rel.is_absolute() or str(rel) != item or any(part in (".", "..") for part in rel.parts):
            raise ValueError("source tree include paths must be normalized and relative")
        includes.append(item)
    if len(set(includes)) != len(includes):
        raise ValueError("source tree include paths must be unique")
    return SourceTree(name, path, origin, commit, tuple(sorted(includes)), digest)


def load_config(path: Path | None = None) -> Config:
    selected = (
        path
        or Path(
            os.environ.get("CPU_ROUTER_CONFIG", "~/.config/cpu-router/config.json")
        ).expanduser()
    )
    raw = json.loads(selected.read_text())
    required = {"receipt_dir", "real_cargo", "nodes"}
    optional = {"source_siblings", "vendor_source"}
    if not isinstance(raw, dict) or not required.issubset(raw) or set(raw) - required - optional:
        raise ValueError("config keys must be receipt_dir, real_cargo, nodes, and optional source declarations")
    if not isinstance(raw["nodes"], dict) or set(raw["nodes"]) != set(ELF_MACHINES):
        raise ValueError("config must define exactly x86_64 and aarch64 nodes")
    nodes: dict[str, Node] = {}
    expected = {
        "node",
        "host",
        "port",
        "user",
        "identity_file",
        "known_hosts_file",
        "toolchain",
        "expected_worker_sha256",
    }
    for architecture, value in raw["nodes"].items():
        if not isinstance(value, dict) or set(value) != expected:
            raise ValueError(f"{architecture} node keys do not match the contract")
        for field in ("node", "host", "user", "toolchain"):
            if (
                not isinstance(value[field], str)
                or not value[field]
                or len(value[field]) > 255
            ):
                raise ValueError(f"{architecture}.{field} is invalid")
        if type(value["port"]) is not int or not 1 <= value["port"] <= 65535:
            raise ValueError(f"{architecture}.port is invalid")
        if not isinstance(
            value["expected_worker_sha256"], str
        ) or not SHA256_RE.fullmatch(value["expected_worker_sha256"]):
            raise ValueError(f"{architecture}.expected_worker_sha256 is invalid")
        nodes[architecture] = Node(
            architecture=architecture,
            node=value["node"],
            host=value["host"],
            port=value["port"],
            user=value["user"],
            identity_file=expanded(value["identity_file"]),
            known_hosts_file=expanded(value["known_hosts_file"]),
            toolchain=value["toolchain"],
            expected_worker_sha256=value["expected_worker_sha256"],
        )
    sibling_values = raw.get("source_siblings", [])
    if not isinstance(sibling_values, list):
        raise ValueError("source_siblings must be a list")
    source_siblings = tuple(_parse_source_tree(item, sibling=True) for item in sibling_values)
    if len({item.name for item in source_siblings}) != len(source_siblings):
        raise ValueError("source_siblings names must be unique")
    vendor_value = raw.get("vendor_source")
    vendor_source = (
        None if vendor_value is None else _parse_source_tree(vendor_value, sibling=False)
    )
    return Config(
        receipt_dir=expanded(raw["receipt_dir"]),
        real_cargo=expanded(raw["real_cargo"]),
        nodes=nodes,
        source_siblings=source_siblings,
        vendor_source=vendor_source,
    )
