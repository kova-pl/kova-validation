"""Content identity for cached native Kova builds."""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass
from pathlib import Path

from vld.toolchain_probe import compute_sha256_file, find_kova_sdk_root


def _digest(data: object) -> str:
    return hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()


def _tree_digest(root: Path, ancestors: frozenset[Path] = frozenset()) -> str:
    resolved = root.resolve()
    if resolved in ancestors:
        raise ValueError(f"cyclic SDK directory: {root}")
    children = {}
    for path in sorted(root.iterdir()):
        if path.is_dir():
            children[path.name] = _tree_digest(path, ancestors | {resolved})
        elif path.is_file():
            children[path.name] = compute_sha256_file(path)
    return _digest(children)


@dataclass(frozen=True)
class KovaBuildInputs:
    compiler: Path
    compiler_sha256: str
    sdk_inputs_sha256: str

    @classmethod
    def from_compiler(cls, compiler: Path) -> KovaBuildInputs:
        compiler = compiler.resolve()
        sdk = find_kova_sdk_root(compiler)
        roots = {compiler.parent.parent / "share" / "kova", compiler.parent}
        if sdk is not None:
            roots.add(sdk)
        overrides = {}
        for var in ("KEEL_INSTALLED_ROOT", "KEEL_SOURCE_ROOT"):
            if value := os.environ.get(var):
                root = Path(value).resolve()
                overrides[var] = str(root)
                roots.add(root)
        inputs = {}
        for root in sorted(roots):
            for name in ("std", "x", "sdk", "runtime", "kova_rt", "include", "lib"):
                path = root / name
                if path.is_dir():
                    inputs[str(path)] = _tree_digest(path)
            if root.is_dir():
                for path in sorted(root.glob("lib*.*")):
                    if path.is_file():
                        inputs[str(path)] = compute_sha256_file(path)
        for var in ("KOVA_STD_DIR", "KEEL_STD_DIR", "KEEL_BACKEND_RSP"):
            if value := os.environ.get(var):
                path = Path(value).resolve()
                overrides[var] = str(path)
                if path.is_dir():
                    inputs[str(path)] = _tree_digest(path)
                elif path.is_file():
                    inputs[str(path)] = compute_sha256_file(path)
        return cls(compiler, compute_sha256_file(compiler), _digest([inputs, overrides]))

    def metadata(self) -> dict[str, str]:
        return {
            "compiler_sha256": self.compiler_sha256,
            "sdk_inputs_sha256": self.sdk_inputs_sha256,
        }

    def cache_key(self, *recipe: object) -> str:
        return _digest([str(self.compiler), self.metadata(), recipe])
