"""Cached Kova module-mode (`mod.kova` + `src/main.kova`) native harness builder.

Compiles `.kova` harness sources inside an isolated `Mod {}` package directory
so subpackage namespaces (`std.encoding.bases`, `std.bytes.bytesize`,
`std.unicode.properties`, `std.crypto.ed25519`, etc.) resolve without flat
single-file `E0200` symbol collisions, and caches compiled binaries by
compiler, SDK and harness contents under `/tmp/vld-kova-bin-cache`.
"""

from __future__ import annotations

import hashlib
import os
import subprocess
import tempfile
from pathlib import Path

from vld.kova_build_inputs import KovaBuildInputs


def build_cached_kova_mod_harness(
    kova_bin: str | Path,
    harness_src: Path,
    *,
    mod_name: str,
    timeout_s: float = 150.0,
    build_inputs: KovaBuildInputs | None = None,
) -> Path:
    """Compile `harness_src` in `Mod {}` package mode or return cached binary."""
    inputs = build_inputs or KovaBuildInputs.from_compiler(Path(kova_bin))
    src_bytes = harness_src.read_bytes()
    mod_source = (
        f'pub const mod_info = Mod {{\n'
        f'    name: "{mod_name}",\n'
        f'    version: "0.1.0",\n'
        f'    kova: "0.4.5",\n'
        f'    capabilities: [.fs, .env, .ffi, .unsafe],\n'
        f'}}\n'
    )
    cache_key = inputs.cache_key(mod_source, hashlib.sha256(src_bytes).hexdigest())

    cache_root = Path(tempfile.gettempdir()) / "vld-kova-bin-cache"
    cache_root.mkdir(parents=True, exist_ok=True)
    cached_bin = cache_root / f"{mod_name}_{cache_key}"
    if cached_bin.is_file() and os.access(cached_bin, os.X_OK):
        return cached_bin

    global_cache = Path(tempfile.gettempdir()) / "vld-kova-global-cache" / inputs.cache_key()
    global_cache.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix=f"vld-build-{mod_name}-", dir=cache_root) as directory:
        tmp_build = Path(directory)
        (tmp_build / "src").mkdir()
        (tmp_build / "mod.kova").write_text(mod_source, encoding="utf-8")
        (tmp_build / "src" / "main.kova").write_bytes(src_bytes)
        tmp_out = tmp_build / "harness"
        proc = subprocess.run(
            [
                str(inputs.compiler),
                "build",
                "--global-cache-dir",
                str(global_cache),
                "-o",
                str(tmp_out),
            ],
            cwd=str(tmp_build),
            capture_output=True,
            text=True,
            timeout=timeout_s,
        )
        if proc.returncode != 0 or not tmp_out.is_file():
            raise RuntimeError(f"kova build ({mod_name}) failed: {proc.stderr.strip()}")
        tmp_out.chmod(0o755)
        inputs.verify_current()
        tmp_out.replace(cached_bin)
        return cached_bin
