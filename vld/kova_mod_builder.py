"""Cached Kova module-mode (`mod.kova` + `src/main.kova`) native harness builder.

Compiles `.kova` harness sources inside an isolated `Mod {}` package directory
so subpackage namespaces (`std.encoding.bases`, `std.bytes.bytesize`,
`std.unicode.properties`, `std.crypto.ed25519`, etc.) resolve without flat
single-file `E0200` symbol collisions, and caches compiled binaries by
`(kova_binary_stat_or_sha, harness_sha256)` under `/tmp/vld-kova-bin-cache`.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import tempfile
from pathlib import Path


def build_cached_kova_mod_harness(
    kova_bin: str | Path,
    harness_src: Path,
    *,
    mod_name: str,
    timeout_s: float = 150.0,
) -> Path:
    """Compile `harness_src` in `Mod {}` package mode or return cached binary."""
    kova_path = Path(kova_bin).resolve()
    src_bytes = harness_src.read_bytes()
    st = kova_path.stat()
    key_raw = f"{kova_path}:{st.st_size}:{st.st_mtime_ns}:{mod_name}:".encode("utf-8") + src_bytes
    cache_key = hashlib.sha256(key_raw).hexdigest()[:24]

    cache_root = Path(tempfile.gettempdir()) / "vld-kova-bin-cache"
    cache_root.mkdir(parents=True, exist_ok=True)
    cached_bin = cache_root / f"{mod_name}_{cache_key}"
    if cached_bin.is_file() and os.access(cached_bin, os.X_OK):
        return cached_bin

    global_cache = Path(tempfile.gettempdir()) / "vld-kova-global-cache"
    global_cache.mkdir(parents=True, exist_ok=True)

    tmp_build = Path(tempfile.mkdtemp(prefix=f"vld-build-{mod_name}-"))
    try:
        (tmp_build / "src").mkdir(parents=True, exist_ok=True)
        (tmp_build / "mod.kova").write_text(
            f'pub const mod_info = Mod {{\n'
            f'    name: "{mod_name}",\n'
            f'    version: "0.1.0",\n'
            f'    kova: "0.4.5",\n'
            f'    capabilities: [.fs, .env, .ffi, .unsafe],\n'
            f'}}\n',
            encoding="utf-8",
        )
        (tmp_build / "src" / "main.kova").write_bytes(src_bytes)
        tmp_out = cache_root / f".tmp_{mod_name}_{os.getpid()}"
        proc = subprocess.run(
            [
                str(kova_path),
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
        tmp_out.replace(cached_bin)
        return cached_bin
    finally:
        shutil.rmtree(tmp_build, ignore_errors=True)
