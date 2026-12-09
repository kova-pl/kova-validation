"""VLD-F08 (KOV-1079): Content-Addressed Corpus Registry, Idempotent Importer & SQLite Index."""

from __future__ import annotations

import hashlib
import os
import sqlite3
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class CorpusEntry:
    sha256: str
    suite: str
    case_id: str
    validity: str  # valid | invalid | edge
    provenance: str
    license: str
    size_bytes: int


class CorpusCAS:
    """Content-addressed corpus store with atomic writes, SHA-256 verification, and SQLite metadata index."""

    def __init__(self, root_dir: Path) -> None:
        self.root_dir = root_dir
        self.objects_dir = root_dir / "objects"
        self.db_path = root_dir / "index.sqlite3"
        self.objects_dir.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _init_db(self) -> None:
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS corpus_entries (
                    sha256 TEXT NOT NULL,
                    suite TEXT NOT NULL,
                    case_id TEXT NOT NULL,
                    validity TEXT NOT NULL,
                    provenance TEXT NOT NULL,
                    license TEXT NOT NULL,
                    size_bytes INTEGER NOT NULL,
                    PRIMARY KEY (sha256, suite, case_id)
                )
                """
            )
            conn.commit()

    def _blob_path(self, digest: str) -> Path:
        return self.objects_dir / digest[:2] / digest

    def put_bytes(
        self,
        raw: bytes,
        *,
        suite: str,
        case_id: str,
        validity: str,
        provenance: str,
        license_spdx: str,
    ) -> CorpusEntry:
        digest = hashlib.sha256(raw).hexdigest()
        blob_path = self._blob_path(digest)
        blob_path.parent.mkdir(parents=True, exist_ok=True)

        if not blob_path.exists():
            fd, tmp_name = tempfile.mkstemp(dir=str(blob_path.parent), prefix=".tmp-")
            try:
                with os.fdopen(fd, "wb") as f:
                    f.write(raw)
                    f.flush()
                    os.fsync(f.fileno())
                os.replace(tmp_name, blob_path)
            except Exception:
                if os.path.exists(tmp_name):
                    os.unlink(tmp_name)
                raise

        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                """
                INSERT OR IGNORE INTO corpus_entries
                (sha256, suite, case_id, validity, provenance, license, size_bytes)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (digest, suite, case_id, validity, provenance, license_spdx, len(raw)),
            )
            conn.commit()

        return CorpusEntry(
            sha256=digest,
            suite=suite,
            case_id=case_id,
            validity=validity,
            provenance=provenance,
            license=license_spdx,
            size_bytes=len(raw),
        )

    def get_bytes(self, digest: str) -> bytes:
        blob_path = self._blob_path(digest)
        if not blob_path.is_file():
            raise FileNotFoundError(f"corpus blob missing: {digest}")
        raw = blob_path.read_bytes()
        actual = hashlib.sha256(raw).hexdigest()
        if actual != digest:
            raise ValueError(
                f"corpus blob corruption detected (fail-closed): expected {digest}, got {actual}"
            )
        return raw

    def import_json_corpus_file(self, corpus_file: Path) -> list[CorpusEntry]:
        import json

        doc: dict[str, Any] = json.loads(corpus_file.read_text(encoding="utf-8"))
        suite = doc["suite"]
        provenance = doc["provenance"]
        license_spdx = doc["license"]
        entries: list[CorpusEntry] = []
        for item in doc["cases"]:
            raw = bytes.fromhex(item["input_hex"])
            entry = self.put_bytes(
                raw,
                suite=suite,
                case_id=item["case_id"],
                validity=item["validity"],
                provenance=provenance,
                license_spdx=license_spdx,
            )
            entries.append(entry)
        return entries

    def list_entries(self, *, suite: str | None = None) -> list[CorpusEntry]:
        with sqlite3.connect(self.db_path) as conn:
            if suite is not None:
                rows = conn.execute(
                    "SELECT sha256, suite, case_id, validity, provenance, license, size_bytes "
                    "FROM corpus_entries WHERE suite = ? ORDER BY case_id",
                    (suite,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT sha256, suite, case_id, validity, provenance, license, size_bytes "
                    "FROM corpus_entries ORDER BY suite, case_id"
                ).fetchall()
        return [CorpusEntry(*row) for row in rows]
