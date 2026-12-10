"""VLD-F04 (KOV-1075): Length-Prefixed Binary Worker Protocol & Process-Isolated Executor.

Frame wire layout (independent of JSON / Compress):
  - magic:       4 bytes  (b"KVLD")
  - version:     uint16   (big-endian, current = 1)
  - msg_type:    uint16   (big-endian)
  - req_id:      uint64   (big-endian)
  - payload_len: uint32   (big-endian, bounded by MAX_FRAME_BYTES)
  - payload:     raw bytes[payload_len]
"""

from __future__ import annotations

import os
import select
import signal
import struct
import subprocess
import time
from dataclasses import dataclass
from typing import BinaryIO, Sequence

FRAME_MAGIC = b"KVLD"
PROTOCOL_VERSION = 1
HEADER_STRUCT = struct.Struct("!4sHHQI")
HEADER_SIZE = HEADER_STRUCT.size  # 20 bytes
DEFAULT_MAX_FRAME_BYTES = 4 * 1024 * 1024  # 4 MiB

MSG_HELLO = 1
MSG_HELLO_ACK = 2
MSG_EXEC = 3
MSG_EXEC_RESULT = 4
MSG_RESET = 5
MSG_RESET_ACK = 6
MSG_SHUTDOWN = 7
MSG_ERROR = 8


class ProtocolError(Exception):
    """Raised on malformed frame, magic/version mismatch, or frame size violation."""


@dataclass(frozen=True)
class Frame:
    msg_type: int
    req_id: int
    payload: bytes
    version: int = PROTOCOL_VERSION

    def encode(self, max_frame_bytes: int = DEFAULT_MAX_FRAME_BYTES) -> bytes:
        if len(self.payload) > max_frame_bytes:
            raise ProtocolError(
                f"frame payload {len(self.payload)} exceeds limit {max_frame_bytes}"
            )
        header = HEADER_STRUCT.pack(
            FRAME_MAGIC,
            self.version,
            self.msg_type,
            self.req_id,
            len(self.payload),
        )
        return header + self.payload


def decode_frame_header(
    header_bytes: bytes, *, max_frame_bytes: int = DEFAULT_MAX_FRAME_BYTES
) -> tuple[int, int, int, int]:
    if len(header_bytes) != HEADER_SIZE:
        raise ProtocolError(f"truncated frame header: got {len(header_bytes)} bytes")
    magic, version, msg_type, req_id, payload_len = HEADER_STRUCT.unpack(header_bytes)
    if magic != FRAME_MAGIC:
        raise ProtocolError(f"invalid frame magic: {magic!r}")
    if version != PROTOCOL_VERSION:
        raise ProtocolError(
            f"unsupported protocol version: {version} (expected {PROTOCOL_VERSION})"
        )
    if payload_len > max_frame_bytes:
        raise ProtocolError(
            f"frame payload_len {payload_len} exceeds max_frame_bytes {max_frame_bytes}"
        )
    return version, msg_type, req_id, payload_len


def read_frame_blocking(
    stream: BinaryIO, *, max_frame_bytes: int = DEFAULT_MAX_FRAME_BYTES
) -> Frame | None:
    """Read a complete binary frame from a blocking stream (used inside workers)."""
    header = _read_exact_blocking(stream, HEADER_SIZE)
    if not header:
        return None
    version, msg_type, req_id, payload_len = decode_frame_header(
        header, max_frame_bytes=max_frame_bytes
    )
    payload = _read_exact_blocking(stream, payload_len) if payload_len > 0 else b""
    if len(payload) != payload_len:
        raise ProtocolError(
            f"truncated frame payload: expected {payload_len}, got {len(payload)}"
        )
    return Frame(msg_type=msg_type, req_id=req_id, payload=payload, version=version)


def _read_exact_blocking(stream: BinaryIO, n: int) -> bytes:
    chunks: list[bytes] = []
    remaining = n
    while remaining > 0:
        chunk = stream.read(remaining)
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _read_exact_fd(fd: int, n: int, deadline: float) -> bytes:
    chunks: list[bytes] = []
    remaining = n
    while remaining > 0:
        timeout = deadline - time.monotonic()
        if timeout <= 0:
            raise TimeoutError("worker frame read timed out")
        ready, _, _ = select.select([fd], [], [], timeout)
        if not ready:
            raise TimeoutError("worker frame read timed out")
        data = os.read(fd, remaining)
        if not data:
            break
        chunks.append(data)
        remaining -= len(data)
    return b"".join(chunks)


@dataclass(frozen=True)
class WorkerExecOutcome:
    outcome: str  # ok | reject | trap | crash | timeout | infra_error
    req_id: int
    payload: bytes
    error_detail: str | None = None
    elapsed_ms: float = 0.0


class IsolatedWorkerClient:
    """Manages an isolated subprocess worker over the binary length-prefixed frame protocol."""

    def __init__(
        self,
        command: Sequence[str],
        *,
        mode: str = "persistent",
        timeout_s: float = 2.0,
        startup_timeout_s: float = 15.0,
        max_frame_bytes: int = DEFAULT_MAX_FRAME_BYTES,
        env: dict[str, str] | None = None,
    ) -> None:
        if mode not in ("persistent", "batch"):
            raise ValueError(f"unsupported worker mode: {mode!r}")
        self.command = list(command)
        self.mode = mode
        self.timeout_s = timeout_s
        self.startup_timeout_s = max(timeout_s, startup_timeout_s)
        self.max_frame_bytes = max_frame_bytes
        self.env = env
        self._proc: subprocess.Popen[bytes] | None = None
        self._next_req_id = 1
        self.capabilities: tuple[str, ...] = ()

    def start(self) -> tuple[str, ...]:
        if self._proc is not None and self._proc.poll() is None:
            return self.capabilities
        self._proc = subprocess.Popen(
            self.command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
            env=self.env,
        )
        req_id = self._alloc_req_id()
        try:
            self._send_frame(Frame(msg_type=MSG_HELLO, req_id=req_id, payload=b"v1"))
            reply = self._recv_frame(deadline=time.monotonic() + self.startup_timeout_s)
        except (EOFError, BrokenPipeError) as exc:
            try:
                _, stderr = self._proc.communicate(timeout=1)
                detail = stderr[-4096:].decode("utf-8", errors="replace").strip()
            except (OSError, subprocess.TimeoutExpired):
                detail = ""
            finally:
                self.kill_process_tree()
            raise ProtocolError(f"worker startup failed: {detail or exc}") from exc
        if reply.msg_type != MSG_HELLO_ACK or reply.req_id != req_id:
            self.kill_process_tree()
            raise ProtocolError(
                f"invalid handshake reply: msg_type={reply.msg_type}, req_id={reply.req_id}"
            )
        caps = tuple(c for c in reply.payload.decode("utf-8", errors="strict").split(",") if c)
        self.capabilities = caps
        return caps

    def reset(self) -> None:
        if self._proc is None or self._proc.poll() is not None:
            return
        req_id = self._alloc_req_id()
        self._send_frame(Frame(msg_type=MSG_RESET, req_id=req_id, payload=b""))
        reply = self._recv_frame(deadline=time.monotonic() + self.timeout_s)
        if reply.msg_type != MSG_RESET_ACK or reply.req_id != req_id:
            self.kill_process_tree()
            raise ProtocolError("worker failed to acknowledge reset")

    def execute(self, payload: bytes, *, timeout_s: float | None = None) -> WorkerExecOutcome:
        t0 = time.monotonic()
        effective_timeout = self.timeout_s if timeout_s is None else timeout_s
        req_id = self._alloc_req_id()
        try:
            if self.mode == "batch" or self._proc is None or self._proc.poll() is not None:
                self.kill_process_tree()
                self.start()
            self._send_frame(Frame(msg_type=MSG_EXEC, req_id=req_id, payload=payload))
            reply = self._recv_frame(deadline=time.monotonic() + effective_timeout)
            elapsed_ms = (time.monotonic() - t0) * 1000.0
            if reply.req_id != req_id:
                self.kill_process_tree()
                return WorkerExecOutcome(
                    outcome="infra_error",
                    req_id=req_id,
                    payload=b"",
                    error_detail=f"req_id mismatch: expected {req_id}, got {reply.req_id}",
                    elapsed_ms=elapsed_ms,
                )
            if reply.msg_type == MSG_ERROR:
                return WorkerExecOutcome(
                    outcome="reject",
                    req_id=req_id,
                    payload=reply.payload,
                    error_detail=reply.payload.decode("utf-8", errors="replace"),
                    elapsed_ms=elapsed_ms,
                )
            if reply.msg_type != MSG_EXEC_RESULT:
                self.kill_process_tree()
                return WorkerExecOutcome(
                    outcome="infra_error",
                    req_id=req_id,
                    payload=b"",
                    error_detail=f"unexpected msg_type {reply.msg_type}",
                    elapsed_ms=elapsed_ms,
                )
            if self.mode == "batch":
                self.close()
            return WorkerExecOutcome(
                outcome="ok",
                req_id=req_id,
                payload=reply.payload,
                elapsed_ms=elapsed_ms,
            )
        except TimeoutError as exc:
            self.kill_process_tree()
            return WorkerExecOutcome(
                outcome="timeout",
                req_id=req_id,
                payload=b"",
                error_detail=str(exc),
                elapsed_ms=(time.monotonic() - t0) * 1000.0,
            )
        except ProtocolError as exc:
            self.kill_process_tree()
            return WorkerExecOutcome(
                outcome="infra_error",
                req_id=req_id,
                payload=b"",
                error_detail=str(exc),
                elapsed_ms=(time.monotonic() - t0) * 1000.0,
            )
        except (BrokenPipeError, EOFError, OSError) as exc:
            rc = self._proc.poll() if self._proc is not None else None
            self.kill_process_tree()
            return WorkerExecOutcome(
                outcome="crash",
                req_id=req_id,
                payload=b"",
                error_detail=f"worker crashed (rc={rc}): {exc}",
                elapsed_ms=(time.monotonic() - t0) * 1000.0,
            )

    def execute_isolated_rerun(
        self, payload: bytes, *, timeout_s: float | None = None
    ) -> WorkerExecOutcome:
        """Spawn a fresh single-shot worker process to confirm crash/timeout isolation."""
        fresh = IsolatedWorkerClient(
            self.command,
            mode="batch",
            timeout_s=self.timeout_s if timeout_s is None else timeout_s,
            startup_timeout_s=self.startup_timeout_s,
            max_frame_bytes=self.max_frame_bytes,
            env=self.env,
        )
        try:
            return fresh.execute(payload, timeout_s=timeout_s)
        finally:
            fresh.kill_process_tree()

    def close(self) -> None:
        if self._proc is None:
            return
        try:
            if self._proc.poll() is None and self._proc.stdin is not None:
                req_id = self._alloc_req_id()
                self._send_frame(Frame(msg_type=MSG_SHUTDOWN, req_id=req_id, payload=b""))
                self._proc.wait(timeout=0.5)
        except Exception:
            pass
        finally:
            self.kill_process_tree()

    def kill_process_tree(self) -> None:
        proc = self._proc
        self._proc = None
        if proc is None:
            return
        try:
            if proc.poll() is None:
                try:
                    os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                except ProcessLookupError:
                    pass
                except PermissionError:
                    proc.kill()
                proc.wait(timeout=1.0)
        except Exception:
            pass
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except Exception:
                    pass

    def _alloc_req_id(self) -> int:
        rid = self._next_req_id
        self._next_req_id += 1
        return rid

    def _send_frame(self, frame: Frame) -> None:
        if self._proc is None or self._proc.stdin is None:
            raise BrokenPipeError("worker stdin unavailable")
        data = frame.encode(max_frame_bytes=self.max_frame_bytes)
        self._proc.stdin.write(data)
        self._proc.stdin.flush()

    def _recv_frame(self, *, deadline: float) -> Frame:
        if self._proc is None or self._proc.stdout is None:
            raise EOFError("worker stdout unavailable")
        fd = self._proc.stdout.fileno()
        header = _read_exact_fd(fd, HEADER_SIZE, deadline)
        if not header:
            raise EOFError("worker closed stdout before sending header")
        version, msg_type, req_id, payload_len = decode_frame_header(
            header, max_frame_bytes=self.max_frame_bytes
        )
        payload = _read_exact_fd(fd, payload_len, deadline) if payload_len > 0 else b""
        if len(payload) != payload_len:
            raise EOFError(
                f"worker closed stdout mid-payload: expected {payload_len}, got {len(payload)}"
            )
        return Frame(msg_type=msg_type, req_id=req_id, payload=payload, version=version)
