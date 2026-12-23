"""No-follow, dirfd-relative filesystem primitives for local history databases.

POSIX provides the strong guarantees implemented here. Other platforms fail
closed instead of silently falling back to symlink-following path operations.
"""
from __future__ import annotations

import hashlib
import os
import secrets
import stat
import time
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

Signature = tuple[int, int, int, int, int, int]
_REQUIRED_DIRFD_OPERATIONS = frozenset({os.open, os.mkdir, os.unlink, os.rename})


class HistorySafetyError(ValueError):
    """A history path is unsafe, ambiguous, or changed during an operation."""


@dataclass(frozen=True)
class OpenHistoryFile:
    fd: int
    signature: Signature
    links: int


def _signature(info: os.stat_result) -> Signature:
    return (
        info.st_dev,
        info.st_ino,
        info.st_mode,
        info.st_size,
        info.st_mtime_ns,
        info.st_ctime_ns,
    )


def _require_posix_dirfd() -> None:
    if (
        os.name != "posix"
        or not hasattr(os, "O_NOFOLLOW")
        or not _REQUIRED_DIRFD_OPERATIONS.issubset(set(os.supports_dir_fd))
    ):
        raise HistorySafetyError("safe local history requires POSIX no-follow/dirfd filesystem operations")


@contextmanager
def operation_lock(parent_fd: int, *, exclusive: bool, timeout: float = 10.0):
    """Serialize cooperating SentrySAML processes on the pinned parent directory.

    This prevents lost updates between our own readers/writers. It is not a
    security boundary against another process that deliberately ignores locks;
    no-follow opens, digest revalidation, and atomic replacement still apply.
    """
    if os.name != "posix":
        raise HistorySafetyError("history locking requires POSIX flock")
    import fcntl

    operation = fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH
    deadline = time.monotonic() + timeout
    while True:
        try:
            fcntl.flock(parent_fd, operation | fcntl.LOCK_NB)
            break
        except BlockingIOError:
            if time.monotonic() >= deadline:
                raise HistorySafetyError("timed out waiting for the local history operation lock")
            time.sleep(0.05)
    try:
        yield
    finally:
        fcntl.flock(parent_fd, fcntl.LOCK_UN)


def open_parent(path: str | Path, *, create: bool) -> tuple[int, str]:
    """Open every parent component without following symbolic links.

    The returned descriptor pins the parent directory even if its pathname is
    subsequently renamed. Missing parents are created one component at a time
    with mode 0700 when ``create`` is true.
    """
    _require_posix_dirfd()
    supplied = Path(path).expanduser()
    if ".." in supplied.parts:
        raise HistorySafetyError("history paths containing '..' are not accepted")
    absolute = supplied if supplied.is_absolute() else Path.cwd() / supplied
    parts = absolute.parts
    if len(parts) < 2:
        raise HistorySafetyError("a history database filename is required")
    anchor, components = parts[0], parts[1:]
    directory_flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(anchor, directory_flags)
    try:
        for component in components[:-1]:
            try:
                next_fd = os.open(component, directory_flags, dir_fd=fd)
            except FileNotFoundError:
                if not create:
                    raise
                try:
                    os.mkdir(component, mode=0o700, dir_fd=fd)
                except FileExistsError:
                    pass
                next_fd = os.open(component, directory_flags, dir_fd=fd)
            os.close(fd)
            fd = next_fd
        info = os.fstat(fd)
        if not stat.S_ISDIR(info.st_mode):
            raise HistorySafetyError("history parent is not a directory")
        return fd, components[-1]
    except Exception:
        os.close(fd)
        raise


def open_regular(parent_fd: int, name: str, *, write: bool = False) -> OpenHistoryFile:
    """Open one final path component with O_NOFOLLOW and require a regular file."""
    _require_posix_dirfd()
    flags = (os.O_RDWR if write else os.O_RDONLY) | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(name, flags, dir_fd=parent_fd)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise HistorySafetyError(f"history path is not a regular file: {name}")
        return OpenHistoryFile(fd=fd, signature=_signature(info), links=info.st_nlink)
    except Exception:
        os.close(fd)
        raise


def close_file(opened: OpenHistoryFile | None) -> None:
    if opened is not None:
        try:
            os.close(opened.fd)
        except OSError:
            pass


def _check_signature(opened: OpenHistoryFile) -> None:
    if _signature(os.fstat(opened.fd)) != opened.signature:
        raise HistorySafetyError("history file changed while it was being accessed")


def copy_open_file(opened: OpenHistoryFile, target: Path, *, max_bytes: int) -> str:
    """Copy a pinned descriptor into a private snapshot with a hard byte limit."""
    _check_signature(opened)
    if opened.signature[3] > max_bytes:
        raise HistorySafetyError(f"history file exceeds the {max_bytes}-byte snapshot limit")
    digest = hashlib.sha256()
    copied = 0
    source_fd = os.dup(opened.fd)
    try:
        source = os.fdopen(source_fd, "rb")
        source_fd = -1
        with source, target.open("wb") as destination:
            if _signature(os.fstat(source.fileno())) != opened.signature:
                raise HistorySafetyError("history file changed before its snapshot copy")
            os.fchmod(destination.fileno(), 0o600)
            while True:
                chunk = source.read(1024 * 1024)
                if not chunk:
                    break
                copied += len(chunk)
                if copied > max_bytes:
                    raise HistorySafetyError(f"history file exceeds the {max_bytes}-byte snapshot limit")
                digest.update(chunk)
                destination.write(chunk)
            destination.flush()
            os.fsync(destination.fileno())
            if _signature(os.fstat(source.fileno())) != opened.signature:
                raise HistorySafetyError("history file changed during its snapshot copy")
    finally:
        if source_fd >= 0:
            os.close(source_fd)
    _check_signature(opened)
    if copied != opened.signature[3]:
        raise HistorySafetyError("history file size changed during its snapshot copy")
    return digest.hexdigest()


def digest_at(parent_fd: int, name: str, expected: OpenHistoryFile, *, max_bytes: int) -> str:
    """Re-open and hash a directory entry, detecting replacement or modification."""
    current = open_regular(parent_fd, name)
    try:
        if current.signature != expected.signature or current.links != expected.links:
            raise HistorySafetyError(f"history file was replaced or changed during inspection: {name}")
        if max_bytes < 0 or current.signature[3] > max_bytes:
            raise HistorySafetyError(f"history file exceeds the {max_bytes}-byte digest limit: {name}")
        digest = hashlib.sha256()
        hashed = 0
        duplicate = os.dup(current.fd)
        try:
            with os.fdopen(duplicate, "rb") as stream:
                duplicate = -1
                while chunk := stream.read(1024 * 1024):
                    hashed += len(chunk)
                    if hashed > max_bytes:
                        raise HistorySafetyError(f"history file exceeds the {max_bytes}-byte digest limit: {name}")
                    digest.update(chunk)
        finally:
            if duplicate >= 0:
                os.close(duplicate)
        _check_signature(current)
        if hashed != current.signature[3]:
            raise HistorySafetyError(f"history file size changed while being hashed: {name}")
        return digest.hexdigest()
    finally:
        close_file(current)


def _validate_previous(parent_fd: int, name: str, previous: OpenHistoryFile | None, digest: str | None, max_bytes: int) -> None:
    if previous is None:
        try:
            concurrent = open_regular(parent_fd, name)
        except FileNotFoundError:
            return
        try:
            raise HistorySafetyError(f"history file was created concurrently: {name}")
        finally:
            close_file(concurrent)
    if digest is None:
        raise HistorySafetyError("existing history file has no snapshot digest")
    if previous.links != 1:
        raise HistorySafetyError("record mode requires a single-link history file")
    if digest_at(parent_fd, name, previous, max_bytes=max_bytes) != digest:
        raise HistorySafetyError("history content changed before the atomic record commit")


def install_snapshot(
    snapshot: Path,
    *,
    parent_fd: int,
    name: str,
    previous: OpenHistoryFile | None,
    previous_digest: str | None,
    previous_wal: OpenHistoryFile | None = None,
    previous_wal_digest: str | None = None,
    max_bytes: int,
) -> None:
    """Atomically replace a history directory entry without following its target.

    The snapshot is copied to a temporary file in the destination directory, so
    os.replace is same-filesystem and atomic. A last-moment symlink is replaced
    as a directory entry; its target is never opened or modified.
    """
    _validate_previous(parent_fd, name, previous, previous_digest, max_bytes)
    if previous_wal is not None:
        if previous_wal_digest is None or previous_wal.links != 1:
            raise HistorySafetyError("record mode requires a single-link history WAL file")
        if digest_at(parent_fd, name + "-wal", previous_wal, max_bytes=max_bytes) != previous_wal_digest:
            raise HistorySafetyError("history WAL changed before the atomic record commit")
    elif previous_wal_digest is not None:
        raise HistorySafetyError("history WAL snapshot state is inconsistent")
    else:
        try:
            concurrent_wal = open_regular(parent_fd, name + "-wal")
        except FileNotFoundError:
            pass
        else:
            close_file(concurrent_wal)
            raise HistorySafetyError("history WAL appeared before the atomic record commit")

    temporary_name: str | None = None
    temporary_fd = -1
    installed = False
    try:
        for _ in range(100):
            candidate = f".{name}.{secrets.token_hex(8)}.tmp"
            try:
                temporary_fd = os.open(
                    candidate,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0),
                    0o600,
                    dir_fd=parent_fd,
                )
                temporary_name = candidate
                break
            except FileExistsError:
                continue
        if temporary_fd < 0 or temporary_name is None:
            raise HistorySafetyError("could not allocate a private history temporary file")
        os.fchmod(temporary_fd, 0o600)
        digest = hashlib.sha256()
        copied = 0
        with snapshot.open("rb") as source, os.fdopen(temporary_fd, "wb") as target:
            temporary_fd = -1
            while chunk := source.read(1024 * 1024):
                copied += len(chunk)
                if copied > max_bytes:
                    raise HistorySafetyError(f"new history file exceeds the {max_bytes}-byte limit")
                digest.update(chunk)
                target.write(chunk)
            target.flush()
            os.fsync(target.fileno())
        if copied == 0:
            raise HistorySafetyError("refusing to install an empty history snapshot")

        # Revalidate after the potentially longer copy, immediately before replace.
        _validate_previous(parent_fd, name, previous, previous_digest, max_bytes)
        if previous_wal is not None and previous_wal_digest is not None:
            if digest_at(parent_fd, name + "-wal", previous_wal, max_bytes=max_bytes) != previous_wal_digest:
                raise HistorySafetyError("history WAL changed before the atomic record commit")
        else:
            try:
                concurrent_wal = open_regular(parent_fd, name + "-wal")
            except FileNotFoundError:
                pass
            else:
                close_file(concurrent_wal)
                raise HistorySafetyError("history WAL appeared before the atomic record commit")
        os.rename(temporary_name, name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
        installed = True
        temporary_name = None
        os.fsync(parent_fd)
        for suffix in ("-wal", "-shm"):
            try:
                os.unlink(name + suffix, dir_fd=parent_fd)
            except FileNotFoundError:
                pass
    finally:
        if temporary_fd >= 0:
            os.close(temporary_fd)
        if temporary_name is not None and not installed:
            try:
                os.unlink(temporary_name, dir_fd=parent_fd)
            except OSError:
                pass
