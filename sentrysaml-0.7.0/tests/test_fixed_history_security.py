from __future__ import annotations

import multiprocessing
import os
import stat
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from samlprobe.core import (
    BEARER_METHOD,
    CHECK_IDS,
    _check,
    _inspection_history_check,
    _iso,
)

NOW = datetime(2025, 1, 1, 12, 0, tzinfo=timezone.utc)
ISSUER = "https://idp.example.test/metadata"


def _history_process_writer(path: str, index: int, barrier, now: datetime) -> None:
    """Run one real process writer; exceptions produce a nonzero child exit."""
    from samlprobe.core import _record_history_rows

    context = f"{index:064x}"
    digest = f"{index + 1:064x}"
    barrier.wait(timeout=10)
    _record_history_rows(
        Path(path),
        [(context, digest, now + timedelta(hours=1))],
        context_hash=context,
        identifier_hashes=set(),
        now=now,
    )


def _history_operation(path: Path, mode: str):
    expiry = (NOW + timedelta(hours=1)).isoformat().replace("+00:00", "Z")
    assertion = {
        "index": 1,
        "identifier": "_history-security-regression",
        "conditions": [{"not_on_or_after": expiry}],
        "subjects": [{"confirmations": [{"method": BEARER_METHOD, "data": [{"not_on_or_after": expiry}]}]}],
    }
    checks = [_check(check_id, "PASS", "ok") for check_id in CHECK_IDS if check_id != "local.inspection_history"]
    return _inspection_history_check(
        [assertion],
        _check("signature.validation", "PASS", "verified"),
        _check("certificate.validation", "PASS", "valid"),
        {"sha256": "a" * 64},
        path,
        ISSUER,
        NOW,
        120,
        mode,
        precondition_checks=checks,
    )


@pytest.mark.skipif(os.name != "posix", reason="requires POSIX symlinks and dirfd")
@pytest.mark.parametrize("kind", ["broken", "loop"])
def test_history_check_rejects_broken_and_loop_symlinks(tmp_path, kind):
    cache = tmp_path / "history.sqlite3"
    if kind == "broken":
        cache.symlink_to(tmp_path / "missing-target.sqlite3")
    else:
        cache.symlink_to(cache.name)
    result = _history_operation(cache, "check")
    assert result["status"] == "WARN"
    assert "could not be read" in result["message"]
    assert cache.is_symlink()


@pytest.mark.skipif(os.name != "posix", reason="requires POSIX symlinks and dirfd")
@pytest.mark.parametrize("target_content", [b"", b"non-database sentinel\n"])
def test_history_record_never_writes_or_chmods_symlink_target(tmp_path, target_content):
    target = tmp_path / "target.txt"
    target.write_bytes(target_content)
    target.chmod(0o644)
    cache = tmp_path / "history.sqlite3"
    cache.symlink_to(target.name)
    before = target.read_bytes()
    before_mode = stat.S_IMODE(target.stat().st_mode)
    result = _history_operation(cache, "record-inspected")
    assert result["status"] == "WARN"
    assert target.read_bytes() == before
    assert stat.S_IMODE(target.stat().st_mode) == before_mode
    assert cache.is_symlink()


@pytest.mark.skipif(os.name != "posix", reason="requires POSIX hardlinks and dirfd")
def test_history_record_rejects_hardlinks_without_touching_bystander(tmp_path):
    target = tmp_path / "target.sqlite3"
    target.write_bytes(b"hardlink sentinel")
    target.chmod(0o644)
    cache = tmp_path / "history.sqlite3"
    os.link(target, cache)
    result = _history_operation(cache, "record-inspected")
    assert result["status"] == "WARN"
    assert "single-link" in " ".join(result["evidence"])
    assert target.read_bytes() == b"hardlink sentinel"
    assert cache.read_bytes() == b"hardlink sentinel"
    assert stat.S_IMODE(target.stat().st_mode) == 0o644


@pytest.mark.skipif(os.name != "posix", reason="requires POSIX dirfd")
def test_history_rejects_non_regular_file_and_missing_file_remains_pass(tmp_path):
    directory = tmp_path / "history.sqlite3"
    directory.mkdir()
    assert _history_operation(directory, "check")["status"] == "WARN"
    assert _history_operation(directory, "record-inspected")["status"] == "WARN"
    missing = tmp_path / "missing.sqlite3"
    result = _history_operation(missing, "check")
    assert result["status"] == "PASS"
    assert not missing.exists()


@pytest.mark.skipif(os.name != "posix", reason="requires POSIX dirfd")
def test_history_record_creates_private_parents_and_normal_round_trip(tmp_path):
    cache = tmp_path / "new" / "private" / "history.sqlite3"
    recorded = _history_operation(cache, "record-inspected")
    assert recorded["status"] == "PASS", recorded
    assert cache.is_file() and not cache.is_symlink()
    assert stat.S_IMODE(cache.stat().st_mode) == 0o600
    assert stat.S_IMODE(cache.parent.stat().st_mode) == 0o700
    assert stat.S_IMODE(cache.parent.parent.stat().st_mode) == 0o700
    checked = _history_operation(cache, "check")
    assert checked["status"] == "WARN"
    assert "prior local inspection record matched" in checked["message"]


@pytest.mark.skipif(os.name != "posix", reason="requires POSIX dirfd")
def test_atomic_install_rejects_last_moment_symlink_without_touching_target(tmp_path):
    import sqlite3

    from samlprobe import history_fs

    target = tmp_path / "target.sqlite3"
    target.write_bytes(b"target sentinel")
    target.chmod(0o644)
    destination = tmp_path / "history.sqlite3"
    snapshot = tmp_path / "snapshot.sqlite3"
    with sqlite3.connect(snapshot) as database:
        database.execute("CREATE TABLE example (value TEXT)")
    parent_fd, name = history_fs.open_parent(destination, create=False)
    try:
        destination.symlink_to(target.name)
        with pytest.raises((OSError, history_fs.HistorySafetyError)):
            history_fs.install_snapshot(
                snapshot,
                parent_fd=parent_fd,
                name=name,
                previous=None,
                previous_digest=None,
                max_bytes=1024 * 1024,
            )
        assert destination.is_symlink()
        assert target.read_bytes() == b"target sentinel"
        assert stat.S_IMODE(target.stat().st_mode) == 0o644
    finally:
        os.close(parent_fd)


@pytest.mark.skipif(os.name != "posix", reason="requires POSIX dirfd")
def test_digest_at_enforces_limit_and_detects_growth(tmp_path):
    from samlprobe import history_fs

    path = tmp_path / "history.sqlite3"
    path.write_bytes(b"12345")
    parent_fd, name = history_fs.open_parent(path, create=False)
    opened = history_fs.open_regular(parent_fd, name)
    try:
        with pytest.raises(history_fs.HistorySafetyError, match="digest limit"):
            history_fs.digest_at(parent_fd, name, opened, max_bytes=4)
        assert history_fs.digest_at(parent_fd, name, opened, max_bytes=5)
    finally:
        history_fs.close_file(opened)
        os.close(parent_fd)


@pytest.mark.skipif(os.name != "posix", reason="requires POSIX flock and dirfd")
def test_concurrent_product_writers_do_not_lose_history_rows(tmp_path):
    import sqlite3
    import threading

    from samlprobe.core import _record_history_rows

    path = tmp_path / "history.sqlite3"
    errors: list[Exception] = []
    barrier = threading.Barrier(8)

    def writer(index: int) -> None:
        context = f"{index:064x}"
        digest = f"{index + 1:064x}"
        try:
            barrier.wait(timeout=5)
            _record_history_rows(
                path,
                [(context, digest, NOW + timedelta(hours=1))],
                context_hash=context,
                identifier_hashes=set(),
                now=NOW,
            )
        except (OSError, ValueError, sqlite3.Error, threading.BrokenBarrierError) as exc:
            errors.append(exc)

    threads = [threading.Thread(target=writer, args=(index,)) for index in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=15)
    assert not any(thread.is_alive() for thread in threads)
    assert not errors
    with sqlite3.connect(path) as database:
        count = database.execute("SELECT count(*) FROM seen_assertions").fetchone()[0]
    assert count == 8


@pytest.mark.skipif(
    os.name != "posix" or "fork" not in multiprocessing.get_all_start_methods(),
    reason="requires POSIX fork, flock, and dirfd",
)
def test_concurrent_multiprocess_product_writers_do_not_lose_history_rows(tmp_path):
    import sqlite3

    path = tmp_path / "history.sqlite3"
    context = multiprocessing.get_context("fork")
    barrier = context.Barrier(8)
    processes = [
        context.Process(
            target=_history_process_writer,
            args=(str(path), index, barrier, NOW),
        )
        for index in range(8)
    ]
    for process in processes:
        process.start()
    for process in processes:
        process.join(timeout=20)
    for process in processes:
        if process.is_alive():
            process.terminate()
            process.join(timeout=5)
    assert not any(process.is_alive() for process in processes)
    assert [process.exitcode for process in processes] == [0] * 8
    with sqlite3.connect(path) as database:
        assert database.execute("SELECT count(*) FROM seen_assertions").fetchone()[0] == 8
        assert database.execute("PRAGMA integrity_check").fetchone()[0] == "ok"


@pytest.mark.skipif(os.name != "posix", reason="requires POSIX dirfd")
def test_record_consolidates_existing_wal_into_replacement(tmp_path):
    import sqlite3

    from samlprobe.core import _ensure_history_schema, _record_history_rows

    path = tmp_path / "history.sqlite3"
    context = "a" * 64
    old_digest = "b" * 64
    new_digest = "c" * 64
    database = sqlite3.connect(path)
    try:
        assert database.execute("PRAGMA journal_mode=WAL").fetchone()[0].lower() == "wal"
        _ensure_history_schema(database)
        database.execute(
            "INSERT INTO seen_assertions VALUES (?, ?, ?, ?, ?)",
            (context, old_digest, _iso(NOW), (NOW + timedelta(hours=1)).timestamp(), _iso(NOW + timedelta(hours=1))),
        )
        database.commit()
        assert Path(str(path) + "-wal").exists()
        _record_history_rows(
            path,
            [(context, new_digest, NOW + timedelta(hours=2))],
            context_hash=context,
            identifier_hashes=set(),
            now=NOW,
        )
        assert not Path(str(path) + "-wal").exists()
    finally:
        database.close()
    with sqlite3.connect(path) as verify:
        digests = {row[0] for row in verify.execute("SELECT identifier_hash FROM seen_assertions")}
        assert verify.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    assert digests == {old_digest, new_digest}


@pytest.mark.skipif(os.name != "posix", reason="requires POSIX dirfd")
@pytest.mark.parametrize("race", ["replace", "unlink"])
def test_record_detects_replacement_or_unlink_before_final_validation(tmp_path, monkeypatch, race):
    import sqlite3

    from samlprobe import history_fs
    from samlprobe.core import _record_history_rows

    path = tmp_path / "history.sqlite3"
    with sqlite3.connect(path) as database:
        database.execute("CREATE TABLE sentinel (value TEXT)")
    real_digest_at = history_fs.digest_at
    calls = 0

    def raced_digest(*args, **kwargs):
        nonlocal calls
        calls += 1
        if calls == 2:
            if race == "unlink":
                path.unlink()
            else:
                replacement = tmp_path / "replacement.sqlite3"
                replacement.write_bytes(b"concurrent replacement")
                os.rename(replacement, path)
        return real_digest_at(*args, **kwargs)

    monkeypatch.setattr(history_fs, "digest_at", raced_digest)
    with pytest.raises((OSError, history_fs.HistorySafetyError)):
        _record_history_rows(
            path,
            [("a" * 64, "b" * 64, NOW + timedelta(hours=1))],
            context_hash="a" * 64,
            identifier_hashes=set(),
            now=NOW,
        )
    if race == "replace":
        assert path.read_bytes() == b"concurrent replacement"
    else:
        assert not path.exists()


@pytest.mark.skipif(os.name != "posix", reason="requires POSIX dirfd")
def test_last_instant_symlink_swap_cannot_modify_target_even_if_race_is_not_detected(tmp_path, monkeypatch):
    import sqlite3

    from samlprobe import history_fs

    target = tmp_path / "target.txt"
    target.write_bytes(b"bystander sentinel")
    target.chmod(0o644)
    destination = tmp_path / "history.sqlite3"
    snapshot = tmp_path / "snapshot.sqlite3"
    with sqlite3.connect(snapshot) as database:
        database.execute("CREATE TABLE example (value TEXT)")
    parent_fd, name = history_fs.open_parent(destination, create=False)
    real_rename = os.rename

    def swap_then_rename(*args, **kwargs):
        destination.symlink_to(target.name)
        return real_rename(*args, **kwargs)

    monkeypatch.setattr(history_fs.os, "rename", swap_then_rename)
    try:
        # Atomic rename replaces the link itself. An attacker racing after the
        # final digest check can cause lost update/availability impact, but cannot
        # redirect this write into the symlink target.
        history_fs.install_snapshot(
            snapshot, parent_fd=parent_fd, name=name, previous=None,
            previous_digest=None, max_bytes=1024 * 1024,
        )
        assert not destination.is_symlink()
        assert destination.is_file()
        assert target.read_bytes() == b"bystander sentinel"
        assert stat.S_IMODE(target.stat().st_mode) == 0o644
    finally:
        os.close(parent_fd)
