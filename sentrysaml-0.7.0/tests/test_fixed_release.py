from __future__ import annotations

import gzip
import io
import json
import re
import subprocess
import tarfile
import zipfile
from pathlib import Path

import build_backend
from samlprobe.core import VERSION

ROOT = Path(__file__).resolve().parents[1]


def test_release_versions_and_declared_files_are_consistent():
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    match = re.search(r'^version = "([^"]+)"', pyproject, re.MULTILINE)
    assert match and match.group(1) == VERSION == "0.7.0"
    assert "license-files" not in pyproject
    assert 'license = "MIT"' not in pyproject
    assert "sentrysaml.svg" not in pyproject
    assert (ROOT / "LICENSING.md").is_file()
    assert not (ROOT / "LICENSE").exists()
    assert not (ROOT / "samlprobe" / "sentrysaml.svg").exists()
    assert (ROOT / "samlprobe" / "sentrysaml.png").is_file()

    manifest = (ROOT / "MANIFEST.in").read_text(encoding="utf-8")
    assert "include build_backend.py" in manifest
    assert "include LICENSING.md" in manifest
    assert "include LICENSE\n" not in manifest
    assert "sentrysaml.svg" not in manifest
    for line in manifest.splitlines():
        if line.startswith("include "):
            relative = line.removeprefix("include ")
            assert (ROOT / relative).is_file(), relative


def test_release_scripts_are_executable_and_parse():
    for name in ("install-linux.sh", "sentrysaml.sh", "sentrysaml-gui.sh", "samlprobe.sh", "samlprobe-gui.sh"):
        path = ROOT / name
        assert path.stat().st_mode & 0o111, name
        subprocess.run(["bash", "-n", str(path)], check=True, capture_output=True)


def _make_sdist(path: Path, reverse: bool, mtime: int) -> None:
    entries = [("bundle/b.txt", b"bravo", 0o600), ("bundle/a.txt", b"alpha", 0o755)]
    if reverse:
        entries.reverse()
    with (
        path.open("wb") as raw,
        gzip.GzipFile(filename="ignored-name", mode="wb", fileobj=raw, mtime=mtime + 100) as compressed,
        tarfile.open(fileobj=compressed, mode="w", format=tarfile.PAX_FORMAT) as archive,
    ):
        for name, data, mode in entries:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mtime = mtime
            info.mode = mode
            info.uid = 123
            info.gid = 456
            info.uname = "random-user"
            info.gname = "random-group"
            archive.addfile(info, io.BytesIO(data))


def test_sdist_normalization_is_byte_reproducible(tmp_path):
    first = tmp_path / "first.tar.gz"
    second = tmp_path / "second.tar.gz"
    _make_sdist(first, reverse=False, mtime=100)
    _make_sdist(second, reverse=True, mtime=999999)
    build_backend.normalize_sdist(first, 1_797_552_000)
    build_backend.normalize_sdist(second, 1_797_552_000)
    assert first.read_bytes() == second.read_bytes()
    with tarfile.open(first, "r:gz") as archive:
        members = archive.getmembers()
        assert [member.name for member in members] == ["bundle/a.txt", "bundle/b.txt"]
        assert {member.mtime for member in members} == {1_797_552_000}
        assert {(member.uid, member.gid, member.uname, member.gname) for member in members} == {(0, 0, "", "")}
        assert [member.mode for member in members] == [0o755, 0o644]
        assert archive.extractfile("bundle/a.txt").read() == b"alpha"
        assert archive.extractfile("bundle/b.txt").read() == b"bravo"


def _make_wheel(path: Path, reverse: bool, year: int) -> None:
    entries = [("z.txt", b"zulu", 0o600), ("a.txt", b"alpha", 0o755)]
    if reverse:
        entries.reverse()
    with zipfile.ZipFile(path, "w") as archive:
        archive.comment = b"stable-comment"
        for name, data, mode in entries:
            info = zipfile.ZipInfo(name, date_time=(year, 2, 3, 4, 5, 6))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = mode << 16
            info.extra = b"\xfe\xca\x04\x00test"  # valid header 0xCAFE, four-byte payload
            archive.writestr(info, data)


def test_wheel_normalization_is_byte_reproducible(tmp_path):
    first = tmp_path / "first.whl"
    second = tmp_path / "second.whl"
    _make_wheel(first, reverse=False, year=2020)
    _make_wheel(second, reverse=True, year=2025)
    build_backend.normalize_wheel(first, 1_797_552_000)
    build_backend.normalize_wheel(second, 1_797_552_000)
    assert first.read_bytes() == second.read_bytes()
    with zipfile.ZipFile(first) as archive:
        assert archive.namelist() == ["a.txt", "z.txt"]
        assert archive.comment == b"stable-comment"
        assert {info.date_time for info in archive.infolist()} == {(2026, 12, 18, 0, 0, 0)}
        assert [info.external_attr >> 16 for info in archive.infolist()] == [0o755, 0o644]
        assert archive.read("a.txt") == b"alpha"
        assert archive.read("z.txt") == b"zulu"
        assert all(info.extra == b"" for info in archive.infolist())


def _lock_hashes(path: Path) -> dict[str, tuple[str, str]]:
    lines = path.read_text(encoding="utf-8").splitlines()
    result = {}
    for index, line in enumerate(lines):
        if not line or line.startswith("#") or "==" not in line:
            continue
        name, version = line.rstrip("\\").strip().split("==", 1)
        hash_match = re.search(r"--hash=sha256:([0-9a-f]{64})", lines[index + 1])
        assert hash_match, (path, name)
        result[name] = (version, hash_match.group(1))
    return result


def test_supply_chain_locks_sbom_and_audit_are_structurally_consistent():
    runtime = _lock_hashes(ROOT / "requirements" / "runtime-linux-cpython313-x86_64.txt")
    build = _lock_hashes(ROOT / "requirements" / "build-linux-cpython313-x86_64.txt")
    assert set(runtime) == {"lxml", "xmlsec", "cryptography", "cffi", "pycparser"}
    assert set(build) == {"setuptools", "wheel", "packaging"}

    sbom = json.loads((ROOT / "release" / "sentrysaml-0.7.0.cdx.json").read_text(encoding="utf-8"))
    assert sbom["bomFormat"] == "CycloneDX"
    assert sbom["metadata"]["component"]["version"] == VERSION
    components = {component["name"]: component for component in sbom["components"]}
    assert set(components) == set(runtime)
    for name, (version, digest) in runtime.items():
        component = components[name]
        assert component["version"] == version
        assert component["purl"] == f"pkg:pypi/{name}@{version}"
        properties = {item["name"]: item["value"] for item in component["properties"]}
        assert properties["sentrysaml:testedWheelSHA256"] == digest

    audit = json.loads((ROOT / "release" / "pip-audit-runtime.json").read_text(encoding="utf-8"))
    assert {dependency["name"] for dependency in audit["dependencies"]} == set(runtime)
    assert (ROOT / "release" / "NATIVE-DEPENDENCIES.md").is_file()
    manifest = (ROOT / "MANIFEST.in").read_text(encoding="utf-8")
    assert "recursive-include requirements *.txt *.md" in manifest
    assert "recursive-include release *.md *.json" in manifest
