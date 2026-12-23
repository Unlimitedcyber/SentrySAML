"""Setuptools PEP 517 backend with deterministic wheel and sdist containers.

Set SOURCE_DATE_EPOCH to the release timestamp. If it is unset, 1980-01-01 UTC
is used so ZIP containers remain representable and builds stay reproducible.
"""
from __future__ import annotations

import copy
import gzip
import io
import os
import tarfile
import time
import zipfile
from pathlib import Path

from setuptools import build_meta as _setuptools

DEFAULT_SOURCE_DATE_EPOCH = 315_532_800  # 1980-01-01T00:00:00Z


def _source_date_epoch() -> int:
    raw = os.environ.get("SOURCE_DATE_EPOCH")
    if raw is None:
        epoch = DEFAULT_SOURCE_DATE_EPOCH
        os.environ["SOURCE_DATE_EPOCH"] = str(epoch)
        return epoch
    try:
        epoch = int(raw)
    except ValueError as exc:
        raise ValueError("SOURCE_DATE_EPOCH must be an integer number of seconds") from exc
    if epoch < 0:
        raise ValueError("SOURCE_DATE_EPOCH must not be negative")
    return epoch


def _normalized_mode(info: tarfile.TarInfo | zipfile.ZipInfo, *, directory: bool = False) -> int:
    if directory:
        return 0o755
    original_mode = info.mode if isinstance(info, tarfile.TarInfo) else info.external_attr >> 16
    return 0o755 if original_mode & 0o111 else 0o644


def normalize_sdist(path: str | os.PathLike[str], epoch: int) -> None:
    """Normalize a .tar.gz sdist without changing any archived file bytes."""
    destination = Path(path)
    with tarfile.open(destination, "r:gz") as source:
        members: list[tuple[tarfile.TarInfo, bytes | None]] = []
        for info in source.getmembers():
            data = source.extractfile(info).read() if info.isfile() else None
            members.append((info, data))

    temporary = destination.with_name(destination.name + ".normalized")
    with (
        temporary.open("wb") as raw,
        gzip.GzipFile(filename="", mode="wb", fileobj=raw, compresslevel=9, mtime=epoch) as compressed,
        tarfile.open(fileobj=compressed, mode="w", format=tarfile.PAX_FORMAT) as target,
    ):
        for original, data in sorted(members, key=lambda item: item[0].name):
            info = copy.copy(original)
            info.mtime = epoch
            info.uid = 0
            info.gid = 0
            info.uname = ""
            info.gname = ""
            info.mode = _normalized_mode(original, directory=original.isdir())
            info.pax_headers = {}
            target.addfile(info, io.BytesIO(data) if data is not None else None)
    os.replace(temporary, destination)


def normalize_wheel(path: str | os.PathLike[str], epoch: int) -> None:
    """Normalize ZIP metadata and ordering without changing archived bytes."""
    destination = Path(path)
    with zipfile.ZipFile(destination, "r") as source:
        members = [(info, source.read(info.filename)) for info in source.infolist()]
        archive_comment = source.comment

    timestamp = time.gmtime(max(epoch, DEFAULT_SOURCE_DATE_EPOCH))[:6]
    temporary = destination.with_name(destination.name + ".normalized")
    with zipfile.ZipFile(temporary, "w") as target:
        target.comment = archive_comment
        for original, data in sorted(members, key=lambda item: item[0].filename):
            info = zipfile.ZipInfo(original.filename, date_time=timestamp)
            info.compress_type = original.compress_type
            info.comment = b""
            info.extra = b""
            info.internal_attr = original.internal_attr
            info.create_system = 3
            mode = _normalized_mode(original, directory=original.is_dir())
            info.external_attr = (mode & 0xFFFF) << 16
            target.writestr(info, data)
    os.replace(temporary, destination)


def build_wheel(wheel_directory, config_settings=None, metadata_directory=None):
    epoch = _source_date_epoch()
    result = _setuptools.build_wheel(wheel_directory, config_settings, metadata_directory)
    normalize_wheel(Path(wheel_directory) / result, epoch)
    return result


def build_sdist(sdist_directory, config_settings=None):
    epoch = _source_date_epoch()
    result = _setuptools.build_sdist(sdist_directory, config_settings)
    normalize_sdist(Path(sdist_directory) / result, epoch)
    return result


def build_editable(wheel_directory, config_settings=None, metadata_directory=None):
    epoch = _source_date_epoch()
    result = _setuptools.build_editable(wheel_directory, config_settings, metadata_directory)
    normalize_wheel(Path(wheel_directory) / result, epoch)
    return result


get_requires_for_build_wheel = _setuptools.get_requires_for_build_wheel
get_requires_for_build_sdist = _setuptools.get_requires_for_build_sdist
get_requires_for_build_editable = _setuptools.get_requires_for_build_editable
prepare_metadata_for_build_wheel = _setuptools.prepare_metadata_for_build_wheel
prepare_metadata_for_build_editable = _setuptools.prepare_metadata_for_build_editable
