"""Conservative local-desktop helpers with no shell or PATH-selected opener."""
from __future__ import annotations

import os
import stat
import subprocess
from collections.abc import Collection
from pathlib import Path
from urllib.parse import urlsplit

_XDG_OPEN_CANDIDATES = ("/usr/bin/xdg-open", "/bin/xdg-open")


def trusted_xdg_open() -> str:
    """Return a fixed, executable, non-writable xdg-open path.

    PATH is deliberately ignored. Group/world-writable candidates and symbolic
    links are rejected so a local user cannot substitute an opener binary.
    """
    for candidate in _XDG_OPEN_CANDIDATES:
        try:
            info = os.lstat(candidate)
        except OSError:
            continue
        if not stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode):
            continue
        if info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            continue
        if not os.access(candidate, os.X_OK):
            continue
        return candidate
    raise RuntimeError("No trusted system xdg-open executable is available; open the target manually.")


def _open_with_trusted_opener(target: str) -> subprocess.Popen[bytes]:
    return subprocess.Popen(
        [trusted_xdg_open(), target],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
        close_fds=True,
    )


def open_local_file(path: str | Path) -> subprocess.Popen[bytes]:
    """Open one existing regular file using an absolute path and no shell.

    Resolving the file to an absolute path also prevents a leading-dash filename
    from being interpreted as an opener option. No opener-specific ``--``
    assumption is made.
    """
    destination = Path(path).expanduser().resolve(strict=True)
    info = destination.lstat()
    if not stat.S_ISREG(info.st_mode):
        raise ValueError("The local desktop opener accepts only a regular file.")
    return _open_with_trusted_opener(str(destination))


def open_official_reference(url: str, allowed_urls: Collection[str]) -> subprocess.Popen[bytes]:
    """Open an exact allowlisted HTTPS reference without environment-selected browsers.

    ``webbrowser.open`` honors ``BROWSER`` and PATH-selected helpers. This
    application instead uses the same fixed system opener as local reports and
    never invokes a shell. The caller must supply its compiled-in URL allowlist,
    not a URL list derived from the selected result or downloaded content.
    """
    if url not in allowed_urls:
        raise ValueError("Reference URL is not in the compiled-in official allowlist.")
    parsed = urlsplit(url)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
    ):
        raise ValueError("Reference URL must be an unambiguous HTTPS URL.")
    return _open_with_trusted_opener(url)
