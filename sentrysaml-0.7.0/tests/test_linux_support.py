from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from samlprobe.linux_support import (
    detect_package_manager,
    install_hint,
    read_os_release,
)


@pytest.mark.parametrize(
    ("distro", "manager"),
    [
        ("debian", "apt-get"),
        ("ubuntu", "apt-get"),
        ("kali", "apt-get"),
        ("fedora", "dnf"),
        ("rocky", "dnf"),
        ("arch", "pacman"),
        ("manjaro", "pacman"),
        ("opensuse-tumbleweed", "zypper"),
        ("alpine", "apk"),
    ],
)
def test_package_manager_detection_by_distro_id(distro, manager):
    assert detect_package_manager({"ID": distro}, set()) == manager


def test_package_manager_detection_uses_id_like_and_legacy_yum():
    assert detect_package_manager({"ID": "custom", "ID_LIKE": "rhel fedora"}, {"dnf"}) == "dnf"
    assert detect_package_manager({"ID": "centos"}, {"yum"}) == "yum"


def test_package_manager_detection_falls_back_to_available_command():
    assert detect_package_manager({"ID": "custom"}, {"zypper", "pacman"}) == "pacman"
    assert detect_package_manager({"ID": "custom"}, set()) is None


def test_os_release_parser_reads_quoted_id_like(tmp_path):
    path = tmp_path / "os-release"
    path.write_text('ID="custom-linux"\nID_LIKE="rhel fedora"\n', encoding="utf-8")
    parsed = read_os_release(path)
    assert parsed == {"ID": "custom-linux", "ID_LIKE": "rhel fedora"}
    assert detect_package_manager(parsed, {"dnf"}) == "dnf"


@pytest.mark.parametrize(
    ("manager", "tk_hint", "venv_hint"),
    [
        ("apt-get", "sudo apt-get install python3-tk", "sudo apt-get install python3-venv python3-pip"),
        ("dnf", "sudo dnf install python3-tkinter", "sudo dnf install python3 python3-pip"),
        ("yum", "sudo yum install python3-tkinter", "sudo yum install python3 python3-pip"),
        ("pacman", "sudo pacman -S tk", "sudo pacman -S python python-pip"),
        ("zypper", "sudo zypper install python3-tk", "sudo zypper install python3 python3-pip"),
        ("apk", "sudo apk add python3-tkinter", "sudo apk add python3 py3-pip"),
    ],
)
def test_installer_prints_read_only_distro_specific_hints(manager, tk_hint, venv_hint):
    assert install_hint("tk", manager) == tk_hint
    assert install_hint("venv", manager) == venv_hint
    assert "sudo" in tk_hint  # The helper only prints; it never invokes the command.


def test_unknown_platform_has_general_guidance():
    assert "package names vary" in install_hint("tk", "unknown")
    assert "venv/virtualenv" in install_hint("venv", "unknown")
    with pytest.raises(ValueError, match="component"):
        install_hint("xmlsec", "apt-get")


def test_linux_launchers_use_installed_entry_points_not_editable_checkouts():
    root = Path(__file__).resolve().parents[1]
    cli_launcher = (root / "sentrysaml.sh").read_text(encoding="utf-8")
    gui_launcher = (root / "sentrysaml-gui.sh").read_text(encoding="utf-8")
    installer = (root / "install-linux.sh").read_text(encoding="utf-8")

    assert "--editable" not in cli_launcher + gui_launcher + installer
    assert 'exec "${ENTRYPOINT}" "$@"' in cli_launcher
    assert 'exec "${ENTRYPOINT}" "$@"' in gui_launcher
    for launcher in (cli_launcher, gui_launcher):
        assert "pip install" not in launcher
        assert "pip uninstall" not in launcher
        assert "-m venv" not in launcher
    assert "pip uninstall -y samlprobe sentrysaml" in installer
    assert "pip wheel --no-deps" in installer
    assert 'pip install --upgrade "${INSTALL_OPTIONS[@]}" "${WHEEL}"' in installer
    assert installer.index("pip wheel --no-deps") < installer.index("pip uninstall -y samlprobe sentrysaml")
    assert installer.index("Release preflight failed") < installer.index("Creating a project-local virtual environment")


def test_installer_uninstall_is_explicit_and_preserves_local_state(tmp_path):
    root = Path(__file__).resolve().parents[1]
    project = tmp_path / "project"
    project.mkdir()
    installer = project / "install-linux.sh"
    installer.write_bytes((root / "install-linux.sh").read_bytes())
    venv_sentinel = project / ".venv" / "bin" / "python"
    venv_sentinel.parent.mkdir(parents=True)
    venv_sentinel.write_text("synthetic venv sentinel", encoding="utf-8")

    data_home = tmp_path / "data"
    owned_files = [
        data_home / "applications" / "sentrysaml.desktop",
        data_home / "applications" / "samlprobe.desktop",
        data_home / "icons" / "hicolor" / "256x256" / "apps" / "sentrysaml.png",
        data_home / "icons" / "hicolor" / "scalable" / "apps" / "sentrysaml.svg",
    ]
    for path in owned_files:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("installer-owned synthetic file", encoding="utf-8")
    unrelated = data_home / "applications" / "unrelated.desktop"
    unrelated.write_text("keep", encoding="utf-8")
    history = tmp_path / "home" / ".local" / "state" / "samlprobe" / "replay.sqlite3"
    history.parent.mkdir(parents=True)
    history.write_bytes(b"retain local history")
    env = dict(os.environ, HOME=str(tmp_path / "home"), XDG_DATA_HOME=str(data_home))

    rejected = subprocess.run(
        ["bash", str(installer), "--unknown"], check=False, env=env, capture_output=True, text=True
    )
    assert rejected.returncode == 2
    assert venv_sentinel.is_file()
    assert all(path.is_file() for path in owned_files)

    removed = subprocess.run(
        ["bash", str(installer), "--uninstall"], check=False, env=env, capture_output=True, text=True
    )
    assert removed.returncode == 0, removed.stderr
    assert not (project / ".venv").exists()
    assert all(not path.exists() for path in owned_files)
    assert unrelated.read_text(encoding="utf-8") == "keep"
    assert history.read_bytes() == b"retain local history"
    assert "retained" in removed.stdout
    # No release files or Python installation are needed for uninstall.
    assert not (project / "pyproject.toml").exists()
