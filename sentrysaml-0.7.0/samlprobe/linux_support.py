"""Portable, read-only Linux prerequisite hints for the user installer."""
from __future__ import annotations

import argparse
import shlex
import shutil
from collections.abc import Mapping
from pathlib import Path

_DISTRO_MANAGERS = {
    "debian": "apt-get",
    "ubuntu": "apt-get",
    "linuxmint": "apt-get",
    "kali": "apt-get",
    "pop": "apt-get",
    "raspbian": "apt-get",
    "fedora": "dnf",
    "rhel": "dnf",
    "centos": "dnf",
    "rocky": "dnf",
    "almalinux": "dnf",
    "ol": "dnf",
    "arch": "pacman",
    "manjaro": "pacman",
    "endeavouros": "pacman",
    "opensuse": "zypper",
    "opensuse-leap": "zypper",
    "opensuse-tumbleweed": "zypper",
    "sles": "zypper",
    "alpine": "apk",
}
_MANAGER_COMMANDS = ("apt-get", "dnf", "yum", "pacman", "zypper", "apk")


def read_os_release(path: str | Path = "/etc/os-release") -> dict[str, str]:
    """Read the standard os-release key/value file without executing it."""
    values: dict[str, str] = {}
    try:
        lines = Path(path).read_text(encoding="utf-8").splitlines()
    except OSError:
        return values
    for line in lines:
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, raw_value = line.split("=", 1)
        try:
            parsed = shlex.split(raw_value, comments=False, posix=True)
        except ValueError:
            continue
        if key and parsed:
            values[key] = parsed[0]
    return values


def detect_package_manager(
    os_release: Mapping[str, str] | None = None,
    available_commands: set[str] | None = None,
) -> str | None:
    """Infer a package manager from os-release, then fall back to PATH."""
    info = dict(os_release) if os_release is not None else read_os_release()
    distro_tokens = [info.get("ID", "").lower()]
    distro_tokens.extend(token.lower() for token in info.get("ID_LIKE", "").split())
    available = available_commands
    if available is None:
        available = {command for command in _MANAGER_COMMANDS if shutil.which(command)}

    for token in distro_tokens:
        manager = _DISTRO_MANAGERS.get(token)
        if manager is None:
            continue
        if manager == "dnf" and "dnf" not in available and "yum" in available:
            return "yum"
        return manager
    for manager in _MANAGER_COMMANDS:
        if manager in available:
            return manager
    return None


def install_hint(component: str, manager: str | None = None) -> str:
    """Return a suggested command; never run a package manager or sudo."""
    if component not in {"tk", "venv"}:
        raise ValueError("component must be 'tk' or 'venv'")
    selected = manager or detect_package_manager()
    commands = {
        "apt-get": {
            "tk": "sudo apt-get install python3-tk",
            "venv": "sudo apt-get install python3-venv python3-pip",
        },
        "dnf": {
            "tk": "sudo dnf install python3-tkinter",
            "venv": "sudo dnf install python3 python3-pip",
        },
        "yum": {
            "tk": "sudo yum install python3-tkinter",
            "venv": "sudo yum install python3 python3-pip",
        },
        "pacman": {
            "tk": "sudo pacman -S tk",
            "venv": "sudo pacman -S python python-pip",
        },
        "zypper": {
            "tk": "sudo zypper install python3-tk",
            "venv": "sudo zypper install python3 python3-pip",
        },
        "apk": {
            "tk": "sudo apk add python3-tkinter",
            "venv": "sudo apk add python3 py3-pip",
        },
    }
    if selected is None or selected not in commands:
        if component == "tk":
            return "Install Tkinter for the same Python interpreter (package names vary by distribution)."
        return "Install Python 3, pip, and the distribution's venv/virtualenv support."
    return commands[selected][component]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Print Linux prerequisite hints; does not install packages.")
    choice = parser.add_mutually_exclusive_group(required=True)
    choice.add_argument("--tk-hint", action="store_true", help="suggest the OS package for Tkinter")
    choice.add_argument("--venv-hint", action="store_true", help="suggest Python venv/pip OS packages")
    parser.add_argument("--manager", choices=(*_MANAGER_COMMANDS, "unknown"), help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    manager = None if args.manager in (None, "unknown") else args.manager
    component = "tk" if args.tk_hint else "venv"
    print(install_hint(component, manager))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
