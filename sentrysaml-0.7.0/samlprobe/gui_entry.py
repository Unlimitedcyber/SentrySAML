"""Console entry point with a friendly message when the OS Tk package is missing."""
from __future__ import annotations

import sys


def main() -> int:
    try:
        import tkinter  # noqa: F401
    except ImportError:
        from .linux_support import install_hint

        print("SentrySAML's desktop GUI needs Tkinter for this Python interpreter.", file=sys.stderr)
        print(f"Suggested OS package command: {install_hint('tk')}", file=sys.stderr)
        print("Use your distribution package manager; Tkinter is not installed with pip.", file=sys.stderr)
        return 1
    from .gui import main as gui_main

    return gui_main()


if __name__ == "__main__":
    raise SystemExit(main())
