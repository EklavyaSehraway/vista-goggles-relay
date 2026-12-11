"""Shared path resolution for the dev tree vs a PyInstaller frozen build.

When frozen (PyInstaller --onedir), bundled data lives under ``sys._MEIPASS``.
In the dev tree it lives at its normal spot in the repo. ``resource_path()``
maps a bundle-relative path to the right place in either mode; ``bundled_exe()``
returns a frozen-bundled tool path, or ``None`` in the dev tree so callers keep
their own search (adb in platform-tools, ffmpeg in Shutter Encoder).

Part of Shramko Goggles Link (AGPL-3.0-or-later).
"""
import os
import sys

# Repo root in the dev tree: .../orchestrator/_paths.py -> repo root
_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def frozen():
    """True when running inside a PyInstaller (or similar) frozen build."""
    return getattr(sys, 'frozen', False)


def resource_path(rel):
    """Absolute path to a bundled resource ``rel`` (e.g. 'goggles-mods/dist').

    Frozen: under ``sys._MEIPASS``. Dev tree: under the repo root. ``rel`` uses
    forward slashes and is joined with the OS separator here.
    """
    base = getattr(sys, '_MEIPASS', _REPO_ROOT) if frozen() else _REPO_ROOT
    return os.path.join(base, *rel.replace('\\', '/').split('/'))


def bundled_exe(name):
    """Path to a tool bundled at the ``sys._MEIPASS`` root when frozen, else None.

    ``None`` lets callers fall back to their dev-tree search (platform-tools /
    Shutter Encoder), which only matters when running from source.
    """
    if frozen():
        return os.path.join(getattr(sys, '_MEIPASS', _REPO_ROOT), name)
    return None
