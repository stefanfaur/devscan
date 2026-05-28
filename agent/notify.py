"""macOS notification dispatch (osascript / afplay / open).

dispatch returns the exact command lines it would run, so callers can dry-run
or log them. Real invocations are fire-and-forget: notification failures must
never bring the agent tick down.
"""
from __future__ import annotations

import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path


_SOUND_DIR = Path("/System/Library/Sounds")


@dataclass
class NotifyPayload:
    title: str
    body: str
    sound_name: str | None
    open_path: Path | None


def _osascript_escape(s: str) -> str:
    return s.replace("\\", "\\\\").replace('"', '\\"')


def build_commands(payload: NotifyPayload) -> list[list[str]]:
    cmds: list[list[str]] = []
    title = _osascript_escape(payload.title)
    body = _osascript_escape(payload.body)
    cmds.append([
        "osascript", "-e",
        f'display notification "{body}" with title "{title}"',
    ])
    if payload.sound_name:
        cmds.append(["afplay", str(_SOUND_DIR / f"{payload.sound_name}.aiff")])
    if payload.open_path is not None:
        cmds.append(["open", str(payload.open_path)])
    return cmds


def dispatch(payload: NotifyPayload, *, dry_run: bool = False) -> list[list[str]]:
    cmds = build_commands(payload)
    if dry_run:
        return cmds
    for cmd in cmds:
        try:
            subprocess.run(cmd, check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except Exception as exc:
            print(f"notify: {cmd[0]} failed: {exc}", file=sys.stderr)
    return cmds
