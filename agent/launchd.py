"""launchd plist generation and launchctl wrapper.

Plist generation is pure (testable without root). launchctl bootstrap/bootout
target gui/<uid>/<LABEL> so the agent runs as the logged-in user.
"""
from __future__ import annotations

import os
import plistlib
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

from agent import cron as cron_mod
from agent.config import ScheduleConfig

LABEL = "com.stefanfaur.devscan"

_DEFAULT_SYSTEM_PATH = [
    "/usr/local/bin",
    "/opt/homebrew/bin",
    "/usr/bin",
    "/bin",
    "/usr/sbin",
    "/sbin",
]


def build_plist(
    program_args: list[str],
    schedule: ScheduleConfig,
    log_path: Path,
    err_path: Path,
    env: dict[str, str],
) -> bytes:
    plist: dict[str, object] = {
        "Label": LABEL,
        "ProgramArguments": list(program_args),
        "RunAtLoad": False,
        "StandardOutPath": str(log_path),
        "StandardErrorPath": str(err_path),
        "EnvironmentVariables": dict(env),
        "ProcessType": "Background",
        "Nice": 10,
    }
    if schedule.kind == "interval":
        if schedule.seconds is None or schedule.seconds <= 0:
            raise ValueError("ScheduleConfig.seconds required for kind=interval")
        plist["StartInterval"] = int(schedule.seconds)
    elif schedule.kind == "daily":
        if schedule.hour is None or schedule.minute is None:
            raise ValueError("ScheduleConfig.hour and .minute required for kind=daily")
        plist["StartCalendarInterval"] = {
            "Hour": int(schedule.hour),
            "Minute": int(schedule.minute),
        }
    elif schedule.kind == "weekly":
        if schedule.hour is None or schedule.minute is None or schedule.weekday is None:
            raise ValueError(
                "ScheduleConfig.hour, .minute, and .weekday required for kind=weekly"
            )
        plist["StartCalendarInterval"] = {
            "Weekday": int(schedule.weekday),
            "Hour": int(schedule.hour),
            "Minute": int(schedule.minute),
        }
    elif schedule.kind == "cron":
        if not schedule.cron:
            raise ValueError("ScheduleConfig.cron required for kind=cron")
        entries = cron_mod.parse(schedule.cron)
        if not entries:
            raise ValueError("cron expression expanded to zero entries")
        plist["StartCalendarInterval"] = entries
    else:
        raise ValueError(f"unsupported schedule kind: {schedule.kind!r}")
    return plistlib.dumps(plist)


def write_plist(plist_bytes: bytes, dest: Path) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(dest.suffix + ".tmp")
    tmp.write_bytes(plist_bytes)
    tmp.replace(dest)


def lint_plist(path: Path) -> None:
    subprocess.run(["plutil", "-lint", str(path)], check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)


def _gui_target() -> str:
    return f"gui/{os.getuid()}"


def _job_target() -> str:
    return f"{_gui_target()}/{LABEL}"


def bootstrap(plist_path: Path) -> None:
    subprocess.run(
        ["launchctl", "bootstrap", _gui_target(), str(plist_path)],
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )


def bootout() -> None:
    proc = subprocess.run(
        ["launchctl", "bootout", _job_target()],
        capture_output=True,
        text=True,
    )
    if proc.returncode == 0:
        return
    combined = (proc.stdout + proc.stderr).lower()
    if "could not find specified service" in combined or "no such process" in combined:
        return
    raise subprocess.CalledProcessError(proc.returncode, proc.args, proc.stdout, proc.stderr)


@dataclass
class JobState:
    loaded: bool
    state: str | None
    last_exit_code: int | None
    raw: str


def print_state() -> JobState:
    proc = subprocess.run(
        ["launchctl", "print", _job_target()],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        return JobState(loaded=False, state=None, last_exit_code=None, raw=proc.stderr)
    state: str | None = None
    last_exit: int | None = None
    for line in proc.stdout.splitlines():
        stripped = line.strip()
        if stripped.startswith("state ="):
            state = stripped.split("=", 1)[1].strip()
        elif stripped.startswith("last exit code ="):
            value = stripped.split("=", 1)[1].strip()
            try:
                last_exit = int(value)
            except ValueError:
                last_exit = None
    return JobState(loaded=True, state=state, last_exit_code=last_exit, raw=proc.stdout)


def _brew_prefix() -> str | None:
    brew = shutil.which("brew")
    if brew is None:
        return None
    try:
        out = subprocess.run([brew, "--prefix"], capture_output=True, text=True, check=True)
    except subprocess.CalledProcessError:
        return None
    prefix = out.stdout.strip()
    return prefix or None


def resolve_path_env() -> dict[str, str]:
    path_parts: list[str] = []
    seen: set[str] = set()

    def _add(p: str) -> None:
        if p and p not in seen:
            seen.add(p)
            path_parts.append(p)

    prefix = _brew_prefix()
    if prefix:
        _add(f"{prefix}/bin")
        _add(f"{prefix}/sbin")
    for p in _DEFAULT_SYSTEM_PATH:
        _add(p)

    uv_path = shutil.which("uv")
    if uv_path:
        _add(str(Path(uv_path).parent))

    return {
        "PATH": ":".join(path_parts),
        "LANG": "en_US.UTF-8",
        "LC_ALL": "en_US.UTF-8",
        "HOME": os.path.expanduser("~"),
    }
