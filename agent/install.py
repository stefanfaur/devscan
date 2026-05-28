"""Install / uninstall / status / show-last transactions.

The install transaction is the dangerous one. It mutates four pieces of state
(plist, config, symlink, launchd job) and must restore the prior state on any
failure. Backup → replace → bootstrap. Failure at any step rolls back to the
last good state, re-bootstrapping the prior plist when possible.

State machine for `agent-state.json::install`:
  absent          — no prior install (file missing or key missing)
  ok              — last bootstrap succeeded
  install_failed  — last bootstrap failed; agent may or may not be loaded

Transitions:
  absent → ok                            (bootstrap success)
  ok → ok                                (re-install bootstrap success)
  ok → ok (notes=rollback)               (re-install bootstrap fails, .bak bootstrap succeeds)
  ok → install_failed                    (re-install bootstrap fails, .bak bootstrap fails)
  install_failed → ok                    (retry, bootstrap succeeds)
  install_failed → install_failed        (retry, bootstrap fails)
"""
from __future__ import annotations

import datetime as dt
import json
import os
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

from agent import config as config_mod
from agent import launchd
from agent import runner


HOME = Path.home()
PLIST_PATH = HOME / "Library" / "LaunchAgents" / f"{launchd.LABEL}.plist"
SYMLINK_PATH = HOME / ".local" / "bin" / "devscan"
CONFIG_PATH = config_mod.DEFAULT_PATH
STATE_PATH = runner.STATE_PATH
LOG_PATH = runner.LOG_PATH
ERR_PATH = runner.CACHE_DIR / "agent.err"
DEVSCAN_BIN = runner.DEVSCAN_BIN


def _read_state() -> dict:
    if not STATE_PATH.is_file():
        return {}
    try:
        return json.loads(STATE_PATH.read_text())
    except (OSError, json.JSONDecodeError):
        return {}


def _update_state(updates: dict) -> None:
    STATE_PATH.parent.mkdir(parents=True, exist_ok=True)
    state = _read_state()
    state.update(updates)
    tmp = STATE_PATH.with_suffix(STATE_PATH.suffix + ".tmp")
    tmp.write_text(json.dumps(state, indent=2))
    tmp.replace(STATE_PATH)


def _can_manage_symlink(link: Path) -> bool:
    """Symlink is ours to create/delete: missing, or realpath ends with devscan/devscan."""
    if not link.is_symlink() and not link.exists():
        return True
    if link.is_symlink():
        try:
            target = link.resolve(strict=False)
        except OSError:
            return False
        return target.name == "devscan" and target.parent.name == "devscan"
    return False


def _refresh_symlink() -> None:
    SYMLINK_PATH.parent.mkdir(parents=True, exist_ok=True)
    if SYMLINK_PATH.is_symlink() or SYMLINK_PATH.exists():
        SYMLINK_PATH.unlink()
    SYMLINK_PATH.symlink_to(DEVSCAN_BIN)


def _bak_path(p: Path) -> Path:
    return p.with_suffix(p.suffix + ".bak")


def _tmp_path(p: Path) -> Path:
    return p.with_suffix(p.suffix + ".tmp")


def install_from_cfg(cfg: config_mod.Config) -> int:
    config_mod.validate(cfg)

    state = _read_state()
    install_status = state.get("install", "absent")

    # step 1: tear down current job (per state-machine)
    if install_status == "ok":
        try:
            launchd.bootout()
        except subprocess.CalledProcessError as exc:
            print(f"bootout failed (state was 'ok'): {exc.stderr or exc}", file=sys.stderr)
            return 1
    elif install_status == "install_failed":
        try:
            launchd.bootout()
        except subprocess.CalledProcessError:
            pass  # may already be gone

    had_prior_config = CONFIG_PATH.is_file()
    had_prior_plist = PLIST_PATH.is_file()

    config_tmp = _tmp_path(CONFIG_PATH)
    config_bak = _bak_path(CONFIG_PATH)
    plist_tmp = _tmp_path(PLIST_PATH)
    plist_bak = _bak_path(PLIST_PATH)

    CONFIG_PATH.parent.mkdir(parents=True, exist_ok=True)
    PLIST_PATH.parent.mkdir(parents=True, exist_ok=True)
    runner.CACHE_DIR.mkdir(parents=True, exist_ok=True)

    # step 2: stage config + back up current
    config_tmp.write_text(config_mod.render(cfg))
    if had_prior_config:
        shutil.copy2(CONFIG_PATH, config_bak)

    # step 3: generate plist into tmp
    env = launchd.resolve_path_env()
    program_args = [str(SYMLINK_PATH), "agent", "run", "--from-launchd"]
    try:
        plist_bytes = launchd.build_plist(
            program_args, cfg.schedule, LOG_PATH, ERR_PATH, env,
        )
    except (ValueError, config_mod.ConfigError) as exc:
        config_tmp.unlink(missing_ok=True)
        config_bak.unlink(missing_ok=True)
        print(f"plist build failed: {exc}", file=sys.stderr)
        return 1
    plist_tmp.write_bytes(plist_bytes)

    # step 4: lint
    try:
        launchd.lint_plist(plist_tmp)
    except subprocess.CalledProcessError as exc:
        plist_tmp.unlink(missing_ok=True)
        config_tmp.unlink(missing_ok=True)
        config_bak.unlink(missing_ok=True)
        print(
            f"plutil -lint rejected generated plist: {exc.stderr.decode() if exc.stderr else ''}",
            file=sys.stderr,
        )
        return 1

    # step 5: back up existing plist, replace plist + config atomically
    if had_prior_plist:
        shutil.copy2(PLIST_PATH, plist_bak)
    plist_tmp.replace(PLIST_PATH)
    config_tmp.replace(CONFIG_PATH)

    # step 6: refresh symlink (ownership rule)
    if not _can_manage_symlink(SYMLINK_PATH):
        print(
            f"symlink {SYMLINK_PATH} already exists and does not point into "
            f"devscan/devscan; refusing to overwrite",
            file=sys.stderr,
        )
        # rollback plist + config
        PLIST_PATH.unlink(missing_ok=True)
        if had_prior_plist:
            plist_bak.replace(PLIST_PATH)
        if had_prior_config:
            config_bak.replace(CONFIG_PATH)
        else:
            CONFIG_PATH.unlink(missing_ok=True)
        return 1
    try:
        _refresh_symlink()
    except OSError as exc:
        print(f"symlink refresh failed: {exc}", file=sys.stderr)
        PLIST_PATH.unlink(missing_ok=True)
        if had_prior_plist:
            plist_bak.replace(PLIST_PATH)
        if had_prior_config:
            config_bak.replace(CONFIG_PATH)
        else:
            CONFIG_PATH.unlink(missing_ok=True)
        return 1

    # step 7: record launcher path (install status stays at prior value until step 9)
    _update_state({
        "launcher_path": str(SYMLINK_PATH),
        "install_started_at": dt.datetime.now().isoformat(),
    })

    # step 8: bootstrap
    try:
        launchd.bootstrap(PLIST_PATH)
    except subprocess.CalledProcessError as exc:
        return _handle_bootstrap_failure(
            exc, had_prior_plist=had_prior_plist, had_prior_config=had_prior_config,
            plist_bak=plist_bak, config_bak=config_bak,
        )

    # step 9: success — flip install field, drop backups
    _update_state({
        "install": "ok",
        "install_completed_at": dt.datetime.now().isoformat(),
        "install_notes": None,
    })
    config_bak.unlink(missing_ok=True)
    plist_bak.unlink(missing_ok=True)
    print(f"agent installed (label {launchd.LABEL})", file=sys.stderr)
    return 0


def _handle_bootstrap_failure(
    exc: subprocess.CalledProcessError,
    *,
    had_prior_plist: bool,
    had_prior_config: bool,
    plist_bak: Path,
    config_bak: Path,
) -> int:
    stderr = exc.stderr.decode() if isinstance(exc.stderr, (bytes, bytearray)) else (exc.stderr or "")
    print(f"launchctl bootstrap failed: {stderr}", file=sys.stderr)

    try:
        launchd.bootout()
    except subprocess.CalledProcessError:
        pass

    PLIST_PATH.unlink(missing_ok=True)
    if SYMLINK_PATH.is_symlink() and _can_manage_symlink(SYMLINK_PATH):
        try:
            SYMLINK_PATH.unlink()
        except OSError:
            pass

    install_state = "install_failed"
    notes: str | None = None
    if had_prior_plist:
        plist_bak.replace(PLIST_PATH)
        try:
            launchd.bootstrap(PLIST_PATH)
            install_state = "ok"
            notes = "rolled back to prior plist"
            print(
                "secondary bootstrap of .bak succeeded; prior agent is loaded again",
                file=sys.stderr,
            )
        except subprocess.CalledProcessError as exc2:
            sec_stderr = exc2.stderr.decode() if isinstance(exc2.stderr, (bytes, bytearray)) else (exc2.stderr or "")
            print(
                f"secondary bootstrap of .bak FAILED; no agent is loaded: {sec_stderr}",
                file=sys.stderr,
            )

    if had_prior_config:
        config_bak.replace(CONFIG_PATH)
    else:
        CONFIG_PATH.unlink(missing_ok=True)

    update: dict = {"install": install_state}
    if notes is not None:
        update["install_notes"] = notes
    _update_state(update)
    return 1


def uninstall() -> int:
    try:
        launchd.bootout()
    except subprocess.CalledProcessError as exc:
        stderr = exc.stderr.decode() if isinstance(exc.stderr, (bytes, bytearray)) else (exc.stderr or "")
        print(f"bootout warn: {stderr}", file=sys.stderr)

    PLIST_PATH.unlink(missing_ok=True)
    CONFIG_PATH.unlink(missing_ok=True)
    if SYMLINK_PATH.is_symlink() and _can_manage_symlink(SYMLINK_PATH):
        SYMLINK_PATH.unlink(missing_ok=True)
    STATE_PATH.unlink(missing_ok=True)
    print(f"agent uninstalled (label {launchd.LABEL})", file=sys.stderr)
    return 0


def _fmt_schedule(s: config_mod.ScheduleConfig) -> str:
    if s.kind == "interval":
        return f"every {s.seconds}s (interval)"
    if s.kind == "daily":
        return f"daily at {s.hour:02d}:{s.minute:02d}"
    if s.kind == "weekly":
        return f"weekly d={s.weekday} at {s.hour:02d}:{s.minute:02d}"
    if s.kind == "cron":
        return f"cron {s.cron!r}"
    return f"unknown ({s.kind!r})"


def status() -> int:
    state = _read_state()
    job_state = launchd.print_state()

    print(f"label         : {launchd.LABEL}")
    print(f"loaded        : {job_state.loaded}")
    if job_state.state:
        print(f"job state     : {job_state.state}")
    if job_state.last_exit_code is not None:
        print(f"last exit     : {job_state.last_exit_code}")
    print(f"install state : {state.get('install', 'absent')}")
    if state.get("install_notes"):
        print(f"install notes : {state['install_notes']}")

    launcher = state.get("launcher_path")
    if launcher:
        if Path(launcher).exists():
            print(f"launcher      : {launcher}")
        else:
            print(f"launcher      : {launcher} (target missing)")

    try:
        cfg = config_mod.load()
        print(f"schedule      : {_fmt_schedule(cfg.schedule)}")
        print(f"threshold     : {cfg.agent.threshold}")
        print(f"roots         : {', '.join(str(r) for r in cfg.agent.roots) or '(none)'}")
    except config_mod.ConfigError as exc:
        print(f"config        : error: {exc}")

    if state.get("run_started_at"):
        print(f"last run      : {state['run_started_at']}")
    if state.get("roots"):
        total_ch = sum(r.get("critical_or_high", 0) for r in state["roots"])
        print(f"last findings : {total_ch} critical/high")
    if state.get("transport_failed_roots"):
        print(f"transport fail: {state['transport_failed_roots']}")
    print(f"log           : {LOG_PATH}")
    return 0


def show_last() -> int:
    state = _read_state()
    summaries = state.get("summary_paths") or []
    if not summaries:
        print(
            "no summary available; run `devscan agent run --force` first",
            file=sys.stderr,
        )
        return 1
    path = summaries[-1]
    if not Path(path).is_file():
        print(f"latest summary not on disk: {path}", file=sys.stderr)
        return 1
    editor = os.environ.get("EDITOR")
    if editor:
        cmd = shlex.split(editor) + [path]
    else:
        cmd = ["open", path]
    proc = subprocess.run(cmd)
    return proc.returncode
