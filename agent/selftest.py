"""Unit checks for the agent modules, invoked via `devscan agent selftest`.

Each step prints `[ok]` or `[fail]` and contributes its result to the overall
exit code. Exit 0 iff every step passes, 1 otherwise — matches devscan's
existing selftest contract so CI pipelines can gate on it identically.
"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from agent import config as config_mod
from agent import cron
from agent import launchd
from agent import notify
from agent import runner


_NO_COLOR = bool(os.environ.get("NO_COLOR")) or not sys.stderr.isatty()


def _c(code: str, msg: str) -> str:
    return msg if _NO_COLOR else f"\033[{code}m{msg}\033[0m"


def _ok(msg: str) -> None:
    print(_c("32", f"[ok] {msg}"), file=sys.stderr)


def _fail(msg: str) -> None:
    print(_c("31", f"[fail] {msg}"), file=sys.stderr)


def _step_cron() -> None:
    cases: list[tuple[str, list[dict[str, int]]]] = [
        ("0 8 * * 1-5", [{"Minute": 0, "Hour": 8, "Weekday": w} for w in range(1, 6)]),
        ("0 8 * * 0,7", [{"Minute": 0, "Hour": 8, "Weekday": 7}]),
        ("0,30 8,18 * * 1,3,5", [
            {"Minute": 0, "Hour": 8, "Weekday": 1},
            {"Minute": 30, "Hour": 8, "Weekday": 1},
            {"Minute": 0, "Hour": 18, "Weekday": 1},
            {"Minute": 30, "Hour": 18, "Weekday": 1},
            {"Minute": 0, "Hour": 8, "Weekday": 3},
            {"Minute": 30, "Hour": 8, "Weekday": 3},
            {"Minute": 0, "Hour": 18, "Weekday": 3},
            {"Minute": 30, "Hour": 18, "Weekday": 3},
            {"Minute": 0, "Hour": 8, "Weekday": 5},
            {"Minute": 30, "Hour": 8, "Weekday": 5},
            {"Minute": 0, "Hour": 18, "Weekday": 5},
            {"Minute": 30, "Hour": 18, "Weekday": 5},
        ]),
    ]
    for expr, expected in cases:
        got = cron.parse(expr)
        if got != expected:
            raise AssertionError(f"{expr!r} -> {got} != {expected}")
    bad = ["*/15 * * * *", "0 8 * * MON", "@daily", "0 8 1 * *", "0 8 * 1 *", "* * * * *"]
    for b in bad:
        try:
            cron.parse(b)
        except cron.CronError:
            continue
        raise AssertionError(f"expected CronError for {b!r}")


def _step_plist() -> None:
    schedules = [
        config_mod.ScheduleConfig(kind="interval", seconds=300),
        config_mod.ScheduleConfig(kind="daily", hour=8, minute=30),
        config_mod.ScheduleConfig(kind="weekly", hour=8, minute=30, weekday=1),
        config_mod.ScheduleConfig(kind="cron", cron="0,30 8,18 * * 1-5"),
    ]
    env = launchd.resolve_path_env()
    for s in schedules:
        plist = launchd.build_plist(
            ["/bin/true"], s,
            Path("/tmp/devscan-agent.log"), Path("/tmp/devscan-agent.err"), env,
        )
        with tempfile.NamedTemporaryFile(suffix=".plist", delete=False) as f:
            f.write(plist)
            tmp_path = Path(f.name)
        try:
            launchd.lint_plist(tmp_path)
        except subprocess.CalledProcessError as exc:
            raise AssertionError(
                f"plutil -lint rejected plist for kind={s.kind}: "
                f"{exc.stderr.decode() if exc.stderr else ''}"
            ) from exc
        finally:
            tmp_path.unlink(missing_ok=True)


def _step_config() -> None:
    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        root = td_path / "proj"
        root.mkdir()

        cfg = config_mod.Config(
            agent=config_mod.AgentConfig(
                roots=[root], threshold="critical",
                skip_osv=True, refresh_osv_each_run=False,
            ),
            schedule=config_mod.ScheduleConfig(kind="interval", seconds=3600),
            notify=config_mod.NotifyConfig(
                notification=True, sound=False,
                sound_name="Glass", open_on_click="summary",
            ),
        )
        config_mod.validate(cfg)
        cfg_path = td_path / "config.toml"
        config_mod.save(cfg, cfg_path)
        loaded = config_mod.load(cfg_path)
        if loaded != cfg:
            raise AssertionError(f"roundtrip mismatch: {loaded} != {cfg}")

        def _expect_raise(label: str, mutate) -> None:
            bad = config_mod.Config(
                agent=config_mod.AgentConfig(
                    roots=[root], threshold="critical",
                    skip_osv=False, refresh_osv_each_run=False,
                ),
                schedule=config_mod.ScheduleConfig(kind="interval", seconds=3600),
                notify=config_mod.NotifyConfig(
                    notification=True, sound=False,
                    sound_name="Glass", open_on_click="summary",
                ),
            )
            mutate(bad)
            try:
                config_mod.validate(bad)
            except config_mod.ConfigError:
                return
            raise AssertionError(f"validate should have raised for: {label}")

        _expect_raise("missing root", lambda c: c.agent.roots.__setitem__(0, td_path / "no-such"))
        _expect_raise("unknown threshold", lambda c: setattr(c.agent, "threshold", "nope"))
        _expect_raise("unknown kind", lambda c: setattr(c.schedule, "kind", "nope"))
        _expect_raise("out-of-range hour", lambda c: _set_schedule(c, kind="daily", hour=99, minute=0))
        _expect_raise("malformed cron", lambda c: _set_schedule(c, kind="cron", cron="bogus"))
        _expect_raise(
            "unknown sound",
            lambda c: (setattr(c.notify, "sound", True), setattr(c.notify, "sound_name", "DoesNotExist"))[1],
        )
        _expect_raise(
            "unknown open_on_click",
            lambda c: setattr(c.notify, "open_on_click", "nope"),
        )


def _set_schedule(cfg: config_mod.Config, *, kind: str, **fields) -> None:
    cfg.schedule.kind = kind  # type: ignore[assignment]
    for k, v in fields.items():
        setattr(cfg.schedule, k, v)


def _step_runner_dry() -> None:
    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        root = td_path / "proj"
        root.mkdir()
        slug = hashlib.sha1(str(root).encode()).hexdigest()[:12]
        fixt_root = td_path / "fixt"
        (fixt_root / slug).mkdir(parents=True)
        (fixt_root / slug / "summary.json").write_text(json.dumps({
            "scan_root": str(root),
            "critical_or_high": 1,
            "findings": [{
                "severity": "critical", "ecosystem": "npm",
                "package_name": "x", "version": "1.0.0",
                "catalog_id": "MAL-SELFTEST", "source_file": str(root / "package-lock.json"),
                "evidence": "selftest",
            }],
        }))

        cfg = config_mod.Config(
            agent=config_mod.AgentConfig(
                roots=[root], threshold="critical",
                skip_osv=True, refresh_osv_each_run=False,
            ),
            schedule=config_mod.ScheduleConfig(kind="interval", seconds=3600),
            notify=config_mod.NotifyConfig(
                notification=False, sound=False,
                sound_name="Glass", open_on_click="none",
            ),
        )

        cache_dir = td_path / "cache"
        cache_dir.mkdir()
        saved = (
            runner.CACHE_DIR, runner.STATE_PATH,
            runner.LOG_PATH, runner.LOCK_PATH, runner.REPORTS_ROOT,
        )
        runner.CACHE_DIR = cache_dir
        runner.STATE_PATH = cache_dir / "agent-state.json"
        runner.LOG_PATH = cache_dir / "agent.log"
        runner.LOCK_PATH = cache_dir / "agent.lock"
        runner.REPORTS_ROOT = td_path / "reports"
        try:
            rc = runner.run_tick(cfg, dry_run=True, fixture_dir=fixt_root)
            if rc != runner.EXIT_FINDINGS:
                raise AssertionError(f"expected exit {runner.EXIT_FINDINGS}, got {rc}")
            if not runner.STATE_PATH.is_file():
                raise AssertionError("agent-state.json not written")
            state = json.loads(runner.STATE_PATH.read_text())
            if not state.get("findings_present"):
                raise AssertionError(f"findings_present not set: {state}")
            if not runner.LOG_PATH.is_file():
                raise AssertionError("agent.log not written")
        finally:
            (runner.CACHE_DIR, runner.STATE_PATH,
             runner.LOG_PATH, runner.LOCK_PATH, runner.REPORTS_ROOT) = saved


def _step_now_dry() -> None:
    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        root = td_path / "proj"
        root.mkdir()
        slug = hashlib.sha1(str(root).encode()).hexdigest()[:12]
        fixt_root = td_path / "fixt"
        (fixt_root / slug).mkdir(parents=True)
        (fixt_root / slug / "summary.json").write_text(json.dumps({
            "scan_root": str(root),
            "critical_or_high": 2,
            "findings": [
                {
                    "severity": "critical", "ecosystem": "npm",
                    "package_name": "evil-pkg", "version": "1.0.0",
                    "catalog_id": "MAL-TEST",
                    "source_file": str(root / "package-lock.json"),
                    "evidence": "test",
                },
                {
                    "severity": "high", "ecosystem": "pypi",
                    "package_name": "shady", "version": "0.0.1",
                    "catalog_id": "MAL-TEST",
                    "source_file": str(root / "requirements.txt"),
                    "evidence": "test",
                },
            ],
        }))

        cfg = config_mod.Config(
            agent=config_mod.AgentConfig(
                roots=[root], threshold="critical",
                skip_osv=True, refresh_osv_each_run=False,
            ),
            schedule=config_mod.ScheduleConfig(kind="interval", seconds=3600),
            notify=config_mod.NotifyConfig(
                notification=False, sound=False,
                sound_name="Glass", open_on_click="none",
            ),
        )

        argv = runner.build_scan_argv(cfg, root, td_path / "out")
        if argv[1] != "scan" or argv[2] != str(root):
            raise AssertionError(f"unexpected build_scan_argv: {argv}")
        if "--skip-osv" not in argv:
            raise AssertionError(f"--skip-osv missing from argv: {argv}")
        if "--refresh-osv" in argv:
            raise AssertionError(f"--refresh-osv unexpectedly present: {argv}")

        summary_json, err = runner.load_fixture(root, fixt_root)
        if summary_json is None or err is not None:
            raise AssertionError(f"load_fixture failed: {err}")

        result = runner.summarize_root(cfg, root, summary_json, 0, None)
        if result.transport_failed:
            raise AssertionError("summarize_root should not mark fixture as transport-failed")
        if len(result.findings) != 1:
            raise AssertionError(
                f"expected 1 filtered finding (critical only), got {len(result.findings)}"
            )
        if result.critical_or_high != 2:
            raise AssertionError(
                f"expected critical_or_high=2, got {result.critical_or_high}"
            )


def _step_notify_smoke() -> None:
    payload = notify.NotifyPayload(
        title="devscan title", body="devscan body",
        sound_name="Glass", open_path=Path("/tmp/devscan-test"),
    )
    cmds = notify.dispatch(payload, dry_run=True)
    if len(cmds) != 3:
        raise AssertionError(f"expected 3 commands, got {len(cmds)}: {cmds}")
    if cmds[0][0] != "osascript" or "-e" not in cmds[0]:
        raise AssertionError(f"unexpected osascript shape: {cmds[0]}")
    if "devscan title" not in cmds[0][2] or "devscan body" not in cmds[0][2]:
        raise AssertionError(f"title/body missing from osascript: {cmds[0]}")
    if cmds[1] != ["afplay", "/System/Library/Sounds/Glass.aiff"]:
        raise AssertionError(f"unexpected afplay shape: {cmds[1]}")
    if cmds[2] != ["open", "/tmp/devscan-test"]:
        raise AssertionError(f"unexpected open shape: {cmds[2]}")


_STEPS: list[tuple[str, callable]] = [  # type: ignore[type-arg]
    ("cron round-trip", _step_cron),
    ("plist lint (all schedule kinds)", _step_plist),
    ("config validate + roundtrip", _step_config),
    ("runner dry-run with fixture", _step_runner_dry),
    ("now helpers with fixture", _step_now_dry),
    ("notify dispatch (dry-run)", _step_notify_smoke),
]


def main() -> int:
    failures = 0
    for label, fn in _STEPS:
        try:
            fn()
        except Exception as exc:
            _fail(f"{label}: {exc}")
            failures += 1
        else:
            _ok(label)
    return 0 if failures == 0 else 1
