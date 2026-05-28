"""Single agent tick: scan each root, aggregate findings, notify, record state.

Exit code semantics (collapsed for launchctl's `last exit code` field):
  0 — all roots clean
  2 — at least one finding above threshold
  3 — transport failure (subprocess error, missing/unparseable summary.json)

Transport beats findings (3 > 2). The full per-axis breakdown is recorded in
~/.cache/devscan/agent-state.json so `agent status` can render both signals.
"""
from __future__ import annotations

import datetime as dt
import fcntl
import hashlib
import json
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path

from agent import notify
from agent.config import Config

DEVSCAN_DIR = Path(__file__).resolve().parent.parent
DEVSCAN_BIN = DEVSCAN_DIR / "devscan"
REPORTS_ROOT = DEVSCAN_DIR / "reports" / "agent"

CACHE_DIR = Path("~/.cache/devscan").expanduser()
LOCK_PATH = CACHE_DIR / "agent.lock"
STATE_PATH = CACHE_DIR / "agent-state.json"
LOG_PATH = CACHE_DIR / "agent.log"


EXIT_CLEAN = 0
EXIT_FINDINGS = 2
EXIT_TRANSPORT = 3


@dataclass
class RootResult:
    root: Path
    exit_code: int
    summary_path: Path | None
    critical_or_high: int
    findings: list[dict] = field(default_factory=list)
    transport_failed: bool = False
    error: str | None = None


def _slug(root: Path) -> str:
    return hashlib.sha1(str(root).encode()).hexdigest()[:12]


def _passes_threshold(severity: str, threshold: str) -> bool:
    if threshold == "any":
        return True
    if threshold == "high":
        return severity in ("critical", "high")
    return severity == "critical"


def build_scan_argv(cfg: Config, root: Path, out_dir: Path) -> list[str]:
    """Build devscan scan command arguments for a root.

    Caller controls stdio/stderr redirection.
    """
    cmd: list[str] = [str(DEVSCAN_BIN), "scan", str(root), "--out-dir", str(out_dir)]
    if cfg.agent.skip_osv:
        cmd.append("--skip-osv")
    if cfg.agent.refresh_osv_each_run:
        cmd.append("--refresh-osv")
    return cmd


def _scan_one(
    cfg: Config,
    root: Path,
    out_dir: Path,
) -> tuple[int, Path | None, str | None]:
    out_dir.mkdir(parents=True, exist_ok=True)
    cmd = build_scan_argv(cfg, root, out_dir)
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True)
    except OSError as exc:
        return -1, None, f"failed to spawn devscan scan: {exc}"
    summary_json = out_dir / "summary.json"
    if not summary_json.is_file():
        return proc.returncode, None, (
            f"summary.json missing after scan; stderr: {proc.stderr[-400:]!r}"
        )
    return proc.returncode, summary_json, None


def load_fixture(root: Path, fixture_dir: Path) -> tuple[Path | None, str | None]:
    fix = fixture_dir / _slug(root) / "summary.json"
    if not fix.is_file():
        return None, f"fixture not found: {fix}"
    return fix, None


def summarize_root(
    cfg: Config,
    root: Path,
    summary_json: Path | None,
    exit_code: int,
    err: str | None,
) -> RootResult:
    """Summarize a single root's scan result.

    Called after spawn, whether from _scan_one (real) or fixture load (dry-run).
    Handles both success and transport-failure paths.
    """
    if summary_json is None:
        return RootResult(
            root=root, exit_code=exit_code, summary_path=None,
            critical_or_high=0, transport_failed=True, error=err,
        )

    try:
        data = json.loads(summary_json.read_text())
    except (OSError, json.JSONDecodeError) as exc:
        return RootResult(
            root=root, exit_code=exit_code, summary_path=summary_json,
            critical_or_high=0, transport_failed=True,
            error=f"unparseable summary.json: {exc}",
        )

    findings_raw = data.get("findings") or []
    filtered = [
        f for f in findings_raw
        if _passes_threshold(str(f.get("severity", "")).lower(), cfg.agent.threshold)
    ]
    crit_high = sum(
        1 for f in findings_raw
        if str(f.get("severity", "")).lower() in ("critical", "high")
    )
    summary_txt = summary_json.with_suffix(".txt") if summary_json.suffix == ".json" else None
    if summary_txt and not summary_txt.is_file():
        summary_txt = None
    return RootResult(
        root=root,
        exit_code=exit_code,
        summary_path=summary_txt or summary_json,
        critical_or_high=crit_high,
        findings=filtered,
    )


def _process_root(
    cfg: Config,
    root: Path,
    run_dir: Path,
    *,
    dry_run: bool,
    fixture_dir: Path | None,
) -> RootResult:
    if dry_run:
        if fixture_dir is None:
            return RootResult(
                root=root, exit_code=-1, summary_path=None,
                critical_or_high=0, transport_failed=True,
                error="dry_run requires fixture_dir",
            )
        summary_json, err = load_fixture(root, fixture_dir)
        exit_code = 0 if summary_json else -1
    else:
        out_dir = run_dir / _slug(root)
        exit_code, summary_json, err = _scan_one(cfg, root, out_dir)

    return summarize_root(cfg, root, summary_json, exit_code, err)


def write_state(run_started: dt.datetime, roots: list[RootResult]) -> None:
    transport_failed = [str(r.root) for r in roots if r.transport_failed]
    findings_present = any(r.findings for r in roots)
    summary_paths = [str(r.summary_path) for r in roots if r.summary_path is not None]
    existing: dict = {}
    if STATE_PATH.is_file():
        try:
            existing = json.loads(STATE_PATH.read_text())
        except (OSError, json.JSONDecodeError):
            existing = {}
    existing.update({
        "run_started_at": run_started.isoformat(),
        "roots": [
            {
                "root": str(r.root),
                "exit_code": r.exit_code,
                "summary_path": str(r.summary_path) if r.summary_path else None,
                "critical_or_high": r.critical_or_high,
                "transport_failed": r.transport_failed,
                "error": r.error,
            }
            for r in roots
        ],
        "transport_failed_roots": transport_failed,
        "findings_present": findings_present,
        "summary_paths": summary_paths,
    })
    tmp = STATE_PATH.with_suffix(STATE_PATH.suffix + ".tmp")
    tmp.write_text(json.dumps(existing, indent=2))
    tmp.replace(STATE_PATH)


def append_log(record: dict) -> None:
    LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    with LOG_PATH.open("a") as f:
        f.write(json.dumps(record) + "\n")


def _build_payload(cfg: Config, roots: list[RootResult]) -> notify.NotifyPayload:
    total_findings = sum(len(r.findings) for r in roots)
    title = f"devscan: {total_findings} finding(s) above threshold"
    bodies: list[str] = []
    for r in roots:
        if not r.findings:
            continue
        bodies.append(f"{r.root.name}: {len(r.findings)}")
    body = " · ".join(bodies) or "see logs"
    open_path: Path | None = None
    if cfg.notify.open_on_click == "summary":
        for r in roots:
            if r.summary_path is not None and r.findings:
                open_path = r.summary_path
                break
    elif cfg.notify.open_on_click == "reports_dir":
        for r in roots:
            if r.summary_path is not None:
                open_path = r.summary_path.parent
                break
    sound = cfg.notify.sound_name if cfg.notify.sound else None
    return notify.NotifyPayload(title=title, body=body, sound_name=sound, open_path=open_path)


def run_tick(cfg: Config, *, dry_run: bool = False, fixture_dir: Path | None = None) -> int:
    CACHE_DIR.mkdir(parents=True, exist_ok=True)

    lock_file = LOCK_PATH.open("w")
    try:
        fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        print("another agent tick is in progress; exiting 0", file=sys.stderr)
        lock_file.close()
        return EXIT_CLEAN

    try:
        run_started = dt.datetime.now()
        ts = run_started.strftime("%Y%m%d_%H%M%S")
        run_dir = REPORTS_ROOT / ts
        run_dir.mkdir(parents=True, exist_ok=True)

        roots = [
            _process_root(cfg, root, run_dir, dry_run=dry_run, fixture_dir=fixture_dir)
            for root in cfg.agent.roots
        ]

        write_state(run_started, roots)

        log_record = {
            "ts": run_started.isoformat(),
            "roots": [
                {
                    "root": str(r.root),
                    "exit_code": r.exit_code,
                    "critical_or_high": r.critical_or_high,
                    "filtered_findings": len(r.findings),
                    "transport_failed": r.transport_failed,
                }
                for r in roots
            ],
        }
        append_log(log_record)

        any_findings = any(r.findings for r in roots)
        if any_findings and cfg.notify.notification:
            try:
                notify.dispatch(_build_payload(cfg, roots), dry_run=dry_run)
            except Exception as exc:
                print(f"notify dispatch failed: {exc}", file=sys.stderr)

        if any(r.transport_failed for r in roots):
            return EXIT_TRANSPORT
        if any_findings:
            return EXIT_FINDINGS
        return EXIT_CLEAN
    finally:
        try:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)
        finally:
            lock_file.close()


__all__ = [
    "RootResult", "run_tick",
    "EXIT_CLEAN", "EXIT_FINDINGS", "EXIT_TRANSPORT",
    "REPORTS_ROOT", "CACHE_DIR", "STATE_PATH", "LOG_PATH", "LOCK_PATH",
    "build_scan_argv", "summarize_root", "load_fixture", "write_state", "append_log",
]
