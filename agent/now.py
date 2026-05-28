"""Interactive on-demand scan with live TUI.

`devscan agent now` runs sequential scans with:
  - ScanScreen: live progress cards, live findings log
  - ReviewScreen: aggregate summary, navigable findings, report actions

Exit code semantics (differs from run_tick):
  0 — all roots clean
  1 — pre-flight refusal (no roots, no TTY, lock held, fixture error)
  2 — one or more findings above threshold
  3 — one or more transport failures
  130 — user interrupt (Ctrl-C / quit before completion)

Lock semantics: `now` returns 1 on lock contention (human-driven; operator
sees a clear error). `run_tick` returns 0 (launchd-friendly silent no-op).

Notifications: `now` skips notify.dispatch. The user is already looking at
the TUI; a popup duplicates the LiveFindingsLog.
"""
from __future__ import annotations

import asyncio
import datetime as dt
import fcntl
import json
import sys
from dataclasses import dataclass, field
from pathlib import Path

from textual.app import App, ComposeResult
from textual.containers import Container, VerticalScroll
from textual.widgets import Footer, Header, Log, Static

from agent import config as config_mod
from agent import runner


@dataclass
class RootCard:
    """Live progress card for a single root during scan."""
    root: Path
    status: str = "queued"  # queued, scanning, done, error
    packages: int = 0
    findings: int = 0
    phase: str = ""


@dataclass
class ScanResult:
    """Aggregate scan result across all roots."""
    run_started: dt.datetime
    roots: list[runner.RootResult] = field(default_factory=list)


async def _drain_stderr(
    proc: asyncio.subprocess.Process,
    log: Log,
    stderr_log_path: Path,
) -> None:
    """Stream subprocess stderr line by line into the findings log and to disk.

    Devscan writes catalog-pull and scan progress to stderr; surfacing it live
    is the only way the user sees activity during the (silent) ndjson-less
    phases of a scan.
    """
    assert proc.stderr is not None
    with stderr_log_path.open("w") as fh:
        while True:
            line = await proc.stderr.readline()
            if not line:
                break
            text = line.decode("utf-8", errors="replace").rstrip("\n")
            fh.write(text + "\n")
            fh.flush()
            if text:
                log.write_line(text)


async def tail_ndjson(
    path: Path,
    card: "RootCard",
    log: Log,
    card_widget: "RootCardWidget",
    cancelled_event: asyncio.Event,
) -> None:
    """Poll and stream NDJSON lines as they appear in scan output.

    Offset-based file reading; no inotify dep. Polls every 200ms during
    quiet periods, faster when data arrives.
    """
    offset = 0
    while not cancelled_event.is_set():
        if not path.exists():
            try:
                await asyncio.wait_for(cancelled_event.wait(), timeout=0.1)
                return
            except asyncio.TimeoutError:
                continue
        try:
            with path.open() as fh:
                fh.seek(offset)
                new = fh.read()
                offset = fh.tell()
        except OSError:
            await asyncio.sleep(0.1)
            continue

        if new:
            updated = False
            for line in new.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    continue

                rt = rec.get("record_type")
                if rt == "package":
                    card.packages += 1
                    updated = True
                elif rt == "finding":
                    card.findings += 1
                    sev = str(rec.get("severity", "unknown")).upper()
                    eco = rec.get("ecosystem", "?")
                    pkg = rec.get("package_name", "?")
                    ver = rec.get("version", "?")
                    src = rec.get("source_file", "")
                    log.write_line(f"[{sev}] {eco:6} {pkg}@{ver}  {src}")
                    updated = True
                elif rt == "scan_summary":
                    card.phase = "finalizing"
                    updated = True
            if updated:
                card_widget.refresh()
            await asyncio.sleep(0.05)
        else:
            await asyncio.sleep(0.2)


class RootCardWidget(Static):
    """Single root progress card."""

    def __init__(self, card: RootCard) -> None:
        super().__init__(markup=False)
        self.card = card

    def render(self) -> str:
        badges = {"queued": "o", "scanning": "*", "done": "+", "error": "x"}
        badge = badges.get(self.card.status, "?")
        root_str = str(self.card.root)
        if len(root_str) > 38:
            root_str = "..." + root_str[-35:]
        pkg_str = str(self.card.packages) if self.card.status != "queued" else "-"
        find_str = str(self.card.findings) if self.card.status != "queued" else "-"
        phase = f"  {self.card.phase}" if self.card.phase else ""
        return f"{badge} {self.card.status:<8} {root_str:<38}  pkg {pkg_str:>4}  find {find_str:>3}{phase}"


class ScanScreen(Container):
    """Live scan progress with per-root cards and findings log."""

    def __init__(self, cards: list[RootCard]) -> None:
        super().__init__(id="scan-screen")
        self.cards = cards
        self.card_widgets: dict[Path, RootCardWidget] = {}
        self.findings_log: Log | None = None

    def compose(self) -> ComposeResult:
        ts = dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        yield Static(f"devscan agent | {ts}", id="scan-header")
        with VerticalScroll(id="cards-container"):
            for card in self.cards:
                widget = RootCardWidget(card)
                self.card_widgets[card.root] = widget
                yield widget
        yield Static("Live findings", classes="section-header")
        log = Log(id="findings-log")
        self.findings_log = log
        yield log
        yield Static("q quit", id="scan-footer")

    def get_log(self) -> Log:
        assert self.findings_log is not None, "findings_log not yet composed"
        return self.findings_log


class ReviewScreen(Container):
    """Post-scan review: aggregate summary, per-root rows, findings list."""

    def __init__(self, scan_result: ScanResult) -> None:
        super().__init__(id="review-screen")
        self.scan_result = scan_result

    def compose(self) -> ComposeResult:
        roots = self.scan_result.roots
        total_findings = sum(len(r.findings) for r in roots)
        transport_failed = sum(1 for r in roots if r.transport_failed)
        crit = sum(1 for r in roots for f in r.findings if str(f.get("severity", "")).lower() == "critical")
        high = sum(1 for r in roots for f in r.findings if str(f.get("severity", "")).lower() == "high")

        yield Static(
            f"Run complete | {len(roots)} roots | {total_findings} findings",
            id="review-header",
        )
        yield Static(f"critical {crit} | high {high} | transport-failed {transport_failed}")

        yield Static("Roots", classes="section-header")
        with VerticalScroll(id="roots-list"):
            for r in roots:
                status = "+" if not r.transport_failed else "x"
                nfindings = len(r.findings)
                summary_path = str(r.summary_path) if r.summary_path else "(none)"
                yield Static(f"{status} {r.root.name:20}  {nfindings:>3} findings  {summary_path}")

        yield Static("Findings", classes="section-header")
        with VerticalScroll(id="findings-table"):
            any_yielded = False
            for r in roots:
                for f in r.findings:
                    any_yielded = True
                    sev = str(f.get("severity", "?")).upper()
                    eco = f.get("ecosystem", "?")
                    pkg = f.get("package_name", "?")
                    ver = f.get("version", "?")
                    src = f.get("source_file", "")
                    yield Static(f"  {sev:<8} {eco:<6}  {pkg}@{ver}  {src}", markup=False)
            if not any_yielded:
                yield Static("  (none above threshold)")

        yield Static("q quit", id="review-footer")


class NowApp(App[int]):
    """Main application orchestrating the scan and review screens."""

    CSS = """
    Screen { layout: vertical; }
    #scan-header { dock: top; height: 1; background: $boost; }
    #scan-footer { dock: bottom; height: 1; background: $boost; }
    #review-header { dock: top; height: 1; background: $boost; text-style: bold; }
    #review-footer { dock: bottom; height: 1; background: $boost; }
    .section-header { text-style: bold; margin-top: 1; }
    #findings-log { height: 1fr; min-height: 5; }
    #cards-container { height: auto; max-height: 12; }
    #roots-list { height: auto; max-height: 8; }
    #findings-table { height: 1fr; min-height: 5; }
    """

    BINDINGS = [
        ("q", "quit", "Quit"),
        ("ctrl+c", "quit", "Quit"),
    ]

    def __init__(
        self,
        cfg: config_mod.Config,
        *,
        dry_run: bool = False,
        fixture_dir: Path | None = None,
    ) -> None:
        super().__init__()
        self.cfg = cfg
        self.dry_run = dry_run
        self.fixture_dir = fixture_dir
        self.scan_result: ScanResult | None = None
        self.root_cards: list[RootCard] = [RootCard(root=r) for r in cfg.agent.roots]
        self.scan_screen: ScanScreen | None = None
        self.worker_task: asyncio.Task[None] | None = None
        self.interrupted = False

    def compose(self) -> ComposeResult:
        yield Header(show_clock=False)
        screen = ScanScreen(self.root_cards)
        self.scan_screen = screen
        yield screen
        yield Footer()

    def on_mount(self) -> None:
        self.worker_task = asyncio.create_task(self._run_scans())

    async def _run_scans(self) -> None:
        """Main orchestration: spawn sequential scans, tail output, collect results."""
        try:
            run_started = dt.datetime.now()
            ts = run_started.strftime("%Y%m%d_%H%M%S")
            run_dir = runner.REPORTS_ROOT / ts
            run_dir.mkdir(parents=True, exist_ok=True)

            results: list[runner.RootResult] = []
            assert self.scan_screen is not None
            log = self.scan_screen.get_log()

            for root, card in zip(self.cfg.agent.roots, self.root_cards):
                if self.interrupted:
                    break

                card.status = "scanning"
                card_widget = self.scan_screen.card_widgets[root]
                card_widget.refresh()

                slug = runner._slug(root)
                out_dir = run_dir / slug
                out_dir.mkdir(parents=True, exist_ok=True)
                ndjson_path = out_dir / "scan.ndjson"

                cancelled_event = asyncio.Event()
                tailer = asyncio.create_task(
                    tail_ndjson(ndjson_path, card, log, card_widget, cancelled_event)
                )

                try:
                    if self.dry_run:
                        if self.fixture_dir is None:
                            result = runner.RootResult(
                                root=root, exit_code=-1, summary_path=None,
                                critical_or_high=0, transport_failed=True,
                                error="dry_run requires fixture_dir",
                            )
                        else:
                            summary_json, err = runner.load_fixture(root, self.fixture_dir)
                            exit_code = 0 if summary_json else -1
                            result = runner.summarize_root(
                                self.cfg, root, summary_json, exit_code, err
                            )
                    else:
                        cmd = runner.build_scan_argv(self.cfg, root, out_dir)
                        stderr_log_path = out_dir / "stderr.log"
                        scan_started = dt.datetime.now()
                        log.write_line(f"==> scanning {root}")

                        try:
                            proc = await asyncio.create_subprocess_exec(
                                *cmd,
                                stdout=asyncio.subprocess.DEVNULL,
                                stderr=asyncio.subprocess.PIPE,
                            )
                            stderr_reader = asyncio.create_task(
                                _drain_stderr(proc, log, stderr_log_path)
                            )
                            exit_code = await proc.wait()
                            await stderr_reader

                            elapsed = (dt.datetime.now() - scan_started).total_seconds()
                            log.write_line(
                                f"==> scan finished in {elapsed:.1f}s "
                                f"(exit={exit_code})"
                            )

                            summary_json = out_dir / "summary.json"
                            result = runner.summarize_root(
                                self.cfg, root,
                                summary_json if summary_json.is_file() else None,
                                exit_code,
                                None if summary_json.is_file() else "summary.json missing after scan",
                            )
                        except OSError as exc:
                            log.write_line(f"==> spawn failed: {exc}")
                            result = runner.RootResult(
                                root=root, exit_code=-1, summary_path=None,
                                critical_or_high=0, transport_failed=True,
                                error=f"failed to spawn: {exc}",
                            )

                    card.status = "done" if not result.transport_failed else "error"
                    card_widget.refresh()
                finally:
                    cancelled_event.set()
                    try:
                        await asyncio.wait_for(tailer, timeout=1.0)
                    except asyncio.TimeoutError:
                        tailer.cancel()

                results.append(result)

            self.scan_result = ScanResult(run_started=run_started, roots=results)

            runner.write_state(run_started, results)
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
                    for r in results
                ],
            }
            runner.append_log(log_record)

            await self._show_review()
        except asyncio.CancelledError:
            self.interrupted = True
            raise

    async def _show_review(self) -> None:
        """Switch to ReviewScreen after scans complete."""
        if self.scan_result is None or self.scan_screen is None:
            return
        await self.scan_screen.remove()
        self.scan_screen = None
        review = ReviewScreen(self.scan_result)
        await self.mount(review)

    def action_quit(self) -> None:
        if self.worker_task and not self.worker_task.done():
            self.interrupted = True
            self.worker_task.cancel()
            self.exit(130)
            return
        exit_code = self._compute_exit_code(
            self.scan_result.roots if self.scan_result else []
        )
        self.exit(exit_code)

    @staticmethod
    def _compute_exit_code(results: list[runner.RootResult]) -> int:
        if not results:
            return 130
        if any(r.transport_failed for r in results):
            return 3
        if any(r.findings for r in results):
            return 2
        return 0


def run(
    cfg: config_mod.Config,
    *,
    dry_run: bool = False,
    fixture_dir: Path | None = None,
) -> int:
    """Main entry point for `devscan agent now`.

    Checks preconditions (roots, TTY, lock) before launching the TUI.
    """
    if not cfg.agent.roots:
        print("agent: no roots configured; run 'agent install'", file=sys.stderr)
        return 1

    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        print(
            "agent now requires a TTY; use 'agent run --force' for headless",
            file=sys.stderr,
        )
        return 1

    if dry_run and fixture_dir is None:
        print("dry-run requires --fixture", file=sys.stderr)
        return 1

    runner.CACHE_DIR.mkdir(parents=True, exist_ok=True)
    lock_file = runner.LOCK_PATH.open("w")
    try:
        fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        print(
            "another agent tick is in progress; wait for it or run 'agent status'",
            file=sys.stderr,
        )
        lock_file.close()
        return 1

    try:
        app = NowApp(cfg, dry_run=dry_run, fixture_dir=fixture_dir)
        rc = app.run()
        return rc if isinstance(rc, int) else 0
    except KeyboardInterrupt:
        return 130
    finally:
        try:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)
        finally:
            lock_file.close()


__all__ = ["run", "NowApp", "ScanScreen", "ReviewScreen", "RootCard", "ScanResult", "tail_ndjson"]
