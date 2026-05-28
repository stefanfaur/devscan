"""devscan agent CLI dispatch.

Routes `devscan agent <subcommand>` to the right handler.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


def _cmd_install(args: argparse.Namespace) -> int:
    from agent import config as config_mod
    from agent import install
    if getattr(args, "non_interactive", False):
        try:
            raw = json.load(sys.stdin)
        except json.JSONDecodeError as exc:
            print(f"install --non-interactive: invalid JSON on stdin: {exc}", file=sys.stderr)
            return 1
        try:
            cfg = config_mod.from_mapping(raw)
        except config_mod.ConfigError as exc:
            print(f"install: {exc}", file=sys.stderr)
            return 1
        return install.install_from_cfg(cfg)
    from agent import tui
    return tui.run()


def _cmd_uninstall(_args: argparse.Namespace) -> int:
    from agent import install
    return install.uninstall()


def _cmd_status(_args: argparse.Namespace) -> int:
    from agent import install
    return install.status()


def _cmd_show_last(_args: argparse.Namespace) -> int:
    from agent import install
    return install.show_last()


def _cmd_selftest(_args: argparse.Namespace) -> int:
    from agent import selftest
    return selftest.main()


def _cmd_now(args: argparse.Namespace) -> int:
    from agent import config as cfg_mod
    from agent import now
    try:
        cfg = cfg_mod.load()
    except cfg_mod.ConfigError as exc:
        print(f"agent config error: {exc}", file=sys.stderr)
        return 1
    fixture = Path(args.fixture) if getattr(args, "fixture", None) else None
    return now.run(cfg, dry_run=getattr(args, "dry_run", False), fixture_dir=fixture)


def _cmd_run(args: argparse.Namespace) -> int:
    if not (getattr(args, "from_launchd", False) or getattr(args, "force", False)):
        print(
            "agent run is the launchd entry; pass --from-launchd to invoke, "
            "or --force interactively",
            file=sys.stderr,
        )
        return 2
    from agent import config as cfg_mod
    from agent import runner
    try:
        cfg = cfg_mod.load()
    except cfg_mod.ConfigError as exc:
        print(f"agent config error: {exc}", file=sys.stderr)
        return 1
    fixture = Path(args.fixture) if getattr(args, "fixture", None) else None
    return runner.run_tick(cfg, dry_run=getattr(args, "dry_run", False), fixture_dir=fixture)


_DISPATCH = {
    "install": _cmd_install,
    "uninstall": _cmd_uninstall,
    "status": _cmd_status,
    "run": _cmd_run,
    "show-last": _cmd_show_last,
    "selftest": _cmd_selftest,
    "now": _cmd_now,
}


def main(args: argparse.Namespace) -> int:
    cmd = getattr(args, "agent_cmd", None)
    handler = _DISPATCH.get(cmd) if isinstance(cmd, str) else None
    if handler is None:
        print("agent: missing subcommand", file=sys.stderr)
        return 2
    return handler(args)
