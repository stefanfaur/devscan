#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.11"
# dependencies = [
#   "textual>=0.85,<1.0",
# ]
# ///
"""
devscan - supply-chain scanner orchestrator built on Perplexity Bumblebee.

Merges two catalog sources before each scan:
  - Perplexity threat_intel/  (sparse clone of perplexityai/bumblebee@main)
  - OSV.dev MAL- entries      (per-ecosystem zip dumps from public GCS)

Subcommands:
  scan            run a deep scan with merged catalogs (default)
  pull-catalogs   refresh catalogs without scanning
  selftest        synthetic positive control - confirms bumblebee fires
"""
from __future__ import annotations

import argparse
import datetime as dt
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
import zipfile
from collections import Counter
from pathlib import Path
from typing import Iterable

ECOSYSTEMS: dict[str, str] = {
    # OSV ecosystem -> Bumblebee ecosystem token
    "npm": "npm",
    "PyPI": "pypi",
    "Go": "go",
    "RubyGems": "rubygems",
    "Packagist": "packagist",
}
OSV_URL = "https://storage.googleapis.com/osv-vulnerabilities/{eco}/all.zip"
PERPLEXITY_REPO = "https://github.com/perplexityai/bumblebee.git"
PERPLEXITY_REF = "main"
USER_AGENT = "devscan/0.2"
CACHE_TTL_HOURS = 24
SUBCOMMANDS = {"scan", "pull-catalogs", "selftest", "agent"}

HERE = Path(__file__).resolve().parent
DEFAULT_CACHE = Path(os.environ.get("DEVSCAN_CACHE", Path.home() / ".cache/devscan"))


# --- logging --------------------------------------------------------------

NO_COLOR = bool(os.environ.get("NO_COLOR")) or not sys.stderr.isatty()


def _c(code: str, msg: str) -> str:
    return msg if NO_COLOR else f"\033[{code}m{msg}\033[0m"


def info(msg: str) -> None: print(_c("1", msg), file=sys.stderr, flush=True)
def ok(msg: str) -> None:   print(_c("32", msg), file=sys.stderr, flush=True)
def warn(msg: str) -> None: print(_c("33", msg), file=sys.stderr, flush=True)
def err(msg: str) -> None:  print(_c("31", msg), file=sys.stderr, flush=True)


def need(cmd: str) -> None:
    if shutil.which(cmd) is None:
        err(f"missing dependency: {cmd}")
        sys.exit(127)


# --- catalog: Perplexity ---------------------------------------------------

def pull_perplexity(catalog_dir: Path) -> int:
    info(f"==> Fetching Perplexity threat catalogs ({PERPLEXITY_REF})")
    catalog_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as tmp:
        subprocess.run(
            ["git", "clone", "--depth", "1", "--filter=blob:none", "--sparse",
             "--branch", PERPLEXITY_REF, PERPLEXITY_REPO, tmp],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        subprocess.run(
            ["git", "-C", tmp, "sparse-checkout", "set", "threat_intel"],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        src = Path(tmp) / "threat_intel"
        for f in src.iterdir():
            if f.suffix == ".json":
                shutil.copy2(f, catalog_dir / f.name)
    n = len(list(catalog_dir.glob("*.json")))
    ok(f"    {n} Perplexity catalog(s) ready")
    return n


# --- catalog: OSV ---------------------------------------------------------

def _cache_fresh(path: Path) -> bool:
    if not path.is_file():
        return False
    age = dt.datetime.now() - dt.datetime.fromtimestamp(path.stat().st_mtime)
    return age < dt.timedelta(hours=CACHE_TTL_HOURS)


def fetch_osv_zip(eco: str, cache_dir: Path, refresh: bool) -> bytes | None:
    cache_dir.mkdir(parents=True, exist_ok=True)
    cache_path = cache_dir / f"{eco}.zip"
    etag_path = cache_dir / f"{eco}.zip.etag"
    url = OSV_URL.format(eco=eco)
    headers = {"User-Agent": USER_AGENT}
    cached_etag = etag_path.read_text().strip() if etag_path.is_file() else ""
    if not refresh and cache_path.is_file() and cached_etag:
        headers["If-None-Match"] = cached_etag
    info(f"  [{eco}] checking {url}")
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=180) as resp:
            data = resp.read()
            new_etag = resp.headers.get("ETag", "")
    except urllib.error.HTTPError as e:
        if e.code == 304 and cache_path.is_file():
            info(f"  [{eco}] unchanged (304), reusing {cache_path.stat().st_size:,} bytes")
            return cache_path.read_bytes()
        warn(f"  [{eco}] download failed: HTTP {e.code}")
        if cache_path.is_file() and _cache_fresh(cache_path):
            warn(f"  [{eco}] falling back to cached zip")
            return cache_path.read_bytes()
        return None
    except Exception as e:
        warn(f"  [{eco}] download failed: {e}")
        if cache_path.is_file() and _cache_fresh(cache_path):
            warn(f"  [{eco}] falling back to cached zip")
            return cache_path.read_bytes()
        return None
    cache_path.write_bytes(data)
    if new_etag:
        etag_path.write_text(new_etag)
    elif etag_path.exists():
        etag_path.unlink()
    info(f"  [{eco}] downloaded {len(data):,} bytes")
    return data


def best_source(rec: dict) -> str:
    refs = rec.get("references") or []
    for r in refs:
        if r.get("type") in ("ADVISORY", "REPORT") and r.get("url"):
            return r["url"]
    for r in refs:
        if r.get("url"):
            return r["url"]
    return f"https://osv.dev/vulnerability/{rec.get('id', '')}"


def extract_mal_entries(zbytes: bytes, osv_eco: str, bb_eco: str) -> list[dict]:
    out: list[dict] = []
    with zipfile.ZipFile(io.BytesIO(zbytes)) as zf:
        for member in zf.namelist():
            if not member.endswith(".json"):
                continue
            with zf.open(member) as fh:
                try:
                    rec = json.load(fh)
                except json.JSONDecodeError:
                    continue
            if not str(rec.get("id", "")).startswith("MAL-"):
                continue
            if rec.get("withdrawn"):
                continue
            summary = rec.get("summary") or rec["id"]
            source = best_source(rec)
            for aff in rec.get("affected") or []:
                pkg = aff.get("package") or {}
                if pkg.get("ecosystem") != osv_eco:
                    continue
                name = pkg.get("name")
                versions = aff.get("versions") or []
                if not name or not versions:
                    continue
                out.append({
                    "id": rec["id"],
                    "name": f"{name} ({summary})",
                    "ecosystem": bb_eco,
                    "package": name,
                    "versions": list(versions),
                    "severity": "critical",
                    "source": source,
                })
    return out


def write_osv_catalog(eco: str, entries: list[dict], out_dir: Path) -> Path:
    catalog = {
        "schema_version": "0.1.0",
        "catalog_id": f"osv-mal-{eco}",
        "name": f"OSV malicious packages ({eco}) - auto-generated by devscan",
        "entries": entries,
    }
    path = out_dir / f"osv-mal-{eco}.json"
    path.write_text(json.dumps(catalog, indent=2))
    return path


def pull_osv(catalog_dir: Path, cache_dir: Path, refresh: bool) -> int:
    info("==> Augmenting with OSV MAL- feed")
    total = 0
    for osv_eco, bb_eco in ECOSYSTEMS.items():
        data = fetch_osv_zip(osv_eco, cache_dir, refresh)
        if data is None:
            continue
        entries = extract_mal_entries(data, osv_eco, bb_eco)
        if not entries:
            info(f"  [{osv_eco}] 0 MAL- entries - skipped")
            continue
        path = write_osv_catalog(bb_eco, entries, catalog_dir)
        info(f"  [{osv_eco}] {len(entries):,} entries -> {path.name}")
        total += len(entries)
    ok(f"    {total:,} OSV MAL- entries merged")
    return total


# --- bumblebee ------------------------------------------------------------

def run_bumblebee(scan_root: Path, catalog_dir: Path, ndjson_out: Path,
                  stderr_out: Path, max_duration: str) -> int:
    info(f"==> Running deep scan: {scan_root}")
    with ndjson_out.open("wb") as out, stderr_out.open("wb") as ep:
        proc = subprocess.run(
            ["bumblebee", "scan",
             "--profile", "deep",
             "--root", str(scan_root),
             "--exposure-catalog", str(catalog_dir),
             "--max-duration", max_duration],
            stdout=out, stderr=ep,
        )
    if proc.returncode != 0:
        warn(f"    bumblebee exit={proc.returncode} (see {stderr_out})")
    return proc.returncode


# --- summary --------------------------------------------------------------

def iter_ndjson(path: Path) -> Iterable[dict]:
    with path.open() as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                yield json.loads(line)
            except json.JSONDecodeError:
                continue


def build_summary(ndjson_path: Path, catalog_dir: Path,
                  summary_path: Path, json_path: Path,
                  scan_root: Path, started: str) -> dict:
    info("==> Building summary")

    eco_conf: Counter[tuple[str, str]] = Counter()
    eco_total: Counter[str] = Counter()
    findings_by_sev: Counter[str] = Counter()
    files_by_count: Counter[str] = Counter()
    project_paths: set[str] = set()
    findings: list[dict] = []
    scan_summary: dict | None = None
    package_count = finding_count = raw_lines = 0

    for rec in iter_ndjson(ndjson_path):
        raw_lines += 1
        rt = rec.get("record_type")
        if rt == "package":
            package_count += 1
            eco = rec.get("ecosystem", "?")
            eco_conf[(eco, rec.get("confidence", "?"))] += 1
            eco_total[eco] += 1
            sf = rec.get("source_file")
            if sf:
                files_by_count[sf] += 1
            pp = rec.get("project_path")
            if pp:
                project_paths.add(pp)
        elif rt == "finding":
            finding_count += 1
            findings_by_sev[rec.get("severity", "unknown")] += 1
            findings.append(rec)
        elif rt == "scan_summary":
            scan_summary = rec

    crit_high = sum(c for s, c in findings_by_sev.items() if s in ("critical", "high"))

    cat_entries: list[tuple[int, str]] = []
    cat_total = 0
    for cf in sorted(catalog_dir.glob("*.json")):
        try:
            n = len(json.loads(cf.read_text()).get("entries") or [])
        except Exception:
            n = -1
        cat_entries.append((n, cf.name))
        if n > 0:
            cat_total += n

    out: list[str] = []
    p = out.append
    p("Devscan summary")
    p("===============")
    p(f"Scan root      : {scan_root}")
    p(f"Started        : {started}")
    p(f"Total catalogs : {len(cat_entries)} files / {cat_total:,} pkg@version pairs")
    p(f"Raw NDJSON     : {ndjson_path}")
    p(f"Records        : {raw_lines:,} total | {package_count:,} packages | {finding_count:,} findings")
    p("")
    p("## Catalog entry counts")
    for n, name in sorted(cat_entries, reverse=True):
        p(f"  {n:>6}  {name}")
    p("")
    if scan_summary:
        p("## scan_summary")
        p(json.dumps(scan_summary, indent=2))
        p("")
    p("## Packages by ecosystem x confidence")
    for (eco, conf), n in sorted(eco_conf.items(), key=lambda kv: -kv[1]):
        p(f"  {n:>6}  {eco}  {conf}")
    p("")
    p("## Findings by severity")
    if findings_by_sev:
        for sev, n in sorted(findings_by_sev.items(), key=lambda kv: -kv[1]):
            p(f"  {n:>6}  {sev}")
        p("")
        p("## Findings detail")
        for f in findings:
            sev = (f.get("severity") or "?").upper()
            p(f"  [{sev}] {f.get('ecosystem')} {f.get('package_name')}@{f.get('version')}")
            p(f"      catalog : {f.get('catalog_id')} ({f.get('catalog_name', '-')})")
            p(f"      source  : {f.get('source_file') or f.get('project_path') or '-'}")
            p(f"      evidence: {f.get('evidence', '-')}")
            p("")
    else:
        p("  no exposure matches against merged catalog set")
    p("")
    p(f"## Unique projects detected: {len(project_paths)}")
    p("")
    p("## Top 20 source files by package count")
    for path, n in files_by_count.most_common(20):
        p(f"  {n:>6}  {path}")

    text = "\n".join(out) + "\n"
    summary_path.write_text(text)
    sys.stdout.write(text)
    sys.stdout.flush()

    json_path.write_text(json.dumps({
        "scan_root": str(scan_root),
        "started": started,
        "catalogs": [{"name": n, "entries": c} for c, n in sorted(cat_entries, reverse=True)],
        "catalog_total_entries": cat_total,
        "raw_records": raw_lines,
        "package_count": package_count,
        "finding_count": finding_count,
        "findings_by_severity": dict(findings_by_sev),
        "packages_by_ecosystem": dict(eco_total),
        "critical_or_high": crit_high,
        "findings": findings,
    }, indent=2))

    return {"critical_or_high": crit_high}


# --- subcommands ----------------------------------------------------------

def cmd_scan(args: argparse.Namespace) -> int:
    need("bumblebee"); need("git")
    scan_root = Path(args.path).resolve()
    if not scan_root.is_dir():
        err(f"not a directory: {scan_root}")
        return 1
    started = dt.datetime.now().strftime("%Y%m%d_%H%M%S")
    out_dir = Path(args.out_dir).resolve() if args.out_dir else (HERE / "reports" / started)
    out_dir.mkdir(parents=True, exist_ok=True)
    catalog_dir = out_dir / "threat_intel"
    catalog_dir.mkdir(parents=True, exist_ok=True)
    ndjson = out_dir / "scan.ndjson"
    stderr_p = out_dir / "scan.stderr.ndjson"
    summary = out_dir / "summary.txt"
    summary_json = out_dir / "summary.json"

    pull_perplexity(catalog_dir)
    if args.skip_osv:
        warn("==> OSV MAL- feed skipped (--skip-osv)")
    else:
        pull_osv(catalog_dir, DEFAULT_CACHE / "osv", refresh=args.refresh_osv)

    run_bumblebee(scan_root, catalog_dir, ndjson, stderr_p,
                  max_duration=args.max_duration)
    res = build_summary(ndjson, catalog_dir, summary, summary_json,
                        scan_root, started)

    if res["critical_or_high"] > 0:
        err(f"WARNING: {res['critical_or_high']} critical/high finding(s) - review {summary}")
        return 2
    ok(f"Clean. Summary: {summary}")
    return 0


def cmd_pull_catalogs(args: argparse.Namespace) -> int:
    need("git")
    catalog_dir = Path(args.out_dir).resolve() if args.out_dir else (DEFAULT_CACHE / "catalogs")
    catalog_dir.mkdir(parents=True, exist_ok=True)
    for f in catalog_dir.glob("*.json"):
        f.unlink()
    pull_perplexity(catalog_dir)
    if not args.skip_osv:
        pull_osv(catalog_dir, DEFAULT_CACHE / "osv", refresh=args.refresh_osv)
    ok(f"catalogs at: {catalog_dir}")
    return 0


def cmd_selftest(args: argparse.Namespace) -> int:
    del args  # unused; argparse passes a Namespace for every subcommand
    need("bumblebee")
    info("==> Running synthetic positive control")
    with tempfile.TemporaryDirectory(prefix="devscan-selftest-",
                                     dir=os.environ.get("TMPDIR")) as td:
        td = Path(td)
        cat_dir = td / "catalog"; cat_dir.mkdir()
        proj = td / "proj"; proj.mkdir()

        write_osv_catalog("selftest", [{
            "id": "MAL-9999-DEVSCAN-SELFTEST",
            "name": "synthetic devscan selftest",
            "ecosystem": "npm",
            "package": "devscan-synthetic-bad-pkg",
            "versions": ["1.0.0"],
            "severity": "critical",
            "source": "https://example.com/devscan-selftest",
        }], cat_dir)

        (proj / "package.json").write_text(json.dumps({
            "name": "selftest", "version": "0.0.0",
            "dependencies": {"devscan-synthetic-bad-pkg": "1.0.0"},
        }))
        (proj / "package-lock.json").write_text(json.dumps({
            "name": "selftest", "version": "0.0.0",
            "lockfileVersion": 3, "requires": True,
            "packages": {
                "": {"name": "selftest", "version": "0.0.0",
                     "dependencies": {"devscan-synthetic-bad-pkg": "1.0.0"}},
                "node_modules/devscan-synthetic-bad-pkg": {
                    "version": "1.0.0",
                    "resolved": "https://registry.npmjs.org/devscan-synthetic-bad-pkg/-/devscan-synthetic-bad-pkg-1.0.0.tgz",
                    "integrity": "sha512-fake",
                },
            },
        }))

        proc = subprocess.run(
            ["bumblebee", "scan", "--profile", "deep",
             "--root", str(proj), "--exposure-catalog", str(cat_dir),
             "--findings-only"],
            capture_output=True, text=True,
        )
        findings = []
        for line in proc.stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            if rec.get("record_type") == "finding":
                findings.append(rec)

        if len(findings) == 1 and findings[0].get("package_name") == "devscan-synthetic-bad-pkg":
            ok("selftest PASS - bumblebee detected synthetic malicious package")
            ok(f"  catalog_id : {findings[0].get('catalog_id')}")
            ok(f"  evidence   : {findings[0].get('evidence')}")
            return 0
        err("selftest FAIL")
        if proc.stdout:
            err(proc.stdout)
        if proc.stderr:
            err(proc.stderr)
        return 1


# --- entry ----------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="devscan",
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sub = ap.add_subparsers(dest="cmd")

    sp = sub.add_parser("scan", help="run deep scan with merged catalogs")
    sp.add_argument("path", nargs="?", default=str(HERE.parent),
                    help="directory to scan (default: parent of devscan/)")
    sp.add_argument("--out-dir", help="report directory (default: devscan/reports/<ts>)")
    sp.add_argument("--skip-osv", action="store_true",
                    help="skip OSV augmentation (Perplexity catalogs only)")
    sp.add_argument("--refresh-osv", action="store_true",
                    help="bypass OSV cache (force re-download)")
    sp.add_argument("--max-duration", default="30m",
                    help="bumblebee --max-duration (default 30m)")
    sp.set_defaults(func=cmd_scan)

    pc = sub.add_parser("pull-catalogs", help="refresh catalogs without scanning")
    pc.add_argument("--out-dir", help="catalog dir (default: ~/.cache/devscan/catalogs)")
    pc.add_argument("--skip-osv", action="store_true")
    pc.add_argument("--refresh-osv", action="store_true")
    pc.set_defaults(func=cmd_pull_catalogs)

    st = sub.add_parser("selftest", help="synthetic positive control")
    st.set_defaults(func=cmd_selftest)

    ag = sub.add_parser("agent", help="macOS launchd agent (install / status / run)")
    ag_sub = ag.add_subparsers(dest="agent_cmd")
    install_p = ag_sub.add_parser("install", help="install/refresh the launchd agent")
    install_p.add_argument("--non-interactive", action="store_true",
                           help="read JSON config from stdin instead of launching the TUI")
    ag_sub.add_parser("uninstall", help="remove the launchd agent")
    ag_sub.add_parser("status", help="show agent load state and last tick")
    run_p = ag_sub.add_parser("run", help="agent tick entry (launchd target)")
    run_p.add_argument("--from-launchd", action="store_true",
                       help="signal this invocation is the launchd entry")
    run_p.add_argument("--force", action="store_true",
                       help="run a tick interactively (bypasses launchd guard)")
    run_p.add_argument("--dry-run", action="store_true",
                       help="skip the scan subprocess; read fixture summary.json instead")
    run_p.add_argument("--fixture", help="fixture root for --dry-run "
                                         "(expects <fixture>/<root-slug>/summary.json)")
    ag_sub.add_parser("show-last", help="open the most recent summary.txt")
    ag_sub.add_parser("selftest", help="run agent module unit checks")
    now_p = ag_sub.add_parser("now", help="interactive on-demand scan with live TUI")
    now_p.add_argument("--dry-run", action="store_true",
                       help="skip scans; load fixture summary.json instead")
    now_p.add_argument("--fixture", help="fixture root for --dry-run "
                                         "(expects <fixture>/<root-slug>/summary.json)")
    ag.set_defaults(func=_dispatch_agent)

    return ap


def _dispatch_agent(args: argparse.Namespace) -> int:
    if sys.platform != "darwin":
        err("devscan agent is macOS-only")
        return 1
    from agent import cli as agent_cli  # lazy import: pay TUI cost only on use
    return agent_cli.main(args)


def main(argv: list[str] | None = None) -> int:
    argv = list(argv if argv is not None else sys.argv[1:])
    # Allow `devscan`, `devscan /path`, `devscan --skip-osv` to imply `scan`.
    if not argv or (argv[0] not in SUBCOMMANDS and argv[0] not in ("-h", "--help")):
        argv = ["scan"] + argv
    args = build_parser().parse_args(argv)
    if not hasattr(args, "func"):
        build_parser().print_help()
        return 2
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
