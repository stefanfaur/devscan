# devscan

Detect compromised packages on a developer machine using merged threat catalogs.

devscan wraps [Perplexity Bumblebee](https://github.com/perplexityai/bumblebee) and feeds it two catalog sources before every scan:

- The `threat_intel/` catalogs published by Perplexity.
- All `MAL-*` records from [OSV.dev](https://osv.dev/), covering npm, PyPI, Go, RubyGems, and Packagist.

A deep filesystem scan then flags any lockfile, manifest, or editor-extension config tied to a known-malicious package version. Bumblebee reads metadata only; it never executes packages or invokes their package managers.

## Requirements

- `bumblebee` v0.1.1 or later — `go install github.com/perplexityai/bumblebee/cmd/bumblebee@latest`
- `git`
- `uv`

## Install

```bash
git clone https://github.com/stefanfaur/devscan.git
chmod +x devscan/devscan devscan/devscan.py
```

## Usage

Scan the directory containing `devscan/`:

```bash
./devscan/devscan
```

Scan a specific path:

```bash
./devscan/devscan /path/to/projects
```

Refresh catalogs without scanning:

```bash
./devscan/devscan pull-catalogs
```

Verify detection works against a synthetic malicious package:

```bash
./devscan/devscan selftest
```

Flags:

- `--skip-osv` — use Perplexity catalogs only (offline mode).
- `--refresh-osv` — bypass the 24-hour OSV cache.
- `--max-duration 1h` — extend the scan time limit.

## Output

Every scan writes to `devscan/reports/<timestamp>/`:

- `scan.ndjson` — raw bumblebee records.
- `summary.txt` — human report.
- `summary.json` — machine-readable summary for dashboards.
- `threat_intel/` — the exact catalogs used, kept for audit.

Exit codes: `0` clean, `2` one or more critical or high findings, `127` missing dependency.

## Weekly refresh

A cron entry keeps detection current as upstream catalogs absorb new attacks:

```cron
0 8 * * 1  ~/Desktop/work/devscan/devscan
```

## Agent

devscan ships an optional macOS launchd agent that runs scheduled scans against a configured set of roots and posts a Notification Center alert when findings cross a chosen threshold. macOS 14+ only. On other platforms the `agent` subcommand exits non-zero.

### Quick start

```bash
./devscan/devscan agent install        # launches Textual TUI; pick roots, schedule, notify settings
./devscan/devscan agent status         # shows load state, schedule, last tick
```

Configuration lives at `~/.config/devscan/config.toml`. The plist lands at `~/Library/LaunchAgents/com.stefanfaur.devscan.plist` and a stable launcher symlink at `~/.local/bin/devscan` (only created or refreshed if missing or already pointing into your devscan checkout).

### Schedules

| kind | fields | notes |
|---|---|---|
| `interval` | `seconds` | Wall-clock anchor only on Mac wake; sleep skews the cadence. |
| `daily` | `hour` (0-23), `minute` (0-59) | Runs at the same local time every day. |
| `weekly` | `weekday` (1=Mon..7=Sun), `hour`, `minute` | Single launch per week. |
| `cron` | `cron` expression | Five fields `minute hour DOM month DOW`. DOM and month must be `*`. Ranges and comma lists supported. Step values, named macros, and all-`*` are rejected. |

### Notifications

- `notify.notification = true` posts a Notification Center alert when filtered findings exist.
- `notify.sound = true` plays `notify.sound_name` from `/System/Library/Sounds/`.
- `notify.open_on_click`: `summary` auto-opens the newest `summary.txt`, `reports_dir` auto-opens the per-tick report directory, `none` does nothing.

The notification body lists each root with its filtered finding count. Clicking the notification itself does nothing (macOS limitation); rely on `open_on_click=summary` or run `devscan agent show-last`.

### Uninstall

```bash
./devscan/devscan agent uninstall
```

Removes the plist, the config, the `~/.local/bin/devscan` symlink (only when it still points into your devscan checkout), and the state file. Reports under `devscan/reports/` are kept.

### Troubleshooting

- `agent status` says `target missing` — the launcher symlink resolves to a path that no longer exists. Most likely cause: you moved the devscan checkout. Re-run `agent install` from the new location.
- `agent status` says `install state : install_failed` — the most recent `launchctl bootstrap` failed and the prior `.bak` plist could not be restored. Inspect `~/.cache/devscan/agent.err`, fix the underlying issue, then re-run `agent install`.
- No notification fires — check `~/.cache/devscan/agent.log` for tick records; if records exist but no notification appears, confirm Notification Center hasn't muted scripts (System Settings → Notifications → "Script Editor" or "osascript").

### Manual smoke recipe

Install at every-1-minute, tail the log, see ticks, uninstall:

```bash
DEV=./devscan/devscan
cat <<JSON | "$DEV" agent install --non-interactive
{
  "agent": {"roots": ["$(pwd)"], "threshold": "critical", "skip_osv": true, "refresh_osv_each_run": false},
  "schedule": {"kind": "interval", "seconds": 60},
  "notify": {"notification": false, "sound": false, "sound_name": "Glass", "open_on_click": "none"}
}
JSON
"$DEV" agent status
tail -f ~/.cache/devscan/agent.log    # Ctrl-C after a couple of ticks
"$DEV" agent uninstall
```

### Selftest

```bash
./devscan/devscan agent selftest       # exits 0 only if all module checks pass
```

Runs cron round-trip, `plutil -lint` for every schedule kind, config validate/roundtrip across every invalid-input class, a fixture-backed runner dry-run, and a notify dispatch smoke test. Exit code matches `devscan selftest` so existing CI gates work unchanged.

### Limitations

- No multiple agent profiles (one label, one schedule).
- Notification action buttons are not wired (auto-open via `open_on_click` is the only click affordance).
- No quarantine or automated remediation.
- No menu bar widget.
