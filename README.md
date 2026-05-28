# devscan

Detect compromised packages on a developer machine using merged threat catalogs.

devscan wraps [Perplexity Bumblebee](https://github.com/perplexityai/bumblebee) and feeds it two catalog sources before every scan:

- The `threat_intel/` catalogs published by Perplexity.
- All `MAL-*` records from [OSV.dev](https://osv.dev/), covering npm, PyPI, Go, RubyGems, and Packagist.

The OSV feed is fetched with ETag revalidation against a 24-hour cache, so each scan only re-downloads when upstream has actually changed.

Bumblebee then walks the filesystem and flags any lockfile, manifest, or editor-extension config tied to a known-malicious package version. Catalogs are read as metadata; nothing is executed.

## Requirements

- `bumblebee` v0.1.1 or later — `go install github.com/perplexityai/bumblebee/cmd/bumblebee@latest`
- `git`, `uv`

## Install

```bash
git clone https://github.com/stefanfaur/devscan.git
chmod +x devscan/devscan devscan/devscan.py
```

## Agent (macOS)

The agent runs scheduled scans in the background and offers an interactive on-demand TUI. macOS 14+ only. Config lives at `~/.config/devscan/config.toml`; the plist at `~/Library/LaunchAgents/com.stefanfaur.devscan.plist`.

| Command | What it does |
|---|---|
| `devscan agent install` | Textual TUI to pick roots, schedule, threshold, notification settings. Writes config + plist, loads the launchd job. |
| `devscan agent now` | Interactive on-demand scan. Live progress + findings stream; review screen after. Exits 0 clean / 2 findings / 3 transport failure / 130 user quit. |
| `devscan agent status` | Load state, schedule, last tick summary. |
| `devscan agent show-last` | Open the most recent `summary.txt`. |
| `devscan agent run --force` | Run a single tick interactively (headless; the launchd entry uses `--from-launchd`). |
| `devscan agent uninstall` | Remove plist, config, launcher symlink, state. Reports are kept. |
| `devscan agent selftest` | Module-level checks (cron parse, plist lint, config roundtrip, runner dry-run, notify smoke). |

### Schedules

Configured during `install`:

| kind | fields |
|---|---|
| `interval` | `seconds` (wall-clock; sleep skews it) |
| `daily` | `hour` 0-23, `minute` 0-59 |
| `weekly` | `weekday` 1=Mon..7=Sun, `hour`, `minute` |
| `cron` | 5-field `minute hour DOM month DOW`; DOM and month must be `*`; ranges and comma lists OK; steps and macros rejected |

### Notifications

`notify.notification` posts a Notification Center alert when filtered findings exist. `notify.sound_name` plays from `/System/Library/Sounds/`. `notify.open_on_click` is `summary` (open newest `summary.txt`), `reports_dir` (open the report dir), or `none`.

## Ad-hoc scans

Scan the directory containing `devscan/`:

```bash
./devscan/devscan
```

Scan a specific path:

```bash
./devscan/devscan /path/to/projects
```

Other entry points:

```bash
./devscan/devscan pull-catalogs   # refresh catalogs without scanning
./devscan/devscan selftest        # synthetic positive control
```

Flags: `--skip-osv` (offline; Perplexity only), `--refresh-osv` (bypass the 24-hour OSV cache), `--max-duration 1h`.

## Output

Each scan writes `devscan/reports/<timestamp>/` (agent ticks write under `reports/agent/<timestamp>/`):

- `scan.ndjson` — raw bumblebee records (also tailed by `agent now`).
- `summary.txt` — human report.
- `summary.json` — machine-readable summary.
- `threat_intel/` — exact catalogs used, kept for audit.

Exit codes: `0` clean, `2` critical-or-high findings, `127` missing dependency.

## Troubleshooting the agent

- `agent status` says `target missing` — the launcher symlink resolves to a moved path. Re-run `agent install`.
- `install state : install_failed` — last `launchctl bootstrap` failed and the `.bak` could not be restored. See `~/.cache/devscan/agent.err`, fix, then re-run `agent install`.
- No notification — check `~/.cache/devscan/agent.log` for tick records; if present but silent, confirm Notification Center hasn't muted `osascript`.

## Manual smoke recipe

Install at every-1-minute, watch a couple of ticks, uninstall:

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

## Limitations

- One agent profile (single label, single schedule).
- Notification action buttons are not wired; click affordance is `open_on_click`.
- No quarantine or automated remediation, no menu-bar widget.
