"""Load, save, and validate the devscan agent config (~/.config/devscan/config.toml).

Pure functions outside of the explicit `load` / `save` calls. The dataclasses
are the canonical in-memory representation; TOML is just the on-disk form.
"""
from __future__ import annotations

import tomllib
import warnings
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal


DEFAULT_PATH = Path("~/.config/devscan/config.toml").expanduser()

Threshold = Literal["critical", "high", "any"]
ScheduleKind = Literal["interval", "daily", "weekly", "cron"]
OpenOnClick = Literal["summary", "reports_dir", "none"]

_THRESHOLDS: tuple[Threshold, ...] = ("critical", "high", "any")
_KINDS: tuple[ScheduleKind, ...] = ("interval", "daily", "weekly", "cron")
_OPEN_ON_CLICK: tuple[OpenOnClick, ...] = ("summary", "reports_dir", "none")
_SOUND_DIR = Path("/System/Library/Sounds")

_KNOWN_AGENT_KEYS = {"roots", "threshold", "skip_osv", "refresh_osv_each_run"}
_KNOWN_SCHEDULE_KEYS = {"kind", "seconds", "hour", "minute", "weekday", "cron"}
_KNOWN_NOTIFY_KEYS = {"notification", "sound", "sound_name", "open_on_click"}
_KNOWN_SECTIONS = {"agent", "schedule", "notify"}


class ConfigError(ValueError):
    pass


@dataclass
class AgentConfig:
    roots: list[Path] = field(default_factory=list)
    threshold: Threshold = "critical"
    skip_osv: bool = False
    refresh_osv_each_run: bool = False


@dataclass
class ScheduleConfig:
    kind: ScheduleKind = "interval"
    seconds: int | None = 21600
    hour: int | None = None
    minute: int | None = None
    weekday: int | None = None
    cron: str | None = None


@dataclass
class NotifyConfig:
    notification: bool = True
    sound: bool = True
    sound_name: str = "Glass"
    open_on_click: OpenOnClick = "summary"


@dataclass
class Config:
    agent: AgentConfig = field(default_factory=AgentConfig)
    schedule: ScheduleConfig = field(default_factory=ScheduleConfig)
    notify: NotifyConfig = field(default_factory=NotifyConfig)


def _filter_keys(section: str, raw: dict[str, Any], known: set[str]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in raw.items():
        if k in known:
            out[k] = v
        else:
            warnings.warn(
                f"devscan config: unknown key in [{section}]: {k!r} (dropped)",
                stacklevel=2,
            )
    return out


def _load_agent(raw: dict[str, Any]) -> AgentConfig:
    kept = _filter_keys("agent", raw, _KNOWN_AGENT_KEYS)
    roots_raw = kept.get("roots", [])
    if not isinstance(roots_raw, list):
        raise ConfigError("[agent].roots must be a list of paths")
    roots = [Path(str(p)).expanduser() for p in roots_raw]
    threshold = kept.get("threshold", "critical")
    if threshold not in _THRESHOLDS:
        raise ConfigError(f"[agent].threshold must be one of {_THRESHOLDS}, got {threshold!r}")
    return AgentConfig(
        roots=roots,
        threshold=threshold,
        skip_osv=bool(kept.get("skip_osv", False)),
        refresh_osv_each_run=bool(kept.get("refresh_osv_each_run", False)),
    )


def _load_schedule(raw: dict[str, Any]) -> ScheduleConfig:
    kept = _filter_keys("schedule", raw, _KNOWN_SCHEDULE_KEYS)
    kind = kept.get("kind", "interval")
    if kind not in _KINDS:
        raise ConfigError(f"[schedule].kind must be one of {_KINDS}, got {kind!r}")
    return ScheduleConfig(
        kind=kind,
        seconds=kept.get("seconds"),
        hour=kept.get("hour"),
        minute=kept.get("minute"),
        weekday=kept.get("weekday"),
        cron=kept.get("cron"),
    )


def _load_notify(raw: dict[str, Any]) -> NotifyConfig:
    kept = _filter_keys("notify", raw, _KNOWN_NOTIFY_KEYS)
    open_on_click = kept.get("open_on_click", "summary")
    if open_on_click not in _OPEN_ON_CLICK:
        raise ConfigError(
            f"[notify].open_on_click must be one of {_OPEN_ON_CLICK}, got {open_on_click!r}"
        )
    return NotifyConfig(
        notification=bool(kept.get("notification", True)),
        sound=bool(kept.get("sound", True)),
        sound_name=str(kept.get("sound_name", "Glass")),
        open_on_click=open_on_click,
    )


def from_mapping(raw: dict[str, Any]) -> Config:
    unknown_sections = set(raw) - _KNOWN_SECTIONS
    if unknown_sections:
        raise ConfigError(
            f"unknown top-level section(s): {sorted(unknown_sections)}"
        )
    return Config(
        agent=_load_agent(raw.get("agent", {})),
        schedule=_load_schedule(raw.get("schedule", {})),
        notify=_load_notify(raw.get("notify", {})),
    )


def load(path: Path = DEFAULT_PATH) -> Config:
    if not path.is_file():
        raise ConfigError(f"config not found: {path}")
    with path.open("rb") as f:
        raw = tomllib.load(f)
    try:
        return from_mapping(raw)
    except ConfigError as exc:
        raise ConfigError(f"{path}: {exc}") from exc


def _toml_escape(s: str) -> str:
    return s.replace("\\", "\\\\").replace('"', '\\"')


def _toml_value(v: Any) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, Path):
        return f'"{_toml_escape(str(v))}"'
    if isinstance(v, str):
        return f'"{_toml_escape(v)}"'
    raise TypeError(f"unsupported TOML scalar: {type(v).__name__}")


def render(cfg: Config) -> str:
    lines: list[str] = []
    lines.append("[agent]")
    roots_repr = ", ".join(_toml_value(p) for p in cfg.agent.roots)
    lines.append(f"roots = [{roots_repr}]")
    lines.append(f"threshold = {_toml_value(cfg.agent.threshold)}")
    lines.append(f"skip_osv = {_toml_value(cfg.agent.skip_osv)}")
    lines.append(f"refresh_osv_each_run = {_toml_value(cfg.agent.refresh_osv_each_run)}")
    lines.append("")
    lines.append("[schedule]")
    lines.append(f"kind = {_toml_value(cfg.schedule.kind)}")
    for key, val in (
        ("seconds", cfg.schedule.seconds),
        ("hour", cfg.schedule.hour),
        ("minute", cfg.schedule.minute),
        ("weekday", cfg.schedule.weekday),
        ("cron", cfg.schedule.cron),
    ):
        if val is not None:
            lines.append(f"{key} = {_toml_value(val)}")
    lines.append("")
    lines.append("[notify]")
    lines.append(f"notification = {_toml_value(cfg.notify.notification)}")
    lines.append(f"sound = {_toml_value(cfg.notify.sound)}")
    lines.append(f"sound_name = {_toml_value(cfg.notify.sound_name)}")
    lines.append(f"open_on_click = {_toml_value(cfg.notify.open_on_click)}")
    lines.append("")
    return "\n".join(lines)


def save(cfg: Config, path: Path = DEFAULT_PATH) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(render(cfg))
    tmp.replace(path)


def _validate_schedule(s: ScheduleConfig) -> None:
    if s.kind not in _KINDS:
        raise ConfigError(f"[schedule].kind invalid: {s.kind!r}")
    if s.kind == "interval":
        if s.seconds is None or s.seconds <= 0:
            raise ConfigError("[schedule].seconds must be a positive integer for kind=interval")
    elif s.kind == "daily":
        if s.hour is None or not (0 <= s.hour <= 23):
            raise ConfigError("[schedule].hour must be in 0..23 for kind=daily")
        if s.minute is None or not (0 <= s.minute <= 59):
            raise ConfigError("[schedule].minute must be in 0..59 for kind=daily")
    elif s.kind == "weekly":
        if s.hour is None or not (0 <= s.hour <= 23):
            raise ConfigError("[schedule].hour must be in 0..23 for kind=weekly")
        if s.minute is None or not (0 <= s.minute <= 59):
            raise ConfigError("[schedule].minute must be in 0..59 for kind=weekly")
        if s.weekday is None or not (1 <= s.weekday <= 7):
            raise ConfigError("[schedule].weekday must be in 1..7 (Mon..Sun) for kind=weekly")
    elif s.kind == "cron":
        if not s.cron:
            raise ConfigError("[schedule].cron is required for kind=cron")
        from agent import cron as cron_mod
        try:
            cron_mod.parse(s.cron)
        except cron_mod.CronError as exc:
            raise ConfigError(f"[schedule].cron invalid: {exc}") from exc


def validate(cfg: Config) -> None:
    if not cfg.agent.roots:
        raise ConfigError("[agent].roots must list at least one directory")
    for root in cfg.agent.roots:
        if not root.is_dir():
            raise ConfigError(f"[agent].roots: not a directory: {root}")
    if cfg.agent.threshold not in _THRESHOLDS:
        raise ConfigError(f"[agent].threshold invalid: {cfg.agent.threshold!r}")
    _validate_schedule(cfg.schedule)
    if cfg.notify.open_on_click not in _OPEN_ON_CLICK:
        raise ConfigError(f"[notify].open_on_click invalid: {cfg.notify.open_on_click!r}")
    if cfg.notify.sound:
        sound_path = _SOUND_DIR / f"{cfg.notify.sound_name}.aiff"
        if not sound_path.is_file():
            raise ConfigError(
                f"[notify].sound_name: {cfg.notify.sound_name!r} not found at {sound_path}"
            )
