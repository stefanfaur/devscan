"""Textual TUI for `devscan agent install`.

Composes one screen of widgets: roots list with add row, schedule kind +
kind-specific fields, notification toggles, severity threshold, and a footer
with Install / Cancel. On submit the widget state is serialised into a Config,
validated, and handed to install.install_from_cfg (lazy-imported).
"""
from __future__ import annotations

from pathlib import Path
from typing import cast

from textual.app import App, ComposeResult
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.widgets import (
    Button,
    Checkbox,
    Footer,
    Header,
    Input,
    RadioButton,
    RadioSet,
    SelectionList,
    Static,
)

from agent import config as config_mod


_KIND_FIELDS: dict[str, tuple[str, ...]] = {
    "interval": ("sched-seconds",),
    "daily": ("sched-hour", "sched-minute"),
    "weekly": ("sched-weekday", "sched-hour", "sched-minute"),
    "cron": ("sched-cron", "cron-hint"),
}
_ALL_SCHED_FIELDS = tuple({f for fs in _KIND_FIELDS.values() for f in fs})


def _available_sounds() -> list[str]:
    d = Path("/System/Library/Sounds")
    if not d.is_dir():
        return ["Glass"]
    return sorted(f.stem for f in d.glob("*.aiff"))


class InstallApp(App[int]):
    CSS = """
    .section { margin-top: 1; text-style: bold; }
    #status { color: red; min-height: 1; }
    #actions { dock: bottom; height: auto; padding: 1; }
    #actions Button { margin-right: 1; }
    Input { width: 40; }
    """

    BINDINGS = [("escape", "cancel", "Cancel"), ("ctrl+s", "install", "Install")]

    def __init__(self) -> None:
        super().__init__()
        self._initial: config_mod.Config | None = None
        try:
            self._initial = config_mod.load()
        except config_mod.ConfigError:
            self._initial = None
        seed = self._initial or config_mod.Config()
        self._roots: list[Path] = list(seed.agent.roots)
        self._sound_names = _available_sounds()

    def compose(self) -> ComposeResult:
        yield Header(show_clock=False)
        with VerticalScroll():
            yield Static("Scan roots", classes="section")
            yield SelectionList[int](id="roots-list")
            with Horizontal():
                yield Input(placeholder="/path/to/scan", id="root-input")
                yield Button("add", id="root-add")

            yield Static("Schedule", classes="section")
            with RadioSet(id="schedule-kind"):
                yield RadioButton("interval", id="kind-interval")
                yield RadioButton("daily", id="kind-daily")
                yield RadioButton("weekly", id="kind-weekly")
                yield RadioButton("cron", id="kind-cron")
            with Vertical(id="schedule-fields"):
                yield Input(placeholder="seconds (e.g. 21600)", id="sched-seconds")
                yield Input(placeholder="hour 0-23", id="sched-hour")
                yield Input(placeholder="minute 0-59", id="sched-minute")
                yield Input(placeholder="weekday 1-7 (Mon=1)", id="sched-weekday")
                yield Input(placeholder="cron: minute hour DOM month DOW", id="sched-cron")
                yield Static(
                    "5 fields: minute hour DOM month DOW   ·   "
                    "DOM and month must be *   ·   ranges and comma lists supported",
                    id="cron-hint",
                )

            yield Static("Notifications", classes="section")
            yield Checkbox("Show notification", id="notify-on")
            yield Checkbox("Play sound", id="sound-on")
            with RadioSet(id="sound-name"):
                for name in self._sound_names:
                    yield RadioButton(name, id=f"sound-{name}")
            yield Static("Open on click:", classes="section")
            with RadioSet(id="open-on-click"):
                yield RadioButton("summary", id="open-summary")
                yield RadioButton("reports_dir", id="open-reports_dir")
                yield RadioButton("none", id="open-none")

            yield Static("Severity threshold", classes="section")
            with RadioSet(id="threshold"):
                yield RadioButton("critical", id="th-critical")
                yield RadioButton("high", id="th-high")
                yield RadioButton("any", id="th-any")

            yield Static("", id="status")

        with Horizontal(id="actions"):
            yield Button("Install agent", id="install", variant="primary")
            yield Button("Cancel", id="cancel")
        yield Footer()

    def on_mount(self) -> None:
        self._refresh_roots_list()
        seed = self._initial or config_mod.Config()
        self._apply_seed(seed)
        self._update_schedule_visibility(seed.schedule.kind)

    def _refresh_roots_list(self) -> None:
        widget = self.query_one("#roots-list", SelectionList)
        widget.clear_options()
        for idx, root in enumerate(self._roots):
            widget.add_option((str(root), idx, True))

    def _apply_seed(self, cfg: config_mod.Config) -> None:
        self.query_one(f"#kind-{cfg.schedule.kind}", RadioButton).value = True
        if cfg.schedule.seconds is not None:
            self.query_one("#sched-seconds", Input).value = str(cfg.schedule.seconds)
        if cfg.schedule.hour is not None:
            self.query_one("#sched-hour", Input).value = str(cfg.schedule.hour)
        if cfg.schedule.minute is not None:
            self.query_one("#sched-minute", Input).value = str(cfg.schedule.minute)
        if cfg.schedule.weekday is not None:
            self.query_one("#sched-weekday", Input).value = str(cfg.schedule.weekday)
        if cfg.schedule.cron:
            self.query_one("#sched-cron", Input).value = cfg.schedule.cron

        self.query_one("#notify-on", Checkbox).value = cfg.notify.notification
        self.query_one("#sound-on", Checkbox).value = cfg.notify.sound
        if cfg.notify.sound_name in self._sound_names:
            try:
                self.query_one(f"#sound-{cfg.notify.sound_name}", RadioButton).value = True
            except Exception:
                pass
        self.query_one(f"#open-{cfg.notify.open_on_click}", RadioButton).value = True
        self.query_one(f"#th-{cfg.agent.threshold}", RadioButton).value = True

    def _update_schedule_visibility(self, kind: str) -> None:
        visible = set(_KIND_FIELDS.get(kind, ()))
        for field_id in _ALL_SCHED_FIELDS:
            widget = self.query_one(f"#{field_id}")
            widget.display = field_id in visible

    def _selected_kind(self) -> str:
        for kind in _KIND_FIELDS:
            if self.query_one(f"#kind-{kind}", RadioButton).value:
                return kind
        return "interval"

    def _selected_radio_value(self, set_id: str, prefix: str) -> str | None:
        rs = self.query_one(f"#{set_id}", RadioSet)
        pressed = cast(RadioButton | None, rs.pressed_button)
        if pressed is None or pressed.id is None:
            return None
        if not pressed.id.startswith(prefix):
            return None
        return pressed.id[len(prefix):]

    def _selected_sound(self) -> str | None:
        for name in self._sound_names:
            if self.query_one(f"#sound-{name}", RadioButton).value:
                return name
        return None

    def _set_status(self, message: str) -> None:
        self.query_one("#status", Static).update(message)

    def _build_cfg(self) -> config_mod.Config:
        list_widget = self.query_one("#roots-list", SelectionList)
        selected_ids = set(list_widget.selected)
        roots = [self._roots[i] for i in range(len(self._roots)) if i in selected_ids]

        kind = self._selected_kind()
        schedule = config_mod.ScheduleConfig(
            kind=kind,  # type: ignore[arg-type]
            seconds=_to_int(self.query_one("#sched-seconds", Input).value) if kind == "interval" else None,
            hour=_to_int(self.query_one("#sched-hour", Input).value) if kind in ("daily", "weekly") else None,
            minute=_to_int(self.query_one("#sched-minute", Input).value) if kind in ("daily", "weekly") else None,
            weekday=_to_int(self.query_one("#sched-weekday", Input).value) if kind == "weekly" else None,
            cron=self.query_one("#sched-cron", Input).value.strip() if kind == "cron" else None,
        )

        sound_name = self._selected_sound() or "Glass"
        open_on_click = self._selected_radio_value("open-on-click", "open-") or "summary"
        threshold = self._selected_radio_value("threshold", "th-") or "critical"

        return config_mod.Config(
            agent=config_mod.AgentConfig(
                roots=roots,
                threshold=threshold,  # type: ignore[arg-type]
                skip_osv=False,
                refresh_osv_each_run=False,
            ),
            schedule=schedule,
            notify=config_mod.NotifyConfig(
                notification=self.query_one("#notify-on", Checkbox).value,
                sound=self.query_one("#sound-on", Checkbox).value,
                sound_name=sound_name,
                open_on_click=open_on_click,  # type: ignore[arg-type]
            ),
        )

    def on_radio_set_changed(self, event: RadioSet.Changed) -> None:
        if event.radio_set.id == "schedule-kind":
            kind = self._selected_kind()
            self._update_schedule_visibility(kind)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "cancel":
            self.exit(1)
        elif event.button.id == "root-add":
            raw = self.query_one("#root-input", Input).value.strip()
            if not raw:
                self._set_status("root path is empty")
                return
            path = Path(raw).expanduser()
            if not path.is_dir():
                self._set_status(f"not a directory: {path}")
                return
            if path in self._roots:
                self._set_status(f"already added: {path}")
                return
            self._roots.append(path)
            self.query_one("#root-input", Input).value = ""
            self._set_status("")
            self._refresh_roots_list()
        elif event.button.id == "install":
            try:
                cfg = self._build_cfg()
                config_mod.validate(cfg)
            except config_mod.ConfigError as exc:
                self._set_status(str(exc))
                return
            from agent import install as install_mod
            rc = install_mod.install_from_cfg(cfg)
            self.exit(rc)

    def action_cancel(self) -> None:
        self.exit(1)

    def action_install(self) -> None:
        try:
            cfg = self._build_cfg()
            config_mod.validate(cfg)
        except config_mod.ConfigError as exc:
            self._set_status(str(exc))
            return
        from agent import install as install_mod
        rc = install_mod.install_from_cfg(cfg)
        self.exit(rc)


def _to_int(value: str) -> int | None:
    value = value.strip()
    if not value:
        return None
    try:
        return int(value)
    except ValueError:
        return None


def run() -> int:
    rc = InstallApp().run()
    return rc if isinstance(rc, int) else 1
