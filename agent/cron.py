"""Five-field cron subset -> launchd StartCalendarInterval dicts.

Supports `minute hour DOM month DOW` with `*`, integers, comma lists, and
`lo-hi` ranges in the fields that launchd's StartCalendarInterval can
express. Rejects step values, named macros, and any DOM/month restriction
because launchd cannot encode `nth day of month` natively.
"""
from __future__ import annotations


class CronError(ValueError):
    pass


_FIELD_RANGES = {
    "minute": (0, 59),
    "hour": (0, 23),
    "dow": (0, 7),
}
_MAX_CALENDAR_ENTRIES = 256


def _expand(field: str, raw: str) -> list[int] | None:
    if raw == "*":
        return None
    if "/" in raw:
        raise CronError(f"step values not supported (field {field}: {raw!r})")
    if any(c.isalpha() for c in raw):
        raise CronError(f"named values not supported (field {field}: {raw!r})")

    lo, hi = _FIELD_RANGES[field]
    out: set[int] = set()
    for part in raw.split(","):
        part = part.strip()
        if not part:
            raise CronError(f"empty token in field {field}: {raw!r}")
        if "-" in part:
            a, _, b = part.partition("-")
            try:
                start, stop = int(a), int(b)
            except ValueError as exc:
                raise CronError(f"bad range in field {field}: {part!r}") from exc
            if start > stop:
                raise CronError(f"inverted range in field {field}: {part!r}")
            for v in range(start, stop + 1):
                _check_range(field, v, lo, hi, raw)
                out.add(v)
        else:
            try:
                v = int(part)
            except ValueError as exc:
                raise CronError(f"bad integer in field {field}: {part!r}") from exc
            _check_range(field, v, lo, hi, raw)
            out.add(v)
    return sorted(out)


def _check_range(field: str, value: int, lo: int, hi: int, raw: str) -> None:
    if not (lo <= value <= hi):
        raise CronError(
            f"value {value} out of range [{lo}, {hi}] in field {field}: {raw!r}"
        )


def _normalize_weekday(values: list[int] | None) -> list[int] | None:
    if values is None:
        return None
    normalized = {7 if v == 0 else v for v in values}
    return sorted(normalized)


def parse(expr: str) -> list[dict[str, int]]:
    if expr.startswith("@"):
        raise CronError(f"named macros not supported: {expr!r}")
    fields = expr.split()
    if len(fields) != 5:
        raise CronError(
            f"expected 5 fields (minute hour DOM month DOW); got {len(fields)}"
        )
    minute_raw, hour_raw, dom_raw, month_raw, dow_raw = fields
    if dom_raw != "*":
        raise CronError(f"day-of-month must be * (got {dom_raw!r})")
    if month_raw != "*":
        raise CronError(f"month must be * (got {month_raw!r})")

    minutes = _expand("minute", minute_raw)
    hours = _expand("hour", hour_raw)
    weekdays = _normalize_weekday(_expand("dow", dow_raw))

    if minutes is None and hours is None and weekdays is None:
        raise CronError(
            "all fields are '*'; refusing to build an unconstrained calendar entry"
        )

    minute_iter = minutes if minutes is not None else [None]
    hour_iter = hours if hours is not None else [None]
    weekday_iter = weekdays if weekdays is not None else [None]

    total = len(minute_iter) * len(hour_iter) * len(weekday_iter)
    if total > _MAX_CALENDAR_ENTRIES:
        raise CronError(
            f"cron expression expands to {total} entries (max {_MAX_CALENDAR_ENTRIES})"
        )

    out: list[dict[str, int]] = []
    for w in weekday_iter:
        for h in hour_iter:
            for m in minute_iter:
                entry: dict[str, int] = {}
                if m is not None:
                    entry["Minute"] = m
                if h is not None:
                    entry["Hour"] = h
                if w is not None:
                    entry["Weekday"] = w
                out.append(entry)
    return out
