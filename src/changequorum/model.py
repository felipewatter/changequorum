"""Strict, bounded model for untrusted JSON. UTC, integer-minute durations."""
from __future__ import annotations

import json
import os
import re
import stat
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

MAX_BYTES = 1_048_576
MAX_ASSETS = 256
MAX_SERVICES = 128
MAX_CHANGES = 256
MAX_WINDOWS = 256
MAX_RELATIONS = 4096
ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z")
STAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\Z")


class InputError(ValueError):
    """Invalid or incomplete evidence; never an approved analysis."""


def need(ok: bool, message: str) -> None:
    if not ok:
        raise InputError(message)


def _pairs(pairs):
    obj = {}
    for k, v in pairs:
        need(k not in obj, "duplicate JSON key")
        obj[k] = v
    return obj


def _bad_number(_):
    raise InputError("non-integer JSON number")


def load(path: str | Path):
    try:
        target = Path(path)
        need(stat.S_ISREG(target.lstat().st_mode), "input must be a regular non-symlink file")
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(target, flags)
        with os.fdopen(fd, "rb") as f:
            need(stat.S_ISREG(os.fstat(f.fileno()).st_mode), "input must be a regular file")
            raw = f.read(MAX_BYTES + 1)
        need(len(raw) <= MAX_BYTES, "input exceeds 1 MiB")
        return json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs,
                          parse_constant=_bad_number, parse_float=_bad_number)
    except (OSError, UnicodeError, ValueError, RecursionError) as exc:
        if isinstance(exc, InputError):
            raise
        raise InputError("cannot read strict UTF-8 JSON") from None


def obj(x, keys):
    need(type(x) is dict and set(x) == set(keys), "invalid object fields")
    return x


def seq(x, limit, minimum=0):
    need(type(x) is list and minimum <= len(x) <= limit, "invalid array size")
    return x


def ident(x):
    need(type(x) is str and ID.fullmatch(x) is not None, "invalid identifier")
    return x


def ids(x, limit, minimum=0):
    values = tuple(ident(v) for v in seq(x, limit, minimum))
    need(len(set(values)) == len(values), "duplicate identifier in array")
    return tuple(sorted(values))


def integer(x, lo, hi):
    need(type(x) is int and lo <= x <= hi, "invalid bounded integer")
    return x


def instant(x):
    need(type(x) is str and STAMP.fullmatch(x) is not None, "timestamp must be UTC YYYY-MM-DDTHH:MM:SSZ")
    try:
        return datetime.strptime(x, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        raise InputError("invalid UTC timestamp") from None


def iso(x):
    return x.isoformat(timespec="seconds").replace("+00:00", "Z")


@dataclass(frozen=True, order=True)
class Span:
    start: datetime
    end: datetime

    def __post_init__(self):
        need(self.start < self.end, "interval must have positive duration")

    def covers(self, other):
        return self.start <= other.start and other.end <= self.end

    def overlaps(self, other):
        return self.start < other.end and other.start < self.end

    def json(self):
        return {"start": iso(self.start), "end": iso(self.end)}


def span(x):
    obj(x, ("start", "end"))
    return Span(instant(x["start"]), instant(x["end"]))


def unique_index(items):
    index = {}
    for item in items:
        need(item.id not in index, "duplicate object ID")
        index[item.id] = item
    return dict(sorted(index.items()))


@dataclass(frozen=True)
class Asset:
    id: str
    domain: str
    initially_down: bool


@dataclass(frozen=True)
class Service:
    id: str
    members: tuple[str, ...]
    requires: tuple[str, ...]
    min_available: int
    min_domains: int
    windows: tuple[Span, ...]


@dataclass(frozen=True)
class Freeze:
    id: str
    services: tuple[str, ...]
    interval: Span


@dataclass(frozen=True)
class Policy:
    horizon: Span
    assets: dict[str, Asset]
    services: dict[str, Service]
    owners: dict[str, int]
    freezes: tuple[Freeze, ...]
    order: tuple[str, ...]


@dataclass(frozen=True)
class Change:
    id: str
    owner: str
    assets: tuple[str, ...]
    interval: Span
    rollback_minutes: int
    requires: tuple[str, ...]

    @property
    def reserved(self):
        return Span(self.interval.start, self.interval.end + timedelta(minutes=self.rollback_minutes))


def topo(deps):
    remaining = {k: set(v) for k, v in deps.items()}
    order = []
    while remaining:
        ready = sorted(k for k, v in remaining.items() if not v)
        need(bool(ready), "dependency cycle")
        order.extend(ready)
        for k in ready:
            del remaining[k]
        for v in remaining.values():
            v.difference_update(ready)
    return tuple(order)


def parse_policy(x):
    obj(x, ("schema_version", "horizon", "assets", "services", "owners", "freezes"))
    integer(x["schema_version"], 1, 1)
    horizon = span(x["horizon"])
    need(horizon.end - horizon.start <= timedelta(days=31), "horizon exceeds 31 days")
    assets = []
    for a in seq(x["assets"], MAX_ASSETS, 1):
        obj(a, ("id", "domain", "initially_down"))
        need(type(a["initially_down"]) is bool, "initially_down must be boolean")
        assets.append(Asset(ident(a["id"]), ident(a["domain"]), a["initially_down"]))
    assets = unique_index(assets)
    services = []
    for s in seq(x["services"], MAX_SERVICES, 1):
        obj(s, ("id", "members", "requires", "min_available", "min_domains", "windows"))
        members = ids(s["members"], MAX_ASSETS, 1)
        need(set(members) <= assets.keys(), "unknown service member")
        windows = tuple(sorted(span(w) for w in seq(s["windows"], MAX_WINDOWS, 1)))
        need(all(horizon.covers(w) for w in windows), "maintenance window outside horizon")
        available = integer(s["min_available"], 1, len(members))
        domains = integer(s["min_domains"], 1, len({assets[a].domain for a in members}))
        services.append(Service(ident(s["id"]), members, ids(s["requires"], MAX_SERVICES), available, domains, windows))
    services = unique_index(services)
    need(set(assets) == {a for s in services.values() for a in s.members}, "unmapped inventory asset")
    need(sum(len(s.members)+len(s.requires)+len(s.windows) for s in services.values()) <= MAX_RELATIONS, "too many service relations")
    need(all(set(s.requires) <= services.keys() for s in services.values()), "unknown service dependency")
    order = topo({k: s.requires for k, s in services.items()})
    owners = {}
    for o in seq(x["owners"], MAX_CHANGES, 1):
        obj(o, ("id", "max_parallel"))
        key = ident(o["id"])
        need(key not in owners, "duplicate owner")
        owners[key] = integer(o["max_parallel"], 1, MAX_CHANGES)
    freezes = []
    for f in seq(x["freezes"], MAX_WINDOWS):
        obj(f, ("id", "services", "start", "end"))
        selected = ids(f["services"], MAX_SERVICES, 1)
        need(set(selected) <= services.keys(), "unknown freeze service")
        interval = Span(instant(f["start"]), instant(f["end"]))
        need(horizon.covers(interval), "freeze outside horizon")
        freezes.append(Freeze(ident(f["id"]), selected, interval))
    return Policy(horizon, assets, services, dict(sorted(owners.items())), tuple(unique_index(freezes).values()), order)


def parse_plan(x, p):
    obj(x, ("schema_version", "changes"))
    integer(x["schema_version"], 1, 1)
    changes = []
    for c in seq(x["changes"], MAX_CHANGES):
        obj(c, ("id", "owner", "assets", "start", "end", "rollback_minutes", "requires"))
        assets = ids(c["assets"], MAX_ASSETS, 1)
        owner = ident(c["owner"])
        need(set(assets) <= p.assets.keys(), "unknown change asset")
        need(owner in p.owners, "unknown change owner")
        change = Change(ident(c["id"]), owner, assets, Span(instant(c["start"]), instant(c["end"])),
                        integer(c["rollback_minutes"], 0, 1440), ids(c["requires"], MAX_CHANGES))
        try:
            need(p.horizon.covers(change.reserved), "change including rollback outside horizon")
        except OverflowError:
            raise InputError("rollback timestamp overflow") from None
        changes.append(change)
    changes = unique_index(changes)
    need(sum(len(c.assets)+len(c.requires) for c in changes.values()) <= MAX_RELATIONS, "too many change relations")
    need(all(set(c.requires) <= changes.keys() for c in changes.values()), "unknown change prerequisite")
    topo({k: c.requires for k, c in changes.items()})
    return changes
