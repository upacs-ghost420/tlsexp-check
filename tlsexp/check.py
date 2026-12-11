"""Host list parsing, expiry classification and report rendering."""

import json
from dataclasses import dataclass
from pathlib import Path

DEFAULT_PORT = 443
SECONDS_PER_DAY = 86400

OK = "ok"
WARN = "warn"
EXPIRED = "expired"
UNKNOWN = "unknown"

STATUS_ORDER = {EXPIRED: 0, WARN: 1, UNKNOWN: 2, OK: 3}


class HostListError(ValueError):
    """Raised when a host list entry cannot be understood."""


@dataclass(frozen=True)
class Host:
    """A single certificate endpoint taken from a host list."""

    name: str
    port: int = DEFAULT_PORT

    @property
    def label(self):
        return f"{self.name}:{self.port}"


@dataclass(frozen=True)
class Row:
    """One report line, one endpoint."""

    label: str
    expires_at: object
    status: str
    days_left: object


def split_host(raw):
    """Turn a single host list entry into a Host instance."""
    text = raw.strip()
    if not text:
        raise HostListError("empty host entry")
    if "://" in text:
        raise HostListError(f"scheme is not allowed: {text}")
    name, _, port_text = text.partition(":")
    name = name.strip().lower()
    if not name or any(ch.isspace() for ch in name):
        raise HostListError(f"invalid host name: {text}")
    if not port_text:
        return Host(name)
    try:
        port = int(port_text)
    except ValueError as exc:
        raise HostListError(f"invalid port: {text}") from exc
    if not 1 <= port <= 65535:
        raise HostListError(f"port out of range: {text}")
    return Host(name, port)


def parse_lines(lines):
    """Parse host list lines, skipping comments and duplicate entries."""
    hosts = []
    seen = set()
    for number, raw in enumerate(lines, start=1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        try:
            host = split_host(stripped)
        except HostListError as exc:
            raise HostListError(f"line {number}: {exc}") from exc
        if host.label in seen:
            continue
        seen.add(host.label)
        hosts.append(host)
    return hosts


def load_hosts(path):
    """Read a host list from disk and return the parsed entries."""
    text = Path(path).read_text(encoding="utf-8")
    return parse_lines(text.splitlines())


def days_remaining(expires_at, now):
    """Whole days between now and the expiry timestamp."""
    delta = expires_at - now
    return int(delta.total_seconds() // SECONDS_PER_DAY)


def classify(expires_at, now, days):
    """Return the status and remaining days for one certificate."""
    if expires_at is None:
        return UNKNOWN, None
    left = days_remaining(expires_at, now)
    if expires_at <= now:
        return EXPIRED, left
    if left < days:
        return WARN, left
    return OK, left


def build_rows(pairs, now, days):
    """Classify label/expiry pairs and sort the most urgent first."""
    rows = []
    for label, expires_at in pairs:
        status, left = classify(expires_at, now, days)
        rows.append(Row(label=label, expires_at=expires_at, status=status, days_left=left))
    rows.sort(key=lambda row: (STATUS_ORDER[row.status], row.label))
    return rows


def render_table(rows):
    """Render rows as a fixed-width text table."""
    width = max((len(row.label) for row in rows), default=4)
    lines = [f"{'host':<{width}}  {'status':<8}  {'days':>5}  expires"]
    for row in rows:
        expires = row.expires_at.strftime("%Y-%m-%d") if row.expires_at else "-"
        left = "-" if row.days_left is None else str(row.days_left)
        lines.append(f"{row.label:<{width}}  {row.status:<8}  {left:>5}  {expires}")
    return "\n".join(lines)


def render_json(rows):
    """Render rows as a JSON document that repeats the exit code."""
    payload = {
        "rows": [
            {
                "host": row.label,
                "status": row.status,
                "days_left": row.days_left,
                "expires_at": row.expires_at.isoformat() if row.expires_at else None,
            }
            for row in rows
        ]
    }
    payload["exit_code"] = exit_code(rows)
    return json.dumps(payload, indent=2)


def exit_code(rows):
    """Map the worst status in the report to a process exit code."""
    statuses = {row.status for row in rows}
    if EXPIRED in statuses:
        return 2
    if statuses & {WARN, UNKNOWN}:
        return 1
    return 0
