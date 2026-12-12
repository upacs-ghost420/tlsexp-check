"""Command line entry point for the TLS expiry checker."""

import argparse
import socket
import ssl
import sys
from datetime import datetime, timezone

from .check import (
    HostListError,
    build_rows,
    exit_code,
    load_hosts,
    render_json,
    render_table,
)

DEFAULT_DAYS = 21
DEFAULT_TIMEOUT = 5.0
CERT_TIME_FORMAT = "%b %d %H:%M:%S %Y %Z"


def fetch_expiry(host, timeout=DEFAULT_TIMEOUT):
    """Return the notAfter timestamp of a host certificate."""
    context = ssl.create_default_context()
    with socket.create_connection((host.name, host.port), timeout=timeout) as sock:
        with context.wrap_socket(sock, server_hostname=host.name) as tls:
            cert = tls.getpeercert()
    stamp = cert.get("notAfter")
    if not stamp:
        return None
    return datetime.strptime(stamp, CERT_TIME_FORMAT).replace(tzinfo=timezone.utc)


def collect(hosts, days, fetcher, now):
    """Fetch expiry data for every host and classify the results."""
    pairs = []
    for host in hosts:
        try:
            expires_at = fetcher(host)
        except (OSError, ssl.SSLError, ValueError):
            expires_at = None
        pairs.append((host.label, expires_at))
    return build_rows(pairs, now=now, days=days)


def build_parser():
    parser = argparse.ArgumentParser(
        prog="tlsexp",
        description="Report certificate expiry for a plain-text host list.",
    )
    parser.add_argument("hosts", help="path to the host list")
    parser.add_argument("--days", type=int, default=DEFAULT_DAYS, help="warning window in days")
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT, help="socket timeout in seconds")
    parser.add_argument("--json", action="store_true", help="print the report as JSON")
    return parser


def run(path, days, fetcher, now, stream, as_json=False):
    """Load a host list, build the report and return the exit code."""
    try:
        hosts = load_hosts(path)
    except (OSError, HostListError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 3
    if not hosts:
        print("error: host list is empty", file=sys.stderr)
        return 3
    rows = collect(hosts, days, fetcher, now)
    if as_json:
        stream.write(render_json(rows) + "\n")
    else:
        stream.write(render_table(rows) + "\n")
    return exit_code(rows)


def main(argv=None):
    args = build_parser().parse_args(argv)
    if args.days < 0:
        print("error: --days must not be negative", file=sys.stderr)
        return 3
    return run(
        args.hosts,
        args.days,
        fetcher=lambda host: fetch_expiry(host, timeout=args.timeout),
        now=datetime.now(timezone.utc),
        stream=sys.stdout,
        as_json=args.json,
    )


if __name__ == "__main__":
    raise SystemExit(main())
