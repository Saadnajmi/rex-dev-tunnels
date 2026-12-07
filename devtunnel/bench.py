#!/usr/bin/env python3
"""Benchmark suite for comparing Rex server transports (Dev Tunnels, Tailscale, Tailcat, Unix).

Examples:
  # Compare two endpoints (read-only + full command/throughput suite):
  python3 ~/.config/rex/devtunnel/bench.py \
    -e "DevTunnel=http://127.0.0.1:17397" \
    -e "Tailscale=https://my-host.ts.net"

  # Read-only latency check (no temporary sessions created):
  python3 ~/.config/rex/devtunnel/bench.py --readonly -e "Local=unix:///path/to/rex.sock"

  # Output machine-readable JSON:
  python3 ~/.config/rex/devtunnel/bench.py --json -e "DevTunnel=http://127.0.0.1:17397"
"""
import argparse
import http.client
import json
import os
import socket
import ssl
import statistics
import subprocess
import sys
import time
import urllib.parse


def percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    k = (len(s) - 1) * (pct / 100.0)
    f = int(k)
    c = min(f + 1, len(s) - 1)
    if f == c:
        return s[f]
    return s[f] + (s[c] - s[f]) * (k - f)


def stats(values: list[float]) -> dict:
    return {
        "n": len(values),
        "min_ms": round(min(values), 1),
        "p50_ms": round(statistics.median(values), 1),
        "p95_ms": round(percentile(values, 95), 1),
        "max_ms": round(max(values), 1),
    }


def rex_cmd(endpoint: str, *args: str) -> list[str]:
    return ["rex", "--autostart=false", "-S", endpoint, *args]


def bench_cold_whoami(endpoint: str, runs: int) -> dict:
    cmd = rex_cmd(endpoint, "whoami", "--json")
    # Warm up once
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"rex whoami failed on {endpoint}: {r.stderr.strip() or r.stdout.strip()}")

    times = []
    for _ in range(runs):
        t0 = time.perf_counter()
        subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
        times.append((time.perf_counter() - t0) * 1000.0)
    return stats(times)


class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, unix_path: str, timeout: float = 10.0):
        super().__init__("localhost", timeout=timeout)
        self.unix_path = unix_path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self.unix_path)
        self.sock = sock


def bench_persistent_rtt(endpoint: str, runs: int) -> dict | None:
    """Measure persistent keep-alive HTTP round-trip latency (isolates network RTT from CLI startup)."""
    parsed = urllib.parse.urlparse(endpoint)
    conn: http.client.HTTPConnection | None = None
    try:
        if parsed.scheme == "unix":
            unix_path = urllib.parse.unquote(parsed.path)
            conn = UnixHTTPConnection(unix_path, timeout=10.0)
        elif parsed.scheme == "http":
            conn = http.client.HTTPConnection(parsed.hostname, parsed.port or 80, timeout=10.0)
        elif parsed.scheme == "https":
            ctx = ssl.create_default_context()
            conn = http.client.HTTPSConnection(parsed.hostname, parsed.port or 443, timeout=10.0, context=ctx)
        else:
            return None

        # Warm up connection (TCP + TLS handshake happens here, excluded from persistent RTT)
        conn.request("GET", "/", headers={"Connection": "keep-alive"})
        resp = conn.getresponse()
        resp.read()

        times = []
        for _ in range(runs):
            t0 = time.perf_counter()
            conn.request("GET", "/", headers={"Connection": "keep-alive"})
            resp = conn.getresponse()
            resp.read()
            times.append((time.perf_counter() - t0) * 1000.0)
        return stats(times)
    except Exception:
        return None
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def bench_command_and_throughput(endpoint: str, cmd_runs: int, bulk_lines: int) -> tuple[dict, dict]:
    session_name = f"rex-bench-{os.getpid()}-{int(time.time())}"
    subprocess.run(rex_cmd(endpoint, "session", "new", session_name), stdout=subprocess.DEVNULL, check=True)
    try:
        # 1. Interactive command latency: spawn + wait for a trivial command
        cmd_times = []
        for _ in range(cmd_runs):
            t0 = time.perf_counter()
            subprocess.run(
                rex_cmd(endpoint, "run", "-s", session_name, "--wait", "--focus=false", "--", "sh", "-c", "echo ok"),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=True,
            )
            cmd_times.append((time.perf_counter() - t0) * 1000.0)

        # 2. Bulk output + capture throughput
        line = "0123456789abcdef" * 4  # 64 chars + newline = 65 bytes
        t0 = time.perf_counter()
        res = subprocess.run(
            rex_cmd(
                endpoint,
                "run",
                "-s",
                session_name,
                "--wait",
                "--keep-open",
                "--focus=false",
                "--",
                "sh",
                "-c",
                f'yes "{line}" | head -n {bulk_lines}',
            ),
            capture_output=True,
            text=True,
            check=True,
        )
        block_id = res.stdout.strip().splitlines()[-1].strip()
        cap = subprocess.run(
            rex_cmd(endpoint, "capture", "-b", block_id),
            capture_output=True,
            check=True,
        )
        elapsed_s = time.perf_counter() - t0
        nbytes = len(cap.stdout)
        bulk = {
            "lines": bulk_lines,
            "bytes": nbytes,
            "elapsed_ms": round(elapsed_s * 1000.0, 1),
            "mb_per_s": round((nbytes / (1024 * 1024)) / max(elapsed_s, 1e-6), 2),
        }
        return stats(cmd_times), bulk
    finally:
        subprocess.run(
            rex_cmd(endpoint, "session", "kill", session_name),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )


def print_table(results: list[dict], readonly: bool) -> None:
    headers = ["Endpoint", "Persistent RTT (p50/p95)", "Cold whoami (p50/p95)"]
    if not readonly:
        headers += ["Run cmd (p50/p95)", "Bulk capture"]

    rows = []
    for r in results:
        if "error" in r:
            row = [r["name"], f"ERROR: {r['error']}", "-"]
            if not readonly:
                row += ["-", "-"]
            rows.append(row)
            continue

        prtt = r["persistent_rtt"]
        prtt_s = f"{prtt['p50_ms']:.1f} / {prtt['p95_ms']:.1f} ms" if prtt else "n/a"
        w = r["cold_whoami"]
        w_s = f"{w['p50_ms']:.1f} / {w['p95_ms']:.1f} ms"
        row = [r["name"], prtt_s, w_s]
        if not readonly:
            c = r["run_cmd"]
            b = r["bulk_capture"]
            row.append(f"{c['p50_ms']:.1f} / {c['p95_ms']:.1f} ms")
            row.append(f"{b['elapsed_ms']:.0f} ms ({b['bytes'] // 1024} KB, {b['mb_per_s']:.2f} MB/s)")
        rows.append(row)

    widths = [max(len(h), *(len(row[i]) for row in rows)) for i, h in enumerate(headers)]
    sep = " | ".join("-" * w for w in widths)
    print(" | ".join(h.ljust(widths[i]) for i, h in enumerate(headers)))
    print(sep)
    for row in rows:
        print(" | ".join(row[i].ljust(widths[i]) for i in range(len(headers))))


def main() -> None:
    ap = argparse.ArgumentParser(description="Benchmark Rex server endpoints across transports.")
    ap.add_argument(
        "-e",
        "--endpoint",
        action="append",
        required=True,
        help="Endpoint as NAME=URI (e.g. DevTunnel=http://127.0.0.1:17397) or bare URI",
    )
    ap.add_argument("--whoami-runs", type=int, default=10, help="Cold `rex whoami` iterations (default: 10)")
    ap.add_argument("--rtt-runs", type=int, default=20, help="Persistent HTTP keep-alive RTT iterations (default: 20)")
    ap.add_argument("--cmd-runs", type=int, default=5, help="`rex run --wait` iterations (default: 5)")
    ap.add_argument("--bulk-lines", type=int, default=5000, help="Lines for bulk capture test (default: 5000)")
    ap.add_argument("--readonly", action="store_true", help="Skip session/command/bulk tests")
    ap.add_argument("--json", action="store_true", help="Print results as JSON")
    args = ap.parse_args()

    results = []
    for spec in args.endpoint:
        if "=" in spec and not spec.startswith(("http://", "https://", "unix://")):
            name, uri = spec.split("=", 1)
        else:
            name, uri = spec, spec

        entry: dict = {"name": name, "endpoint": uri}
        try:
            entry["persistent_rtt"] = bench_persistent_rtt(uri, args.rtt_runs)
            entry["cold_whoami"] = bench_cold_whoami(uri, args.whoami_runs)
            if not args.readonly:
                run_stats, bulk = bench_command_and_throughput(uri, args.cmd_runs, args.bulk_lines)
                entry["run_cmd"] = run_stats
                entry["bulk_capture"] = bulk
        except Exception as exc:
            entry["error"] = str(exc)
        results.append(entry)

    if args.json:
        print(json.dumps(results, indent=2))
    else:
        print_table(results, args.readonly)


if __name__ == "__main__":
    main()
