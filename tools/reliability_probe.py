#!/usr/bin/env python3
import json, os, re, subprocess, sys, time
from datetime import datetime, timezone

STATE = os.path.expanduser("~/.config/rex/devtunnel")
OUT = os.path.join(STATE, "reliability.jsonl")
CURSOR = os.path.join(STATE, "reliability.cursor")
INTERVAL = int(os.environ.get("PROBE_INTERVAL", "300"))
PATTERNS = {
    "auth_expired": re.compile(r"auth expired|auth_expired", re.I),
    "login_token_expired": re.compile(r"Login token expired", re.I),
    "unauthorized": re.compile(r"Unauthorized", re.I),
    "token_refresh_restart": re.compile(r"refreshing (host|connect) tunnel token", re.I),
    "token_unavailable": re.compile(r"(host|connect) token unavailable", re.I),
    "az_login_required": re.compile(r"az login required", re.I),
    "zombie_restart": re.compile(r"0 active host connections|host tunnel token refresh failed", re.I),
    "host_key_restart": re.compile(r"new session key; restarting devtunnel connect", re.I),
    "unresponsive_restart": re.compile(r"restarting unresponsive connector", re.I),
    "policy": re.compile(r"policy", re.I),
    "direct_up": re.compile(r"direct path up", re.I),
    "direct_closed": re.compile(r"direct path closed", re.I),
}
PATH = os.pathsep.join([os.path.expanduser("~/.local/bin"), "/opt/homebrew/bin", "/usr/local/bin", os.environ.get("PATH", "")])
ENV = dict(os.environ, PATH=PATH)


def run(argv, timeout=30):
    t0 = time.monotonic()
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, env=ENV)
        return p.returncode, p.stdout, p.stderr, round((time.monotonic() - t0) * 1000)
    except Exception as e:
        return -1, "", str(e), round((time.monotonic() - t0) * 1000)


def load_json(text):
    try:
        return json.loads(text[text.index("{"):])
    except Exception:
        return None


def log_events(since):
    counts = {k: 0 for k in PATTERNS}
    samples = []
    for name in os.listdir(STATE):
        if not name.endswith(".log"):
            continue
        try:
            with open(os.path.join(STATE, name), errors="replace") as f:
                lines = f.readlines()
        except OSError:
            continue
        for line in lines:
            m = re.match(r"\[(\S+?)\]", line)
            if not m or m.group(1) <= since:
                continue
            for k, rx in PATTERNS.items():
                if rx.search(line):
                    counts[k] += 1
                    if k not in ("direct_up", "policy") and len(samples) < 5:
                        samples.append(f"{name}: {line.strip()[:220]}")
    return counts, samples


def probe():
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    try:
        since = open(CURSOR).read().strip()
    except OSError:
        since = now
    rec = {"ts": now, "host": os.uname().nodename}
    code, out, err, ms = run(["rex-dev-tunnel", "--json", "status"], timeout=90)
    st = load_json(out) or {}
    rec["status_ms"] = ms
    rec["status_ok"] = bool(st.get("ok"))
    rec["token_source"] = st.get("token_source", "devtunnel")
    rec["authenticated"] = st.get("authenticated")
    host = st.get("host") or {}
    rec["sharing"] = host.get("sharing")
    rec["sharing_ready"] = host.get("ready")
    rec["sharing_error"] = host.get("last_error")
    rec["direct_port"] = host.get("direct_port")
    conns = []
    for c in st.get("connections") or []:
        item = {
            "tunnel_id": c.get("tunnel_id"),
            "name": c.get("name"),
            "connected": c.get("connected"),
            "endpoint": c.get("endpoint"),
            "direct": c.get("direct_addr"),
            "error": c.get("last_error"),
        }
        for label, ep in (("whoami", c.get("endpoint")), ("whoami_direct", c.get("direct_endpoint"))):
            if not ep:
                continue
            wc, wo, we, wms = run(["rex", "--autostart=false", "--timeout", "8s", "-S", ep, "whoami", "--json"], timeout=15)
            w = load_json(wo) or {}
            item[label] = {"ok": wc == 0 and w.get("host_id") == c.get("host_id"), "ms": wms}
            if wc != 0:
                item[label]["error"] = (we or wo).strip()[:200]
        conns.append(item)
    rec["connections"] = conns
    if rec["token_source"] == "az":
        ac, ao, ae, ams = run(["az", "account", "get-access-token", "--resource", "46da2f7e-b5ef-422a-88d4-2a7f9de6a0b2", "--query", "expires_on", "-o", "tsv"], timeout=60)
        rec["az_token"] = {"ok": ac == 0, "ms": ams}
        if ac == 0 and ao.strip().isdigit():
            rec["az_token"]["minutes_left"] = round((int(ao.strip()) - time.time()) / 60)
        else:
            rec["az_token"]["error"] = (ae or ao).strip()[:200]
    else:
        uc, uo, ue, _ = run(["devtunnel", "user", "show"], timeout=30)
        rec["devtunnel_login"] = uc == 0 and "Logged in as" in uo
    rec["events"], rec["event_samples"] = log_events(since)
    with open(OUT, "a") as f:
        f.write(json.dumps(rec) + "\n")
    with open(CURSOR, "w") as f:
        f.write(now)
    healthy = rec["sharing_ready"] and all(c.get("whoami", {}).get("ok") for c in conns)
    print(f"{now} source={rec['token_source']} share_ready={rec['sharing_ready']} conns={[ (c['name'], c.get('whoami', {}).get('ok'), c.get('direct')) for c in conns]} healthy={bool(healthy)} events={ {k: v for k, v in rec['events'].items() if v} }", flush=True)


if __name__ == "__main__":
    once = "--once" in sys.argv
    while True:
        try:
            probe()
        except Exception as e:
            print(f"probe error: {e}", flush=True)
        if once:
            break
        time.sleep(INTERVAL)
