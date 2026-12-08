#!/usr/bin/env python3
"""Cross-platform supervisor and local bridge for Rex over Microsoft Dev Tunnels."""
from __future__ import annotations

import argparse
import asyncio
import ctypes
import json
import os
import platform
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Callable

DEFAULT_PORT = 17397
DEFAULT_EXPIRATION = "30d"
REX_LABEL = "rex"
ACL_RECHECK_INTERVAL_S = 300
MAX_LOG_BYTES = 65536
FORBIDDEN_FLAGS = frozenset({"--allow-anonymous", "-a", "--allow-org", "--org", "--repo", "-r"})
AUTH_REQUIRED_MSG = "Sign in with Microsoft (`devtunnel user login -e`) first."
AUTH_EXPIRED_MSG = "auth_expired: Sign in again with `devtunnel user login -e`"

AUTH_ERROR_PATTERNS = (
    "unauthorized",
    "not logged in",
    "token expired",
    "login required",
    "authentication failed",
    "invalid_grant",
    "aadsts",
)

FORWARDING_RE = re.compile(r"Forwarding from 127\.0\.0\.1:(\d+)\s+to host port\s+(\d+)")
FORWARDING_FALLBACK_RE = re.compile(r"Forwarding from 127\.0\.0\.1:(\d+)")

WIN_PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
WIN_STILL_ACTIVE = 259
WIN_JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
WIN_CREATE_NEW_PROCESS_GROUP = 0x00000200
WIN_DETACHED_PROCESS = 0x00000008
WIN_CREATE_NO_WINDOW = 0x08000000


def is_windows() -> bool:
    return os.name == "nt"


def state_dir() -> Path:
    override = os.environ.get("REX_DEVTUNNEL_STATE_DIR")
    if override:
        p = Path(override)
    elif is_windows():
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        p = Path(base) / "rex-devtunnel"
    else:
        xdg = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
        p = Path(xdg) / "rex" / "devtunnel"
    p.mkdir(parents=True, exist_ok=True)
    if not is_windows():
        try:
            os.chmod(p, 0o700)
        except OSError:
            pass
    return p


def read_json(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(data, indent=2, sort_keys=True) + "\n")
        if not is_windows():
            try:
                os.chmod(tmp_name, 0o600)
            except OSError:
                pass
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def append_bounded_log(path: Path, line: str) -> None:
    ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    entry = f"[{ts}] {line.rstrip()}\n"
    try:
        if path.exists() and path.stat().st_size > MAX_LOG_BYTES:
            path.write_bytes(path.read_bytes()[-MAX_LOG_BYTES // 2 :])
        with path.open("a", encoding="utf-8") as fh:
            fh.write(entry)
    except OSError:
        pass


def find_devtunnel(explicit: str | None = None) -> str:
    if explicit and Path(explicit).exists():
        return explicit
    found = shutil.which("devtunnel")
    if found:
        return found
    if is_windows():
        local_app = os.environ.get("LOCALAPPDATA", "")
        candidates = [
            str(Path(local_app) / "Microsoft" / "WinGet" / "Links" / "devtunnel.exe"),
            r"C:\Program Files\Microsoft\DevTunnels\devtunnel.exe",
        ]
    else:
        candidates = ["/opt/homebrew/bin/devtunnel", "/usr/local/bin/devtunnel", "/usr/bin/devtunnel"]
    for c in candidates:
        if c and Path(c).exists():
            return c
    return "devtunnel.exe" if is_windows() else "devtunnel"


def find_rex(explicit: str | None = None) -> str:
    if explicit and Path(explicit).exists():
        return explicit
    found = shutil.which("rex")
    if found:
        return found
    if platform.system() == "Darwin":
        mac_rex = (
            Path.home()
            / "Library/Application Support/com.superlogical.rex"
            / "RexServer/Versions/Current/Rex Server.app/Contents/MacOS/rex"
        )
        if mac_rex.exists():
            return str(mac_rex)
    return "rex.exe" if is_windows() else "rex"


def connect_log_path(sd: Path, tunnel_id: str) -> Path:
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", tunnel_id)
    return sd / f"connect-{safe}.log"


class FileLock:
    def __init__(self, path: Path) -> None:
        self.path = path
        self._fh: Any = None

    def __enter__(self) -> "FileLock":
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._fh = self.path.open("a+b")
        if is_windows():
            import msvcrt
            self._fh.seek(0)
            msvcrt.locking(self._fh.fileno(), msvcrt.LK_LOCK, 1)
        else:
            import fcntl
            fcntl.flock(self._fh.fileno(), fcntl.LOCK_EX)
        return self

    def __exit__(self, *_: Any) -> None:
        if self._fh is None:
            return
        try:
            if is_windows():
                import msvcrt
                self._fh.seek(0)
                msvcrt.locking(self._fh.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl
                fcntl.flock(self._fh.fileno(), fcntl.LOCK_UN)
        except OSError:
            pass
        finally:
            self._fh.close()
            self._fh = None


def _win_kernel32() -> Any:
    from ctypes import wintypes
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    k32.OpenProcess.restype = wintypes.HANDLE
    k32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    k32.GetExitCodeProcess.restype = wintypes.BOOL
    k32.QueryFullProcessImageNameW.argtypes = [
        wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)
    ]
    k32.QueryFullProcessImageNameW.restype = wintypes.BOOL
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    k32.CloseHandle.restype = wintypes.BOOL
    k32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
    k32.CreateJobObjectW.restype = wintypes.HANDLE
    k32.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
    k32.SetInformationJobObject.restype = wintypes.BOOL
    k32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    k32.AssignProcessToJobObject.restype = wintypes.BOOL
    return k32


def pid_alive(pid: int | None) -> bool:
    if not pid or pid <= 0:
        return False
    if is_windows():
        from ctypes import wintypes
        k32 = _win_kernel32()
        handle = k32.OpenProcess(WIN_PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not handle:
            return False
        try:
            code = wintypes.DWORD()
            return bool(k32.GetExitCodeProcess(handle, ctypes.byref(code)) and code.value == WIN_STILL_ACTIVE)
        finally:
            k32.CloseHandle(handle)
    try:
        wpid, _ = os.waitpid(pid, os.WNOHANG)
        if wpid == pid:
            return False
    except ChildProcessError:
        pass
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def is_helper_pid(pid: int | None) -> bool:
    if not pid or pid <= 0 or not pid_alive(pid):
        return False
    if is_windows():
        from ctypes import wintypes
        k32 = _win_kernel32()
        handle = k32.OpenProcess(WIN_PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not handle:
            return False
        try:
            size = wintypes.DWORD(1024)
            buf = ctypes.create_unicode_buffer(size.value)
            return bool(k32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(size)) and "python" in buf.value.lower())
        finally:
            k32.CloseHandle(handle)
    try:
        r = subprocess.run(["ps", "-o", "command=", "-p", str(pid)], capture_output=True, text=True, timeout=3, check=False)
        return r.returncode == 0 and "rex_dev_tunnel.py" in (r.stdout or "")
    except OSError:
        return False


def terminate_pid(pid: int | None, timeout: float = 5.0, require_helper: bool = False) -> None:
    if not pid or not pid_alive(pid):
        return
    if require_helper and not is_helper_pid(pid):
        return
    if is_windows():
        subprocess.run(["taskkill", "/PID", str(pid), "/T", "/F"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
        return
    try:
        os.killpg(os.getpgid(pid), signal.SIGTERM)
    except OSError:
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError:
            return
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not pid_alive(pid):
            return
        time.sleep(0.1)
    try:
        os.killpg(os.getpgid(pid), signal.SIGKILL)
    except OSError:
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass


class WindowsJobObject:
    def __init__(self) -> None:
        self.handle: Any = None
        if not is_windows():
            return
        k32 = _win_kernel32()
        self.handle = k32.CreateJobObjectW(None, None)
        if not self.handle:
            raise OSError(f"CreateJobObjectW failed (err={ctypes.get_last_error()})")

        class _IO(ctypes.Structure):
            _fields_ = [(f, ctypes.c_ulonglong) for f in ("ReadOperationCount", "WriteOperationCount", "OtherOperationCount", "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]

        class _BASIC(ctypes.Structure):
            _fields_ = [
                ("PerProcessUserTimeLimit", ctypes.c_longlong),
                ("PerJobUserTimeLimit", ctypes.c_longlong),
                ("LimitFlags", ctypes.c_uint32),
                ("MinimumWorkingSetSize", ctypes.c_size_t),
                ("MaximumWorkingSetSize", ctypes.c_size_t),
                ("ActiveProcessLimit", ctypes.c_uint32),
                ("Affinity", ctypes.c_size_t),
                ("PriorityClass", ctypes.c_uint32),
                ("SchedulingClass", ctypes.c_uint32),
            ]

        class _EXT(ctypes.Structure):
            _fields_ = [
                ("BasicLimitInformation", _BASIC),
                ("IoInfo", _IO),
                ("ProcessMemoryLimit", ctypes.c_size_t),
                ("JobMemoryLimit", ctypes.c_size_t),
                ("PeakProcessMemoryUsed", ctypes.c_size_t),
                ("PeakJobMemoryUsed", ctypes.c_size_t),
            ]

        info = _EXT()
        info.BasicLimitInformation.LimitFlags = WIN_JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if not k32.SetInformationJobObject(self.handle, 9, ctypes.byref(info), ctypes.sizeof(info)):
            err = ctypes.get_last_error()
            self.close()
            raise OSError(f"SetInformationJobObject failed (err={err})")

    def assign(self, proc: subprocess.Popen[Any]) -> None:
        if not is_windows() or not self.handle:
            return
        if not _win_kernel32().AssignProcessToJobObject(self.handle, int(getattr(proc, "_handle"))):
            err = ctypes.get_last_error()
            proc.terminate()
            raise OSError(f"AssignProcessToJobObject failed (err={err})")

    def close(self) -> None:
        if is_windows() and self.handle:
            _win_kernel32().CloseHandle(self.handle)
            self.handle = None


def spawn_detached(argv: list[str]) -> int:
    kwargs: dict[str, Any] = {
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.DEVNULL,
        "stderr": subprocess.DEVNULL,
        "close_fds": True,
    }
    if is_windows():
        kwargs["creationflags"] = WIN_CREATE_NEW_PROCESS_GROUP | WIN_DETACHED_PROCESS | WIN_CREATE_NO_WINDOW
    else:
        kwargs["start_new_session"] = True
    proc = subprocess.Popen(argv, **kwargs)
    pid = proc.pid
    proc.returncode = 0
    return pid


def decode_devtunnel_json(stdout: str, stderr: str = "") -> Any:
    if not stdout or not stdout.strip():
        raise ValueError(f"empty JSON output from devtunnel (stderr={stderr.strip()!r})")
    idx = next((stdout.find(ch) for ch in ("{", "[") if stdout.find(ch) >= 0), -1)
    for m in re.finditer(r"(?m)^[ \t]*([{\[])", stdout):
        idx = m.start(1)
        break
    if idx < 0:
        raise ValueError(f"no JSON object found in devtunnel output: {stdout.strip()[:200]!r}")
    obj, _ = json.JSONDecoder().raw_decode(stdout, idx)
    return obj


def looks_like_auth_error(text: str) -> bool:
    low = (text or "").lower()
    return any(pat in low for pat in AUTH_ERROR_PATTERNS)


def build_create_argv(devtunnel_bin: str, name: str, expiration: str = DEFAULT_EXPIRATION) -> list[str]:
    return [devtunnel_bin, "create", "-e", expiration, "-d", name, "-l", REX_LABEL, "-j"]


def run_cli(argv: list[str], timeout: float = 20.0) -> subprocess.CompletedProcess[str]:
    return subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)


def check_device_policy(rex_bin: str) -> dict[str, Any]:
    try:
        r = run_cli([rex_bin, "server", "device-policy", "--json"], timeout=10)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise PermissionError(f"Rex device policy check failed (fail closed): {exc}") from exc

    stderr_low = (r.stderr or "").lower().lstrip()
    if r.returncode == 2 and not (r.stdout or "").strip() and (
        stderr_low.startswith('error: unknown command "device-policy"')
        or (stderr_low.startswith("error: unknown flag: --json") and "usage:\n  rex server" in stderr_low)
    ):
        return {"supported": False, "allowed": True}
    if r.returncode != 0:
        raise PermissionError(
            f"Rex device policy could not be trusted (exit {r.returncode}): {(r.stderr or r.stdout).strip()}"
        )
    try:
        data = json.loads(r.stdout)
    except ValueError as exc:
        raise PermissionError(f"Rex device policy output is not valid JSON (fail closed): {exc}") from exc
    if not isinstance(data, dict):
        raise PermissionError("Rex device policy output is not a JSON object (fail closed)")

    allow_remote = data.get("allow_remote_access")
    if allow_remote is None:
        for container_key in ("policy", "effective"):
            sub = data.get(container_key)
            if isinstance(sub, dict) and "allow_remote_access" in sub:
                allow_remote = sub.get("allow_remote_access")
                break
    if allow_remote is False:
        raise PermissionError("remote access is disabled by this machine's Rex device policy")
    if allow_remote is not True:
        raise PermissionError("Rex device policy output is missing boolean allow_remote_access (fail closed)")
    return {"supported": True, "allowed": True, "policy": data}


def check_auth(devtunnel_bin: str) -> dict[str, Any]:
    r = run_cli([devtunnel_bin, "user", "show"], timeout=15)
    combined = f"{r.stdout}\n{r.stderr}".strip()
    m = re.search(r"Logged in as (\S+) using ([^.\r\n]+)", combined)
    if r.returncode == 0 and m:
        return {"authenticated": True, "user": m.group(1), "provider": m.group(2).strip()}
    return {"authenticated": False, "user": None, "provider": None, "detail": combined}


def validate_acl_payload(payload: Any, scope: str) -> None:
    if not isinstance(payload, dict) or not isinstance(payload.get("accessControlEntries"), list):
        raise PermissionError(f"{scope} ACL payload is malformed (fail closed)")
    entries = payload["accessControlEntries"]
    if len(entries) > 0:
        raise PermissionError(f"{scope} ACL is not owner-only ({len(entries)} non-owner entries)")


def extract_tunnel_ports(tunnel_payload: Any) -> list[int]:
    if not isinstance(tunnel_payload, dict) or not isinstance(tunnel_payload.get("tunnel"), dict):
        raise PermissionError("tunnel show payload is malformed (fail closed)")
    ports = tunnel_payload["tunnel"].get("ports")
    if ports is None:
        return []
    if not isinstance(ports, list):
        raise PermissionError("tunnel ports payload is not a list (fail closed)")
    return [int(p["portNumber"]) for p in ports if isinstance(p, dict) and p.get("portNumber") is not None]


def validate_single_port(tunnel_payload: Any, expected_port: int) -> None:
    extra = [p for p in extract_tunnel_ports(tunnel_payload) if p != expected_port]
    if extra:
        raise PermissionError(f"tunnel exposes unexpected extra port(s) {extra} alongside Rex port {expected_port}")


def verify_owner_only(devtunnel_bin: str, tunnel_id: str, port: int) -> None:
    r_show = run_cli([devtunnel_bin, "show", tunnel_id, "-j"], timeout=15)
    if r_show.returncode != 0:
        raise PermissionError(f"could not inspect tunnel {tunnel_id}: {(r_show.stderr or r_show.stdout).strip()}")
    validate_single_port(decode_devtunnel_json(r_show.stdout, r_show.stderr), port)

    for scope, extra_args in ((f"tunnel {tunnel_id}", []), (f"port {port} on {tunnel_id}", ["-p", str(port)])):
        r = run_cli([devtunnel_bin, "access", "list", tunnel_id, *extra_args, "-j"], timeout=15)
        if r.returncode != 0:
            raise PermissionError(f"could not verify {scope} ACL: {(r.stderr or r.stdout).strip()}")
        validate_acl_payload(decode_devtunnel_json(r.stdout, r.stderr), scope)


def pick_free_loopback_port(preferred: int = DEFAULT_PORT) -> int:
    for candidate in (preferred, 0):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                s.bind(("127.0.0.1", candidate))
                return int(s.getsockname()[1])
            except OSError:
                if candidate == 0:
                    raise
    raise RuntimeError("unable to allocate loopback port")


def verify_rex_destination(rex_bin: str, port: int, expected_host_id: str | None = None) -> dict[str, Any]:
    endpoint = f"http://127.0.0.1:{port}"
    r = run_cli([rex_bin, "--autostart=false", "-S", endpoint, "whoami", "--json"], timeout=10)
    if r.returncode != 0:
        raise RuntimeError(f"Rex handshake failed on {endpoint}: {(r.stderr or r.stdout).strip()}")
    info = json.loads(r.stdout)
    host_id = info.get("host_id")
    if expected_host_id and host_id != expected_host_id:
        raise RuntimeError(f"destination mismatch on {endpoint}: expected host_id={expected_host_id}, got {host_id!r}")
    return {"endpoint": endpoint, "host_id": host_id, "account": info.get("account")}


def parse_forwarding_line(line: str, expected_remote_port: int | None = None) -> int | None:
    m = FORWARDING_RE.search(line)
    if m:
        local_port, remote_port = int(m.group(1)), int(m.group(2))
        return None if (expected_remote_port is not None and remote_port != expected_remote_port) else local_port
    if expected_remote_port is None:
        m2 = FORWARDING_FALLBACK_RE.search(line)
        if m2:
            return int(m2.group(1))
    return None


def _bridge_named_pipe(client_sock: socket.socket, target_addr: str) -> None:
    try:
        with open(target_addr, "r+b", buffering=0) as pipe_fh:
            stop_ev = threading.Event()

            def s2p() -> None:
                try:
                    while not stop_ev.is_set():
                        data = client_sock.recv(65536)
                        if not data:
                            break
                        pipe_fh.write(data)
                        pipe_fh.flush()
                except OSError:
                    pass
                finally:
                    stop_ev.set()

            def p2s() -> None:
                try:
                    while not stop_ev.is_set():
                        data = pipe_fh.read(65536)
                        if not data:
                            break
                        client_sock.sendall(data)
                except OSError:
                    pass
                finally:
                    stop_ev.set()

            t1, t2 = threading.Thread(target=s2p, daemon=True), threading.Thread(target=p2s, daemon=True)
            t1.start()
            t2.start()
            t1.join()
            t2.join()
    except OSError:
        pass
    finally:
        try:
            client_sock.close()
        except OSError:
            pass


class LocalBridge:
    def __init__(self, port: int, target_transport: str, target_addr: str) -> None:
        self.port = port
        self.target_transport = target_transport
        self.target_addr = target_addr
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._ready = threading.Event()
        self._error: Exception | None = None

    def start(self) -> None:
        target = self._run_threaded if (is_windows() or self.target_transport == "pipe") else self._run_asyncio
        self._thread = threading.Thread(target=target, daemon=True)
        self._thread.start()
        self._ready.wait(timeout=5.0)
        if self._error is not None:
            raise self._error

    def stop(self) -> None:
        self._stop.set()
        if self._loop is not None:
            self._loop.call_soon_threadsafe(self._loop.stop)
        if self._thread is not None:
            self._thread.join(timeout=3.0)

    def _run_threaded(self) -> None:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            srv.bind(("127.0.0.1", self.port))
            srv.listen(64)
            srv.settimeout(0.5)
        except Exception as exc:
            self._error = exc
            self._ready.set()
            srv.close()
            return
        self._ready.set()
        try:
            while not self._stop.is_set():
                try:
                    client_sock, _ = srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                threading.Thread(target=_bridge_named_pipe, args=(client_sock, self.target_addr), daemon=True).start()
        finally:
            srv.close()

    def _run_asyncio(self) -> None:
        async def pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                while True:
                    data = await reader.read(65536)
                    if not data:
                        if writer.can_write_eof():
                            writer.write_eof()
                        break
                    writer.write(data)
                    await writer.drain()
            except OSError:
                pass

        async def handle(cr: asyncio.StreamReader, cw: asyncio.StreamWriter) -> None:
            try:
                ur, uw = await asyncio.open_unix_connection(self.target_addr)
            except OSError:
                cw.close()
                return
            try:
                await asyncio.gather(pipe(cr, uw), pipe(ur, cw), return_exceptions=True)
            finally:
                for w in (uw, cw):
                    try:
                        w.close()
                        await w.wait_closed()
                    except OSError:
                        pass

        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        self._loop = loop
        try:
            srv = loop.run_until_complete(asyncio.start_server(handle, host="127.0.0.1", port=self.port))
        except Exception as exc:
            self._error = exc
            self._ready.set()
            loop.close()
            return
        self._ready.set()
        try:
            loop.run_forever()
        finally:
            srv.close()
            try:
                loop.run_until_complete(srv.wait_closed())
            except Exception:
                pass
            loop.close()


def _mark_stopped(entry: dict[str, Any], clear_port: bool = False) -> None:
    entry["running"] = False
    entry["ready"] = False
    entry["pid"] = None
    entry["child_pid"] = None
    if clear_port:
        entry["local_port"] = None


def _supervise(
    argv: list[str],
    log_path: Path,
    update: Callable[..., None],
    on_line: Callable[[str], bool],
    on_exit: Callable[[], None],
    pre_start: Callable[[], int | None] | None = None,
    on_child_started: Callable[[subprocess.Popen[str], threading.Event], None] | None = None,
) -> int:
    stop_flag = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            signal.signal(sig, lambda *_: stop_flag.set())
        except (ValueError, OSError):
            pass

    job = WindowsJobObject()
    child: subprocess.Popen[str] | None = None
    backoff = 2.0
    try:
        while not stop_flag.is_set():
            if pre_start is not None:
                rc_or_retry = pre_start()
                if rc_or_retry == -1:
                    stop_flag.wait(backoff)
                    backoff = min(backoff * 2.0, 30.0)
                    continue
                if rc_or_retry is not None:
                    return rc_or_retry

            append_bounded_log(log_path, f"starting: {' '.join(argv)}")
            popen_kw: dict[str, Any] = {"stdout": subprocess.PIPE, "stderr": subprocess.STDOUT, "text": True, "bufsize": 1}
            if is_windows():
                popen_kw["creationflags"] = WIN_CREATE_NEW_PROCESS_GROUP | WIN_CREATE_NO_WINDOW
            else:
                popen_kw["start_new_session"] = True
            child = subprocess.Popen(argv, **popen_kw)
            job.assign(child)

            def _stopper(proc: subprocess.Popen[str]) -> None:
                stop_flag.wait()
                if proc.poll() is None:
                    terminate_pid(proc.pid)

            threading.Thread(target=_stopper, args=(child,), daemon=True).start()
            update(running=True, pid=os.getpid(), child_pid=child.pid, ready=False, last_error=None)

            if on_child_started is not None:
                on_child_started(child, stop_flag)

            auth_failed = False
            assert child.stdout is not None
            for line in child.stdout:
                append_bounded_log(log_path, line)
                if looks_like_auth_error(line):
                    auth_failed = True
                if on_line(line):
                    backoff = 2.0
                if stop_flag.is_set():
                    break

            if child.poll() is None:
                terminate_pid(child.pid)
            rc = child.wait()
            child = None

            if stop_flag.is_set():
                break
            if auth_failed:
                update(running=False, ready=False, pid=None, child_pid=None, last_error=AUTH_EXPIRED_MSG)
                return 3

            append_bounded_log(log_path, f"process exited (rc={rc}); retrying in {backoff:.0f}s")
            update(running=True, ready=False, last_error=f"reconnecting (exit {rc})")
            stop_flag.wait(backoff)
            backoff = min(backoff * 2.0, 30.0)
    finally:
        if child is not None and child.poll() is None:
            terminate_pid(child.pid)
        job.close()
        on_exit()
    return 0


def _ensure_host_tunnel(
    devtunnel_bin: str,
    name: str,
    port: int,
    expiration: str,
    saved_tid: str | None,
) -> str:
    if saved_tid:
        r = run_cli([devtunnel_bin, "show", saved_tid, "-j"], timeout=15)
        if r.returncode == 0:
            existing_ports = extract_tunnel_ports(decode_devtunnel_json(r.stdout, r.stderr))
            for old_port in existing_ports:
                if old_port != port:
                    run_cli([devtunnel_bin, "port", "delete", saved_tid, "-p", str(old_port)], timeout=15)
            if port not in existing_ports:
                r_port = run_cli([devtunnel_bin, "port", "create", saved_tid, "-p", str(port), "--protocol", "auto", "-j"], timeout=20)
                if r_port.returncode != 0:
                    raise RuntimeError(f"devtunnel port create failed: {(r_port.stderr or r_port.stdout).strip()}")
            verify_owner_only(devtunnel_bin, saved_tid, port)
            return saved_tid

    r_create = run_cli(build_create_argv(devtunnel_bin, name, expiration), timeout=25)
    if r_create.returncode != 0:
        raise RuntimeError(f"devtunnel create failed: {(r_create.stderr or r_create.stdout).strip()}")
    tid = (decode_devtunnel_json(r_create.stdout, r_create.stderr).get("tunnel") or {}).get("tunnelId")
    if not tid:
        raise RuntimeError("devtunnel create did not return tunnelId")

    r_port = run_cli([devtunnel_bin, "port", "create", tid, "-p", str(port), "--protocol", "auto", "-j"], timeout=20)
    if r_port.returncode != 0:
        raise RuntimeError(f"devtunnel port create failed: {(r_port.stderr or r_port.stdout).strip()}")

    verify_owner_only(devtunnel_bin, tid, port)
    return tid


def cmd_serve_daemon(args: argparse.Namespace) -> int:
    sd = state_dir()
    host_path, log_path = sd / "host.json", sd / "share.log"

    def update(**fields: Any) -> None:
        with FileLock(sd / "host.lock"):
            st = read_json(host_path)
            st.update(fields)
            write_json(host_path, st)

    bridge = LocalBridge(args.port, args.transport, args.socket)
    try:
        bridge.start()
        append_bounded_log(log_path, f"bridge listening 127.0.0.1:{args.port} -> {args.transport}://{args.socket}")
    except Exception as exc:
        append_bounded_log(log_path, f"bridge failed: {exc}")
        update(running=False, pid=None, last_error=f"bridge_error: {exc}")
        return 1

    def pre_start() -> int | None:
        try:
            check_device_policy(args.rex)
            verify_owner_only(args.devtunnel, args.tunnel_id, args.port)
            return None
        except PermissionError as exc:
            append_bounded_log(log_path, f"policy/ACL violation: {exc}")
            update(running=False, ready=False, pid=None, last_error=f"policy_violation: {exc}")
            return 2
        except Exception as exc:
            if looks_like_auth_error(str(exc)):
                append_bounded_log(log_path, f"auth expired: {exc}")
                update(running=False, ready=False, pid=None, last_error=AUTH_EXPIRED_MSG)
                return 3
            append_bounded_log(log_path, f"ACL check inconclusive ({exc})")
            update(running=True, ready=False, last_error=f"acl_unverified: {exc}")
            return -1

    def start_acl_watcher(proc: subprocess.Popen[str], stop_flag: threading.Event) -> None:
        def _watch() -> None:
            last_check, failures = time.monotonic(), 0
            while not stop_flag.is_set() and proc.poll() is None:
                if time.monotonic() - last_check >= ACL_RECHECK_INTERVAL_S:
                    last_check = time.monotonic()
                    try:
                        check_device_policy(args.rex)
                        verify_owner_only(args.devtunnel, args.tunnel_id, args.port)
                        failures = 0
                    except PermissionError as exc:
                        append_bounded_log(log_path, f"periodic policy/ACL violation: {exc}")
                        update(running=False, ready=False, last_error=f"policy_violation: {exc}")
                        stop_flag.set()
                        terminate_pid(proc.pid)
                        return
                    except Exception as exc:
                        failures += 1
                        append_bounded_log(log_path, f"periodic ACL inconclusive ({failures}/2): {exc}")
                        if failures >= 2:
                            update(running=True, ready=False, last_error=f"acl_unverified: {exc}")
                            terminate_pid(proc.pid)
                            return
                time.sleep(2.0)

        threading.Thread(target=_watch, daemon=True).start()

    def on_line(line: str) -> bool:
        if "Ready to accept connections" in line:
            update(running=True, ready=True, last_error=None)
            return True
        return False

    def on_exit() -> None:
        bridge.stop()
        with FileLock(sd / "host.lock"):
            st = read_json(host_path)
            if st.get("pid") == os.getpid():
                _mark_stopped(st)
                write_json(host_path, st)

    return _supervise(
        [args.devtunnel, "host", args.tunnel_id],
        log_path,
        update,
        on_line,
        on_exit,
        pre_start=pre_start,
        on_child_started=start_acl_watcher,
    )


def cmd_connect_daemon(args: argparse.Namespace) -> int:
    sd = state_dir()
    clients_path = sd / "clients.json"
    key = args.tunnel_id
    log_path = connect_log_path(sd, key)
    stop_holder: list[threading.Event] = []

    def update(**fields: Any) -> None:
        with FileLock(sd / "clients.lock"):
            all_c = read_json(clients_path)
            entry = all_c.get(key) or {"tunnel_id": key}
            entry.update(fields)
            all_c[key] = entry
            write_json(clients_path, all_c)

    def on_child_started(_: subprocess.Popen[str], stop_flag: threading.Event) -> None:
        stop_holder[:] = [stop_flag]
        update(local_port=None)

    def on_line(line: str) -> bool:
        port = parse_forwarding_line(line, args.remote_port)
        if port is None:
            return False
        try:
            saved = read_json(clients_path).get(key) or {}
            info = verify_rex_destination(args.rex, port, expected_host_id=saved.get("host_id"))
            update(running=True, ready=True, local_port=port, endpoint=info["endpoint"], host_id=info.get("host_id"), last_error=None)
            append_bounded_log(log_path, f"verified {info['endpoint']} host_id={info.get('host_id')}")
            return True
        except Exception as exc:
            append_bounded_log(log_path, f"handshake failed on port {port}: {exc}")
            update(ready=False, local_port=None, last_error=str(exc))
            if "destination mismatch" in str(exc) and stop_holder:
                stop_holder[0].set()
            return False

    def on_exit() -> None:
        with FileLock(sd / "clients.lock"):
            all_c = read_json(clients_path)
            entry = all_c.get(key)
            if entry and entry.get("pid") == os.getpid():
                _mark_stopped(entry, clear_port=True)
                write_json(clients_path, all_c)

    return _supervise(
        [args.devtunnel, "connect", key],
        log_path,
        update,
        on_line,
        on_exit,
        on_child_started=on_child_started,
    )


def cmd_share(args: argparse.Namespace) -> dict[str, Any]:
    devtunnel_bin, rex_bin = find_devtunnel(args.devtunnel), find_rex(args.rex)
    try:
        check_device_policy(rex_bin)
    except PermissionError as exc:
        return {"ok": False, "error": "policy_denied", "message": str(exc)}
    auth = check_auth(devtunnel_bin)
    if not auth["authenticated"]:
        return {"ok": False, "error": "auth_required", "message": AUTH_REQUIRED_MSG}

    sd = state_dir()
    host_path = sd / "host.json"
    with FileLock(sd / "host.lock"):
        st = read_json(host_path)
        if st.get("running") and is_helper_pid(st.get("pid")):
            return {
                "ok": True, "already_sharing": True, "user": auth["user"],
                "tunnel_id": st.get("tunnel_id"), "name": st.get("name"), "port": st.get("port"), "pid": st.get("pid"),
            }
        if st.get("pid"):
            terminate_pid(st.get("pid"), require_helper=True)

        name = args.name or st.get("name") or socket.gethostname()
        port = pick_free_loopback_port(args.port)
        tid = _ensure_host_tunnel(devtunnel_bin, name, port, args.expiration, st.get("tunnel_id"))
        st.update({
            "tunnel_id": tid, "name": name, "port": port, "socket": args.socket,
            "transport": args.transport, "user": auth["user"], "running": True, "ready": False, "last_error": None,
        })
        pid = spawn_detached([
            sys.executable, str(Path(__file__).resolve()), "_serve-daemon",
            "--devtunnel", devtunnel_bin, "--rex", rex_bin, "--tunnel-id", tid, "--port", str(port),
            "--transport", args.transport, "--socket", args.socket,
        ])
        st["pid"] = pid
        write_json(host_path, st)

    deadline = time.monotonic() + args.timeout
    while time.monotonic() < deadline:
        cur = read_json(host_path)
        if cur.get("ready"):
            return {"ok": True, "sharing": True, "user": auth["user"], "tunnel_id": tid, "name": name, "port": port, "pid": pid}
        if not pid_alive(pid):
            return {"ok": False, "error": "share_failed", "message": cur.get("last_error") or "Host supervisor exited.", "log": str(sd / "share.log")}
        time.sleep(0.25)

    return {"ok": True, "sharing": True, "ready": False, "user": auth["user"], "tunnel_id": tid, "name": name, "port": port, "pid": pid}


def cmd_unshare(args: argparse.Namespace) -> dict[str, Any]:
    sd = state_dir()
    host_path = sd / "host.json"
    with FileLock(sd / "host.lock"):
        st = read_json(host_path)
        pid = st.get("pid")
    if pid:
        terminate_pid(pid, require_helper=True)
    with FileLock(sd / "host.lock"):
        st = read_json(host_path)
        if st.get("pid") == pid or not is_helper_pid(st.get("pid")):
            _mark_stopped(st)
            write_json(host_path, st)
        tid = st.get("tunnel_id")

    if getattr(args, "delete_tunnel", False) and tid:
        devtunnel_bin = find_devtunnel(args.devtunnel)
        r = run_cli([devtunnel_bin, "delete", tid, "-f"], timeout=20)
        if r.returncode != 0:
            return {"ok": False, "sharing": False, "deleted": False, "tunnel_id": tid, "message": (r.stderr or r.stdout).strip()}
        with FileLock(sd / "host.lock"):
            st = read_json(host_path)
            st["tunnel_id"] = None
            write_json(host_path, st)
        return {"ok": True, "sharing": False, "deleted": True, "tunnel_id": tid}
    return {"ok": True, "sharing": False, "tunnel_id": tid}


def cmd_list_machines(args: argparse.Namespace) -> dict[str, Any]:
    devtunnel_bin = find_devtunnel(args.devtunnel)
    auth = check_auth(devtunnel_bin)
    if not auth["authenticated"]:
        return {"ok": False, "error": "auth_required", "message": AUTH_REQUIRED_MSG}

    r = run_cli([devtunnel_bin, "list", "--labels", REX_LABEL, "-j"], timeout=20)
    if r.returncode != 0:
        err = (r.stderr or r.stdout).strip()
        return {"ok": False, "error": "auth_required" if looks_like_auth_error(err) else "list_failed", "message": AUTH_REQUIRED_MSG if looks_like_auth_error(err) else err}

    tunnels = decode_devtunnel_json(r.stdout, r.stderr).get("tunnels") or []
    sd = state_dir()
    own_tid = "" if args.include_self else (read_json(sd / "host.json").get("tunnel_id") or "")
    clients = read_json(sd / "clients.json")

    machines = []
    for t in tunnels:
        tid = t.get("tunnelId") or ""
        if not tid or (own_tid and tid == own_tid):
            continue
        saved = clients.get(tid) or {}
        active = bool(saved.get("running") and is_helper_pid(saved.get("pid")))
        host_conns = int(t.get("hostConnections") or 0)
        machines.append({
            "tunnel_id": tid,
            "name": (t.get("description") or "").strip() or tid,
            "online": host_conns > 0,
            "connected": active,
            "local_port": saved.get("local_port") if active else None,
            "host_id": saved.get("host_id"),
        })
    machines.sort(key=lambda m: (not m["online"], not m["connected"], m["name"].lower(), m["tunnel_id"]))
    return {"ok": True, "user": auth["user"], "machines": machines}


def cmd_connect(args: argparse.Namespace) -> dict[str, Any]:
    devtunnel_bin, rex_bin = find_devtunnel(args.devtunnel), find_rex(args.rex)
    auth = check_auth(devtunnel_bin)
    if not auth["authenticated"]:
        return {"ok": False, "error": "auth_required", "message": AUTH_REQUIRED_MSG}

    sd = state_dir()
    clients_path = sd / "clients.json"
    key = args.tunnel_id
    with FileLock(sd / "clients.lock"):
        all_c = read_json(clients_path)
        entry = all_c.get(key) or {"tunnel_id": key}
        if entry.get("running") and entry.get("ready") and is_helper_pid(entry.get("pid")) and entry.get("local_port"):
            return {
                "ok": True, "already_connected": True, "tunnel_id": key,
                "name": entry.get("name") or args.name or key,
                "port": entry["local_port"], "endpoint": entry["endpoint"], "host_id": entry.get("host_id"), "pid": entry["pid"],
            }
        in_prog = entry.get("pid") if (entry.get("running") and is_helper_pid(entry.get("pid"))) else None
        if in_prog:
            pid, name = in_prog, entry.get("name") or args.name or key
        else:
            if entry.get("pid"):
                terminate_pid(entry.get("pid"), require_helper=True)
            name = args.name or entry.get("name") or key
            daemon_argv = [
                sys.executable, str(Path(__file__).resolve()), "_connect-daemon",
                "--devtunnel", devtunnel_bin, "--rex", rex_bin, "--tunnel-id", key,
            ]
            if args.remote_port is not None:
                daemon_argv += ["--remote-port", str(args.remote_port)]
            pid = spawn_detached(daemon_argv)
            entry.update({"tunnel_id": key, "name": name, "pid": pid, "running": True, "ready": False, "local_port": None, "last_error": None})
            all_c[key] = entry
            write_json(clients_path, all_c)

    deadline = time.monotonic() + args.timeout
    while time.monotonic() < deadline:
        cur = read_json(clients_path).get(key) or {}
        if cur.get("ready") and cur.get("local_port"):
            return {"ok": True, "connected": True, "tunnel_id": key, "name": name, "port": cur["local_port"], "endpoint": cur["endpoint"], "host_id": cur.get("host_id"), "pid": pid}
        if not pid_alive(pid):
            return {"ok": False, "error": "connect_failed", "message": cur.get("last_error") or "Connector exited.", "log": str(connect_log_path(sd, key))}
        time.sleep(0.25)

    return {"ok": False, "error": "timeout", "message": f"Timed out waiting for {name} (is the host online?).", "log": str(connect_log_path(sd, key))}


def cmd_disconnect(args: argparse.Namespace) -> dict[str, Any]:
    sd = state_dir()
    clients_path = sd / "clients.json"
    removed_name, pids = None, []
    with FileLock(sd / "clients.lock"):
        all_c = read_json(clients_path)
        keys = list(all_c.keys()) if args.all else [k for k in all_c if k == args.tunnel_id]
        for k in keys:
            removed_name = all_c[k].get("name")
            if all_c[k].get("pid"):
                pids.append(int(all_c[k]["pid"]))
    for p in pids:
        terminate_pid(p, require_helper=True)
    with FileLock(sd / "clients.lock"):
        all_c = read_json(clients_path)
        for k in keys:
            if k in all_c:
                if args.forget:
                    del all_c[k]
                else:
                    _mark_stopped(all_c[k], clear_port=True)
        write_json(clients_path, all_c)
    return {"ok": True, "disconnected": bool(keys), "forgotten": bool(args.forget), "name": removed_name}


def cmd_status(args: argparse.Namespace) -> dict[str, Any]:
    devtunnel_bin, rex_bin = find_devtunnel(args.devtunnel), find_rex(args.rex)
    auth = check_auth(devtunnel_bin)
    sd = state_dir()
    host = read_json(sd / "host.json")
    host_alive = bool(host.get("running") and is_helper_pid(host.get("pid")))
    clients = read_json(sd / "clients.json")
    conns = []
    for tid, v in clients.items():
        alive = bool(v.get("running") and is_helper_pid(v.get("pid")))
        conns.append({
            "tunnel_id": tid,
            "name": v.get("name"),
            "connected": alive and bool(v.get("ready")),
            "local_port": v.get("local_port") if alive else None,
            "host_id": v.get("host_id"),
            "last_error": v.get("last_error"),
        })

    stray: list[dict[str, Any]] = []
    if auth["authenticated"]:
        r = run_cli([devtunnel_bin, "list", "-j"], timeout=20)
        if r.returncode == 0:
            try:
                for t in decode_devtunnel_json(r.stdout, r.stderr).get("tunnels") or []:
                    if REX_LABEL not in (t.get("labels") or []):
                        stray.append({"tunnel_id": t.get("tunnelId"), "description": t.get("description")})
            except Exception:
                pass

    try:
        dp: dict[str, Any] = check_device_policy(rex_bin)
    except PermissionError as exc:
        dp = {"supported": True, "allowed": False, "error": str(exc)}

    return {
        "ok": True,
        "authenticated": auth["authenticated"],
        "user": auth["user"],
        "devtunnel_exists": bool(shutil.which(devtunnel_bin) or Path(devtunnel_bin).exists()),
        "rex_exists": bool(shutil.which(rex_bin) or Path(rex_bin).exists()),
        "device_policy": dp,
        "state_dir": str(sd),
        "host": {
            "sharing": host_alive,
            "ready": host_alive and bool(host.get("ready")),
            "tunnel_id": host.get("tunnel_id"),
            "name": host.get("name"),
            "port": host.get("port"),
            "last_error": host.get("last_error"),
        },
        "connections": conns,
        "stray_unlabelled_tunnels": stray,
    }


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description="Supervisor for Rex over Microsoft Dev Tunnels.")
    ap.add_argument("--devtunnel", default=None)
    ap.add_argument("--rex", default=None)
    sub = ap.add_subparsers(dest="cmd", required=True)

    sub.add_parser("auth-status")
    p_list = sub.add_parser("list-machines")
    p_list.add_argument("--include-self", action="store_true", default=False)

    p_share = sub.add_parser("share")
    p_share.add_argument("--socket", required=True)
    p_share.add_argument("--transport", default="pipe" if is_windows() else "unix", choices=["unix", "pipe"])
    p_share.add_argument("--name", default=None)
    p_share.add_argument("--port", type=int, default=DEFAULT_PORT)
    p_share.add_argument("--expiration", default=DEFAULT_EXPIRATION)
    p_share.add_argument("--timeout", type=float, default=20.0)

    p_un = sub.add_parser("unshare")
    p_un.add_argument("--delete-tunnel", action="store_true", default=False)

    p_conn = sub.add_parser("connect")
    p_conn.add_argument("--tunnel-id", required=True)
    p_conn.add_argument("--name", default=None)
    p_conn.add_argument("--remote-port", type=int, default=None)
    p_conn.add_argument("--timeout", type=float, default=25.0)

    p_disc = sub.add_parser("disconnect")
    p_disc.add_argument("--tunnel-id", default=None)
    p_disc.add_argument("--all", action="store_true", default=False)
    p_disc.add_argument("--forget", action="store_true", default=False)

    sub.add_parser("status")

    p_sd = sub.add_parser("_serve-daemon")
    p_sd.add_argument("--devtunnel", required=True)
    p_sd.add_argument("--rex", required=True)
    p_sd.add_argument("--tunnel-id", required=True)
    p_sd.add_argument("--port", type=int, required=True)
    p_sd.add_argument("--transport", required=True, choices=["unix", "pipe"])
    p_sd.add_argument("--socket", required=True)

    p_cd = sub.add_parser("_connect-daemon")
    p_cd.add_argument("--devtunnel", required=True)
    p_cd.add_argument("--rex", required=True)
    p_cd.add_argument("--tunnel-id", required=True)
    p_cd.add_argument("--remote-port", type=int, default=None)

    return ap


def main() -> None:
    args = build_parser().parse_args()
    if args.cmd == "_serve-daemon":
        sys.exit(cmd_serve_daemon(args))
    if args.cmd == "_connect-daemon":
        sys.exit(cmd_connect_daemon(args))

    dispatch: dict[str, Callable[[argparse.Namespace], dict[str, Any]]] = {
        "auth-status": lambda a: {"ok": True, **check_auth(find_devtunnel(a.devtunnel))},
        "list-machines": cmd_list_machines,
        "share": cmd_share,
        "unshare": cmd_unshare,
        "connect": cmd_connect,
        "disconnect": cmd_disconnect,
        "status": cmd_status,
    }
    try:
        result = dispatch[args.cmd](args)
    except Exception as exc:
        result = {"ok": False, "error": "exception", "message": str(exc)}
    print(json.dumps(result))
    sys.exit(0 if result.get("ok") else 1)


if __name__ == "__main__":
    main()
