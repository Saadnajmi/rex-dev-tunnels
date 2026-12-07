#!/usr/bin/env python3
"""Loopback-only TCP -> Unix domain socket forwarder for Rex over Dev Tunnels.

Binds strictly to 127.0.0.1 so only local processes (including `devtunnel host`)
can connect, forwarding raw bytes to Rex's Unix socket so Rex authenticates via
the forwarder's local UID without `--allow-anonymous`.
"""
import asyncio
import signal
import sys


async def pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        while True:
            data = await reader.read(65536)
            if not data:
                break
            writer.write(data)
            await writer.drain()
    except (ConnectionResetError, BrokenPipeError, OSError):
        pass
    finally:
        try:
            writer.close()
            await writer.wait_closed()
        except OSError:
            pass


async def handle(
    client_r: asyncio.StreamReader,
    client_w: asyncio.StreamWriter,
    sock_path: str,
) -> None:
    try:
        upstream_r, upstream_w = await asyncio.open_unix_connection(sock_path)
    except OSError as exc:
        print(f"[bridge] upstream connect failed ({sock_path}): {exc}", file=sys.stderr, flush=True)
        client_w.close()
        return
    await asyncio.gather(
        pipe(client_r, upstream_w),
        pipe(upstream_r, client_w),
        return_exceptions=True,
    )


async def main() -> None:
    if len(sys.argv) != 3:
        print(f"usage: {sys.argv[0]} <loopback-port> <unix-socket-path>", file=sys.stderr)
        sys.exit(2)

    port = int(sys.argv[1])
    sock_path = sys.argv[2]

    server = await asyncio.start_server(
        lambda r, w: handle(r, w, sock_path),
        host="127.0.0.1",
        port=port,
    )
    print(f"[bridge] listening on 127.0.0.1:{port} -> {sock_path}", flush=True)

    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop.set)
        except NotImplementedError:
            pass

    async with server:
        await stop.wait()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
