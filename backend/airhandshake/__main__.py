"""Launch the AirHandshake workbench on IPv4 loopback."""

import argparse
import asyncio
import errno
import os
import secrets
import socket
import tempfile
import webbrowser
from importlib.resources import files
from pathlib import Path

import uvicorn

from airhandshake.api import create_app
from airhandshake.console import print_status
from airhandshake.storage import retry_locked_removal

LOOPBACK = "127.0.0.1"
DEFAULT_PORT = 8765


def _port(value: str) -> int:
    try:
        port = int(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError("port must be an integer") from error
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError("port must be between 1 and 65535")
    return port


def _web_directory() -> Path:
    bundled = files("airhandshake").joinpath("web")
    if isinstance(bundled, Path) and (bundled / "index.html").is_file():
        return bundled

    source_root = Path(__file__).resolve().parents[2]
    candidate = source_root / "apps" / "web" / "dist"
    return candidate if candidate.is_dir() else Path.cwd() / "apps" / "web" / "dist"


def _write_url(url: str, requested_path: Path | None) -> tuple[Path, os.stat_result]:
    if requested_path is not None:
        path = requested_path.absolute()
        descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    else:
        descriptor, name = tempfile.mkstemp(prefix="airhandshake-url-", suffix=".txt")
        path = Path(name)
    created = None
    try:
        with os.fdopen(descriptor, "w", encoding="ascii") as stream:
            created = os.fstat(stream.fileno())
            stream.write(url + "\n")
            return path, created
    except OSError:
        if created is not None:
            _remove_launch_url(path, created)
        raise


def _remove_launch_url(path: Path, created: os.stat_result) -> None:
    def remove_original() -> None:
        if os.path.samestat(path.stat(follow_symlinks=False), created):
            path.unlink()

    try:
        retry_locked_removal(remove_original)
    except OSError:
        pass


def _listen(requested_port: int | None) -> socket.socket:
    port = DEFAULT_PORT if requested_port is None else requested_port
    try:
        return socket.create_server((LOOPBACK, port))
    except OSError as error:
        # Winsock can use WSAEACCES for an address held by an exclusive listener.
        occupied = error.errno in {errno.EADDRINUSE, 10013, 10048}
        if requested_port is None and occupied:
            try:
                return socket.create_server((LOOPBACK, 0))
            except OSError:
                raise SystemExit(
                    "无法选择空闲的本机端口。请用 --port 指定端口。 "
                    "Could not select a free loopback port. Choose one with --port."
                ) from None
        if occupied:
            raise SystemExit(
                f"本机端口 {port} 已被占用。请用 --port 指定空闲端口。 "
                f"Loopback port {port} is in use. Choose a free port with --port."
            ) from None
        raise SystemExit(
            f"无法监听本机端口 {port}。请用 --port 指定空闲端口。 "
            f"Could not bind loopback port {port}. Choose a free port with --port."
        ) from None


async def _serve(args) -> None:
    with _listen(args.port) as listener:
        await _serve_listener(args, listener)


async def _serve_listener(args, listener: socket.socket) -> None:
    port = listener.getsockname()[1]
    token = secrets.token_urlsafe(32)
    address = f"http://{LOOPBACK}:{port}/"
    url = f"{address}#token={token}"
    handoff: tuple[Path, os.stat_result] | None = None

    def remove_handoff() -> None:
        if handoff is not None:
            _remove_launch_url(*handoff)

    # Uvicorn can re-raise a termination signal after its lifespan shutdown.
    app = create_app(port=port, token=token, web_dir=args.web_dir, on_shutdown=remove_handoff)
    server = uvicorn.Server(
        uvicorn.Config(
            app,
            host=LOOPBACK,
            port=port,
            access_log=False,
            proxy_headers=False,
            log_level="warning",
        )
    )

    async def launch() -> None:
        nonlocal handoff
        while not server.started:
            await asyncio.sleep(0.02)
        print_status(f"AirHandshake 运行于 {address}")
        if args.launch_url_file is not None:
            handoff = _write_url(url, args.launch_url_file)
        opened = False
        if not args.no_browser:
            try:
                opened = await asyncio.to_thread(webbrowser.open, url)
            except webbrowser.Error:
                pass
        if not opened and handoff is None and not server.should_exit:
            handoff = _write_url(url, None)
            print_status(f"请从此本机文件读取启动链接：{handoff[0]}")

    serve_task = asyncio.create_task(server.serve(sockets=[listener]))
    launch_task = asyncio.create_task(launch())
    try:
        await asyncio.wait((serve_task, launch_task), return_when=asyncio.FIRST_COMPLETED)
        if launch_task.done():
            try:
                await launch_task
            except OSError:
                server.should_exit = True
                await serve_task
                raise SystemExit(
                    "无法创建私有启动链接文件。请选择一个可写且尚未存在的路径。"
                ) from None
        await serve_task
    finally:
        launch_task.cancel()
        remove_handoff()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--port", type=_port, help=f"IPv4 loopback port (default: {DEFAULT_PORT} if available)"
    )
    parser.add_argument(
        "--web-dir", type=Path, default=_web_directory(), help="local Vite build directory"
    )
    parser.add_argument(
        "--no-browser", action="store_true", help="skip launching the system browser"
    )
    parser.add_argument(
        "--launch-url-file", type=Path, help="write the session link into a new private file"
    )
    args = parser.parse_args()
    try:
        asyncio.run(_serve(args))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
