"""Receive one bounded multipart file directly into the private workspace."""

import hashlib
from pathlib import Path
from typing import BinaryIO

from fastapi import Request
from python_multipart.exceptions import MultipartParseError
from python_multipart.multipart import MultipartParser, parse_options_header
from starlette.concurrency import run_in_threadpool
from starlette.requests import ClientDisconnect

from airhandshake.jobs import MAX_UPLOAD_BYTES, ServiceError

MAX_MULTIPART_OVERHEAD = 64 * 1024
MAX_PART_HEADERS = 8 * 1024


def _invalid() -> ServiceError:
    return ServiceError(
        422, "INVALID_UPLOAD", "请使用 multipart 表单提交一个名为 file 的抓包文件。"
    )


def _over_limit() -> ServiceError:
    return ServiceError(413, "UPLOAD_SIZE_LIMIT", "抓包超过 50 MiB 导入上限。")


class MultipartCapture:
    def __init__(self, output: BinaryIO, boundary: bytes):
        self.output = output
        self.filename = ""
        self.size = 0
        self.digest = hashlib.sha256()
        self.parts = 0
        self.done = False
        self.header_bytes = 0
        self.header_name = bytearray()
        self.header_value = bytearray()
        self.headers: dict[bytes, bytes] = {}
        self.parser = MultipartParser(
            boundary,
            {
                "on_part_begin": self.part_begin,
                "on_header_field": self.field,
                "on_header_value": self.value,
                "on_header_end": self.header_end,
                "on_headers_finished": self.headers_finished,
                "on_part_data": self.data,
                "on_end": self.finished,
            },
        )

    def part_begin(self) -> None:
        self.parts += 1
        if self.parts != 1:
            raise _invalid()

    def _append_header(self, buffer: bytearray, data: bytes, start: int, end: int) -> None:
        self.header_bytes += end - start
        if self.header_bytes > MAX_PART_HEADERS:
            raise _invalid()
        buffer.extend(memoryview(data)[start:end])

    def field(self, data: bytes, start: int, end: int) -> None:
        self._append_header(self.header_name, data, start, end)

    def value(self, data: bytes, start: int, end: int) -> None:
        self._append_header(self.header_value, data, start, end)

    def header_end(self) -> None:
        name = bytes(self.header_name).lower()
        if name in self.headers:
            raise _invalid()
        self.headers[name] = bytes(self.header_value)
        self.header_name.clear()
        self.header_value.clear()

    def headers_finished(self) -> None:
        disposition, params = parse_options_header(self.headers.get(b"content-disposition", b""))
        if (
            disposition != b"form-data"
            or params.get(b"name") != b"file"
            or b"filename" not in params
        ):
            raise _invalid()
        name = params[b"filename"].decode("utf-8", errors="replace")
        name = name.replace("\\", "/").rsplit("/", 1)[-1]
        self.filename = (
            "".join(char if char.isprintable() else "�" for char in name)[:255] or "抓包"
        )

    def data(self, data: bytes, start: int, end: int) -> None:
        self.size += end - start
        if self.size > MAX_UPLOAD_BYTES:
            raise _over_limit()
        chunk = memoryview(data)[start:end]
        self.output.write(chunk)
        self.digest.update(chunk)

    def finished(self) -> None:
        self.done = True


async def receive_capture(request: Request, destination: Path) -> tuple[str, int, str]:
    content_type, options = parse_options_header(request.headers.get("content-type", ""))
    boundary = options.get(b"boundary", b"")
    if content_type != b"multipart/form-data" or not 1 <= len(boundary) <= 70:
        raise _invalid()
    limit = MAX_UPLOAD_BYTES + MAX_MULTIPART_OVERHEAD
    if length := request.headers.get("content-length"):
        if not length.isascii() or not length.isdecimal() or len(length) > 16:
            raise _invalid()
        if int(length) > limit:
            raise _over_limit()
    consumed = 0
    try:
        with destination.open("xb") as output:
            stream = MultipartCapture(output, boundary)
            async for chunk in request.stream():
                consumed += len(chunk)
                if consumed > limit:
                    raise _over_limit()
                if chunk:
                    await run_in_threadpool(stream.parser.write, chunk)
            stream.parser.finalize()
            if not stream.done or stream.parts != 1:
                raise _invalid()
            if not stream.size:
                raise ServiceError(415, "EMPTY_CAPTURE", "选择的抓包文件为空。")
            return stream.filename, stream.size, stream.digest.hexdigest()
    except (MultipartParseError, ClientDisconnect) as error:
        raise _invalid() from error
    except OSError as error:
        raise ServiceError(
            503, "WORKSPACE_UNAVAILABLE", "本机临时工作区无法保存抓包。", retryable=True
        ) from error
