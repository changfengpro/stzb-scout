"""Bounded, passive decoding of the game's two TCP frame layouts.

Only decoded evidence is returned; callers always forward the original bytes.
"""
from __future__ import annotations

import json
import re
import struct
import zlib
from typing import Any

MAX_FRAME = 8 * 1024 * 1024
MAX_PAYLOAD = 8 * 1024 * 1024
MAX_DEPTH = 64
MAX_NODES = 200_000
_KEYS = re.compile(r'"(?:\\.|[^"\\])*"|([{,])(\s*)(-?\d+)\s*:')


def _reject_constant(value: str) -> None:
    raise ValueError("Non-finite JSON number")


def _json_payload(raw: bytes) -> Any:
    for encoding in ("utf-8", "gbk"):
        try:
            text = raw.decode(encoding).strip("\x00\r\n\t ")
        except UnicodeDecodeError:
            continue
        depth = nodes = 0
        quoted = escaped = False
        for char in text:
            if quoted:
                if escaped:
                    escaped = False
                elif char == "\\":
                    escaped = True
                elif char == '"':
                    quoted = False
            elif char == '"':
                quoted = True
            elif char in "[{":
                depth += 1
                nodes += 1
                if depth > MAX_DEPTH:
                    raise ValueError("JSON depth limit")
            elif char in "]}":
                depth -= 1
            elif char == ",":
                nodes += 1
            if nodes > MAX_NODES:
                raise ValueError("JSON node limit")
        normalized = _KEYS.sub(
            lambda m: f'{m[1]}{m[2]}"{m[3]}":' if m[1] else m[0], text
        )
        try:
            return json.loads(normalized, parse_constant=_reject_constant)
        except (ValueError, RecursionError):
            continue
    raise ValueError("Invalid JSON payload")


def _decode(raw: bytes) -> Any:
    # Both compressed and plain payloads occur with/without a length prefix.
    candidates = [raw]
    if len(raw) > 4 and struct.unpack_from(">I", raw)[0] <= MAX_PAYLOAD:
        candidates.append(raw[4:])
    for candidate in candidates:
        try:
            if len(candidate) >= 2 and candidate[0] & 15 == 8 and (
                candidate[0] * 256 + candidate[1]
            ) % 31 == 0:
                decoder = zlib.decompressobj()
                plain = decoder.decompress(candidate, MAX_PAYLOAD + 1)
                if len(plain) > MAX_PAYLOAD or not decoder.eof or decoder.unused_data:
                    continue
            else:
                plain = candidate
            if len(plain) <= MAX_PAYLOAD:
                return _json_payload(plain)
        except (ValueError, zlib.error, OverflowError):
            continue
    raise ValueError("Undecodable payload")


class FrameStream:
    def __init__(self, direction: str):
        if direction not in ("client", "server"):
            raise ValueError("direction must be client or server")
        self.direction = direction
        self._buffer = bytearray()

    def feed(self, data: bytes) -> list[tuple[int, Any]]:
        result: list[tuple[int, Any]] = []
        # Bound retained data even if a caller feeds a very large coalesced read.
        view = memoryview(data)
        for offset in range(0, len(view), MAX_FRAME):
            self._buffer.extend(view[offset:offset + MAX_FRAME])
            result.extend(self._drain())
        return result

    def _drain(self) -> list[tuple[int, Any]]:
        frames = []
        header = 57 if self.direction == "client" else 13
        pos = 0
        buf = self._buffer
        while len(buf) - pos >= header:
            total = struct.unpack_from(">I", buf, pos)[0] + 4
            proto_offset = 44 if self.direction == "client" else 4
            encoding_offset = 56 if self.direction == "client" else 12
            protocol = struct.unpack_from(">I", buf, pos + proto_offset)[0]
            encoding = buf[pos + encoding_offset]
            valid = header < total <= MAX_FRAME and 0 < protocol <= 1_000_000 and encoding in (2, 3, 5)
            if valid and self.direction == "client":
                valid = all(48 <= b <= 57 or 65 <= b <= 90 or 97 <= b <= 122
                            for b in buf[pos + 12:pos + 44])
            if not valid:
                pos += 1
                continue
            keys = ([buf[pos + 55]] if self.direction == "client"
                    else list(dict.fromkeys((0x98, protocol % 256)))) if encoding == 5 else [None]
            if len(buf) - pos < total:
                # Reject obvious false headers without waiting for their claimed
                # multi-megabyte body. Never discard a genuinely partial prefix.
                prefix = bytes(buf[pos + header:pos + min(total, header + 16)])
                plausible = not prefix
                for key in keys:
                    plain = bytes(b ^ key for b in prefix) if key is not None else prefix
                    if len(plain) < 5 and plain[:1] == b"\x00":
                        plausible = True
                        break
                    if len(plain) >= 4 and struct.unpack_from(">I", plain)[0] <= MAX_PAYLOAD:
                        plain = plain[4:]
                    plain = plain.lstrip(b"\x00\r\n\t ")
                    if not plain or plain[0] in b'[{"-0123456789ntf' or (
                        len(plain) < 2 and plain[0] & 15 == 8 and plain[0] >> 4 <= 7
                    ) or (len(plain) >= 2 and plain[0] & 15 == 8
                          and (plain[0] * 256 + plain[1]) % 31 == 0):
                        plausible = True
                        break
                if not plausible:
                    pos += 1
                    continue
                break
            raw = bytes(buf[pos + header:pos + total])
            for key in keys:
                try:
                    payload = _decode(bytes(b ^ key for b in raw) if key is not None else raw)
                except (ValueError, RecursionError):
                    continue
                frames.append((protocol, payload))
                break
            pos += total
        if pos:
            del buf[:pos]
        return frames
