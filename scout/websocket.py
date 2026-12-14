"""Bounded RFC6455 binary stream adapter for Trojan behind the existing HTTPS proxy."""
import asyncio
import base64
import hashlib
import struct

MAX_FRAME = 4 * 1024 * 1024


class Writer:
    def __init__(self, writer):
        self.writer = writer

    def frame(self, opcode, data):
        size = len(data)
        header = bytes([0x80 | opcode, size]) if size < 126 else (
            bytes([0x80 | opcode, 126]) + struct.pack('!H', size) if size < 65536 else
            bytes([0x80 | opcode, 127]) + struct.pack('!Q', size))
        self.writer.write(header)
        self.writer.write(data)

    def write(self, data):
        self.frame(2, data)

    async def drain(self):
        await self.writer.drain()

    def close(self):
        self.writer.close()

    async def wait_closed(self):
        await self.writer.wait_closed()


class Reader:
    def __init__(self, reader, writer):
        self.reader, self.writer = reader, writer
        self.buffer = bytearray()
        self.fragment_size = None
        self.closed = False

    async def _next(self):
        while not self.closed:
            first, second = await self.reader.readexactly(2)
            final, opcode = bool(first & 0x80), first & 15
            if first & 0x70 or not second & 0x80:
                raise ValueError('WebSocket reserved bits or unmasked client frame')
            length = second & 127
            if length == 126:
                length = struct.unpack('!H', await self.reader.readexactly(2))[0]
                if length < 126:
                    raise ValueError('noncanonical WebSocket length')
            elif length == 127:
                length = struct.unpack('!Q', await self.reader.readexactly(8))[0]
                if length < 65536:
                    raise ValueError('noncanonical WebSocket length')
            if length > MAX_FRAME or (opcode >= 8 and (not final or length > 125)):
                raise ValueError('WebSocket frame limit')
            if opcode not in (0, 2, 8, 9, 10):
                raise ValueError('only binary WebSocket data is supported')
            mask = await self.reader.readexactly(4)
            data = bytearray(await self.reader.readexactly(length))
            for i in range(length):
                data[i] ^= mask[i & 3]
            if opcode == 8:
                if length == 1:
                    raise ValueError('invalid close frame')
                self.closed = True
                return b''
            if opcode == 9:
                self.writer.frame(10, data)
                await self.writer.drain()
                continue
            if opcode == 10:
                continue
            if opcode == 2:
                if self.fragment_size is not None:
                    raise ValueError('new message within fragmented message')
                self.fragment_size = 0
            elif self.fragment_size is None:
                raise ValueError('unexpected continuation')
            self.fragment_size += length
            if self.fragment_size > MAX_FRAME:
                raise ValueError('WebSocket message limit')
            if final:
                self.fragment_size = None
            if data:
                return data
        return b''

    async def read(self, size=65536):
        if not self.buffer:
            self.buffer.extend(await self._next())
        count = min(size, len(self.buffer))
        result = bytes(self.buffer[:count])
        del self.buffer[:count]
        return result

    async def readexactly(self, size):
        while len(self.buffer) < size:
            data = await self._next()
            if not data:
                partial = bytes(self.buffer)
                self.buffer.clear()
                raise asyncio.IncompleteReadError(partial, size)
            self.buffer.extend(data)
        result = bytes(self.buffer[:size])
        del self.buffer[:size]
        return result


async def accept(reader, writer, gateway, path):
    # Bound unauthenticated upgrade clients separately from active Trojan sessions.
    if gateway.pending >= gateway.max_connections:
        writer.close()
        return
    gateway.pending += 1
    upgraded = False
    try:
        async with asyncio.timeout(10):
            header = await reader.readuntil(b'\r\n\r\n')
            if len(header) > 8192:
                raise ValueError('WebSocket header too large')
            lines = header.decode('ascii').split('\r\n')
            if lines[0] != f'GET {path} HTTP/1.1':
                raise ValueError('WebSocket path mismatch')
            fields = {}
            for line in lines[1:]:
                if not line:
                    continue
                key, value = line.split(':', 1)
                key = key.lower().strip()
                if key in fields:
                    raise ValueError('duplicate WebSocket header')
                fields[key] = value.strip()
            if (fields.get('upgrade', '').lower() != 'websocket'
                    or 'upgrade' not in [token.strip() for token in fields.get('connection', '').lower().split(',')]
                    or fields.get('sec-websocket-version') != '13'
                    or fields.get('content-length', '0') != '0' or 'transfer-encoding' in fields):
                raise ValueError('invalid WebSocket upgrade')
            key = fields.get('sec-websocket-key', '')
            if len(base64.b64decode(key, validate=True)) != 16:
                raise ValueError('invalid WebSocket key')
            digest = base64.b64encode(hashlib.sha1((key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').encode()).digest())
            writer.write(b'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ' + digest + b'\r\n\r\n')
            await writer.drain()
            upgraded = True
    except (OSError, ValueError, UnicodeError, asyncio.IncompleteReadError, asyncio.LimitOverrunError, TimeoutError):
        writer.close()
    finally:
        gateway.pending -= 1
    if upgraded:
        adapter = Writer(writer)
        await gateway.handle(Reader(reader, adapter), adapter)
