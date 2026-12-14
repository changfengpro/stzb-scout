import asyncio
import base64
import struct
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, patch

from scout.gateway import Gateway
from scout.runtime import Runtime
from scout.websocket import MAX_FRAME, Reader, Writer, accept
from .support import temporary
from .test_gateway import client_frame, server_frame


def masked(data, opcode=2, final=True):
    size = len(data)
    header = bytes([(128 if final else 0) | opcode, 128 | size]) if size < 126 else (
        bytes([(128 if final else 0) | opcode, 254]) + struct.pack('!H', size) if size < 65536 else
        bytes([(128 if final else 0) | opcode, 255]) + struct.pack('!Q', size))
    key = b'abcd'
    return header + key + bytes(value ^ key[index & 3] for index, value in enumerate(data))


async def receive(reader):
    first, size = await reader.readexactly(2)
    if size == 126:
        size = struct.unpack('!H', await reader.readexactly(2))[0]
    elif size == 127:
        size = struct.unpack('!Q', await reader.readexactly(8))[0]
    return first & 15, await reader.readexactly(size)


async def upgrade(port, path='/scout/gateway'):
    reader, writer = await asyncio.open_connection('127.0.0.1', port)
    key = base64.b64encode(b'0123456789abcdef').decode()
    writer.write((f'GET {path} HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\n'
                  f'Connection: keep-alive, Upgrade\r\nSec-WebSocket-Version: 13\r\n'
                  f'Sec-WebSocket-Key: {key}\r\n\r\n').encode())
    await writer.drain()
    return reader, writer


class WebSocketTests(unittest.IsolatedAsyncioTestCase):
    async def test_binary_fragmentation_ping_coalescing_and_length_boundaries(self):
        for size in (0, 125, 126, 65535, 65536):
            with self.subTest(size=size):
                source = asyncio.StreamReader()
                output = unittest.mock.Mock()
                output.drain = AsyncMock()
                writer = Writer(output)
                reader = Reader(source, writer)
                payload = b'q' * size
                source.feed_data(masked(payload[:size // 2], final=False) + masked(b'ping', 9)
                                 + masked(payload[size // 2:], opcode=0) + masked(b'next'))
                self.assertEqual(await reader.readexactly(size + 4), payload + b'next')
                self.assertEqual(output.write.call_args_list[0].args[0], b'\x8a\x04')
                self.assertEqual(output.write.call_args_list[1].args[0], b'ping')
                writer.write(payload)
                response = asyncio.StreamReader()
                response.feed_data(b''.join(call.args[0] for call in output.write.call_args_list[2:]))
                self.assertEqual(await receive(response), (2, payload))

    async def test_rejects_invalid_frames_and_oversized_messages(self):
        frames = [b'\x82\x00', masked(b'text', 1), masked(b'x', 0),
                  masked(b'', final=False) + masked(b'new'), masked(b'x', 8),
                  b'\x82\xff' + struct.pack('!Q', MAX_FRAME + 1),
                  masked(b'x' * (MAX_FRAME // 2 + 1), final=False)
                  + masked(b'y' * (MAX_FRAME // 2 + 1), 0)]
        for frame in frames:
            source = asyncio.StreamReader()
            source.feed_data(frame)
            source.feed_eof()
            reader = Reader(source, Writer(unittest.mock.Mock()))
            with self.assertRaises(ValueError):
                while await reader.read():
                    pass

    async def test_real_upgrade_trojan_forwarding_and_revocation(self):
        with temporary() as root:
            runtime = Runtime(Path(root), gateway_host='example.com', gateway_port=8443,
                              gateway_tls=True, networks=['45.253.138.34/32'])
            runtime.websocket_path = '/scout/gateway'
            account, _ = runtime.store.create_account('WS验收')
            gateway = Gateway(runtime, runtime.networks)
            runtime.gateway = gateway
            gateway.resolve = AsyncMock(return_value='45.253.138.34')
            client = client_frame([778, 727])
            response = server_frame(5026, {'unchanged': '原样返回'})
            received = asyncio.Future()
            upstream_done = asyncio.Event()

            async def upstream(reader, writer):
                try:
                    received.set_result(await reader.readexactly(len(client)))
                    writer.write(response)
                    await writer.drain()
                    await reader.read()
                finally:
                    writer.close()
                    await writer.wait_closed()
                    upstream_done.set()

            target = await asyncio.start_server(upstream, '127.0.0.1', 0)
            target_port = target.sockets[0].getsockname()[1]
            server = await asyncio.start_server(lambda r, w: accept(r, w, gateway, runtime.websocket_path), '127.0.0.1', 0)
            port = server.sockets[0].getsockname()[1]
            original = asyncio.open_connection

            async def route(host, port, **kwargs):
                return await original('127.0.0.1', target_port, **kwargs) if port == 8001 else await original(host, port, **kwargs)

            writer = None
            try:
                with patch('scout.gateway.asyncio.open_connection', side_effect=route):
                    reader, writer = await upgrade(port)
                    self.assertIn(b'101 Switching Protocols', await reader.readuntil(b'\r\n\r\n'))
                    auth = runtime.store.account(account)['proxy_hash'].encode() + b'\r\n\x01\x01'
                    auth += bytes([45, 253, 138, 34]) + struct.pack('!H', 8001) + b'\r\n'
                    writer.write(masked(auth[:20], final=False) + masked(b'alive', 9)
                                 + masked(auth[20:] + client[:30], 0) + masked(client[30:]))
                    await writer.drain()
                    self.assertEqual(await receive(reader), (10, b'alive'))
                    self.assertEqual(await asyncio.wait_for(receive(reader), 3), (2, response))
                    self.assertEqual(await received, client)
                    self.assertTrue(runtime.status(account)['connected'])
                    runtime.delete_account(account)
                    self.assertEqual(await asyncio.wait_for(reader.read(), 3), b'')
                    writer.close()
                    await writer.wait_closed()
                    await asyncio.wait_for(upstream_done.wait(), 3)
                    reader, writer = await upgrade(port)
                    await reader.readuntil(b'\r\n\r\n')
                    writer.write(masked(auth + client))
                    await writer.drain()
                    self.assertEqual(await asyncio.wait_for(reader.read(), 3), b'')
            finally:
                if writer:
                    writer.close()
                    await writer.wait_closed()
                server.close()
                target.close()
                await server.wait_closed()
                await target.wait_closed()
                runtime.shutdown()

    async def test_upgrade_path_and_pending_limit(self):
        gateway = Gateway(None, ['45.253.138.34/32'])
        server = await asyncio.start_server(lambda r, w: accept(r, w, gateway, '/scout/gateway'), '127.0.0.1', 0)
        try:
            reader, writer = await upgrade(server.sockets[0].getsockname()[1], '/wrong')
            self.assertEqual(await asyncio.wait_for(reader.read(), 2), b'')
            self.assertEqual(gateway.pending, 0)
            writer.close()
            await writer.wait_closed()
            gateway.pending = gateway.max_connections
            reader, writer = await asyncio.open_connection('127.0.0.1', server.sockets[0].getsockname()[1])
            self.assertEqual(await asyncio.wait_for(reader.read(), 2), b'')
            writer.close()
            await writer.wait_closed()
        finally:
            server.close()
            await server.wait_closed()
