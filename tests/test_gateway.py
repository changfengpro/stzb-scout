import asyncio
import json
from pathlib import Path
import ssl
import struct
import subprocess
import unittest
from unittest.mock import AsyncMock, patch

from scout.gateway import Gateway, destination, game_header
from scout.runtime import Runtime
from .support import temporary


def client_frame(payload):
    body = json.dumps(payload, separators=(',', ':')).encode()
    header = bytearray(57)
    header[:4] = (53 + len(body)).to_bytes(4, 'big')
    header[12:44] = b'a' * 32
    header[44:48] = (21).to_bytes(4, 'big')
    header[56] = 2
    return bytes(header) + body


def server_frame(protocol, payload):
    body = json.dumps(payload, ensure_ascii=False).encode()
    header = bytearray(13)
    header[:4] = (9 + len(body)).to_bytes(4, 'big')
    header[4:8] = protocol.to_bytes(4, 'big')
    header[12] = 2
    return bytes(header) + body


class GatewayTests(unittest.IsolatedAsyncioTestCase):
    async def test_rejects_private_wrong_port_and_outside_allowlist(self):
        gateway = Gateway(None, ['45.253.138.34/32'])
        for host, port in [('127.0.0.1', 8001), ('45.253.138.34', 443), ('8.8.8.8', 8001)]:
            with self.subTest(host=host, port=port), self.assertRaises(ValueError):
                await gateway.resolve(host, port)
        with self.assertRaises(ValueError):
            Gateway(None, ['0.0.0.0/0'])
        with self.assertRaises(ValueError):
            await Gateway(None, []).resolve('45.253.138.34', 8001)
        self.assertTrue(game_header(client_frame([778, 727])[:57]))
        self.assertFalse(game_header(b'x' * 57))

    async def test_destination_ipv4_ipv6_domain_and_no_udp(self):
        for packed, host in [(b'\x01\x08\x08\x08\x08', '8.8.8.8'),
                             (b'\x03\x0cgame.example', 'game.example'),
                             (b'\x04' + bytes.fromhex('26064700470000000000000000001111'), '2606:4700:4700::1111')]:
            reader = asyncio.StreamReader()
            reader.feed_data(packed + struct.pack('!H', 8001) + b'\r\n')
            self.assertEqual(await destination(reader), (host, 8001))
        reader = asyncio.StreamReader()
        reader.feed_data(b'\x02')
        with self.assertRaises(ValueError):
            await destination(reader)

    async def test_real_tls_trojan_forwarding_inference_and_revocation(self):
        with temporary() as root:
            root = Path(root)
            key, cert = root / 'key.pem', root / 'cert.pem'
            config = root / 'openssl.cnf'
            config.write_text('[req]\ndistinguished_name=dn\n[dn]\n', encoding='ascii')
            subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                            '-keyout', str(key), '-out', str(cert), '-subj', '/CN=localhost',
                            '-config', str(config), '-addext', 'subjectAltName=DNS:localhost'], check=True, capture_output=True)
            runtime = Runtime(root / 'data')
            account, _ = runtime.store.create_account('TLS验收')
            password_hash = runtime.store.account(account)['proxy_hash'].encode()
            client_bytes = client_frame([778, 727])
            received = asyncio.Future()
            scene = [None] * 34
            army = [0] * 33
            army[:6] = [6, 22, 7780727, 7780727, 100, 200]
            army[16] = '2,12;2,22;1,11;'
            scene[1] = {'22': ['敌方', 0, 2]}
            scene[6] = {'91': army}
            response_bytes = server_frame(5026, scene)

            async def upstream(reader, writer):
                try:
                    request = await reader.readexactly(len(client_bytes))
                    received.set_result(request)
                    writer.write(response_bytes)
                    await writer.drain()
                    await reader.read()
                finally:
                    writer.close()
                    await writer.wait_closed()

            upstream_server = await asyncio.start_server(upstream, '127.0.0.1', 0)
            upstream_port = upstream_server.sockets[0].getsockname()[1]
            gateway = Gateway(runtime, ['45.253.138.34/32'])
            runtime.gateway = gateway
            gateway.resolve = AsyncMock(return_value='45.253.138.34')
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(cert, key)
            listener = await asyncio.start_server(gateway.handle, '127.0.0.1', 0, ssl=context)
            port = listener.sockets[0].getsockname()[1]
            trusted = ssl.create_default_context(cafile=str(cert))
            original = asyncio.open_connection

            async def route_for_test(host, target_port, **kwargs):
                if host == '45.253.138.34' and target_port == 8001:
                    return await original('127.0.0.1', upstream_port, **kwargs)
                return await original(host, target_port, **kwargs)

            try:
                with patch('scout.gateway.asyncio.open_connection', side_effect=route_for_test):
                    reader, writer = await original('127.0.0.1', port, ssl=trusted, server_hostname='localhost')
                    auth = password_hash + b'\r\n\x01\x01' + bytes([45,253,138,34]) + struct.pack('!H', 8001) + b'\r\n'
                    # Fragment the authenticated header and game frame across TLS writes.
                    writer.write(auth[:20])
                    await writer.drain()
                    writer.write(auth[20:] + client_bytes[:30])
                    await writer.drain()
                    writer.write(client_bytes[30:])
                    await writer.drain()
                    self.assertEqual(await asyncio.wait_for(reader.readexactly(len(response_bytes)), 3), response_bytes)
                    self.assertEqual(await received, client_bytes)
                    async with asyncio.timeout(3):
                        while not runtime.status(account)['viewed_tile']['marches']:
                            await asyncio.sleep(.01)
                    result = runtime.status(account)
                    self.assertEqual(result['viewed_tile']['coordinate'], 7780727)
                    self.assertEqual(result['viewed_tile']['marches'][0]['troop_types'], [2,2,1])
                    self.assertTrue(result['connected'])
                    runtime.rotate(account)
                    self.assertEqual(await asyncio.wait_for(reader.read(), 3), b'')
                    writer.close()
                    await writer.wait_closed()
                    async with asyncio.timeout(3):
                        while runtime.status(account)['connected']:
                            await asyncio.sleep(.01)
                    self.assertIsNone(runtime.status(account)['viewed_tile'])
                    bad_reader, bad_writer = await original('127.0.0.1', port, ssl=trusted, server_hostname='localhost')
                    bad_writer.write(auth + client_bytes)
                    await bad_writer.drain()
                    self.assertEqual(await asyncio.wait_for(bad_reader.read(), 3), b'')
                    bad_writer.close()
                    await bad_writer.wait_closed()
            finally:
                listener.close()
                upstream_server.close()
                await listener.wait_closed()
                await upstream_server.wait_closed()
                runtime.shutdown()


if __name__ == '__main__':
    unittest.main()
