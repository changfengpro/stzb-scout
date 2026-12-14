"""Authenticated TLS Trojan TCP adapter, restricted to configured public game hosts."""
import asyncio
import ipaddress
import socket
import struct
import uuid


async def destination(reader):
    kind = (await reader.readexactly(1))[0]
    if kind == 1:
        host = socket.inet_ntop(socket.AF_INET, await reader.readexactly(4))
    elif kind == 4:
        host = socket.inet_ntop(socket.AF_INET6, await reader.readexactly(16))
    elif kind == 3:
        size = (await reader.readexactly(1))[0]
        if not size:
            raise ValueError('empty host')
        host = (await reader.readexactly(size)).decode('ascii')
    else:
        raise ValueError('unsupported address')
    port = struct.unpack('!H', await reader.readexactly(2))[0]
    if await reader.readexactly(2) != b'\r\n':
        raise ValueError('invalid address terminator')
    return host, port


def game_header(header):
    if len(header) != 57:
        return False
    length = int.from_bytes(header[:4], 'big') + 4
    protocol = int.from_bytes(header[44:48], 'big')
    return (57 <= length <= 4 * 1024 * 1024 and 0 < protocol <= 1_000_000
            and all(48 <= b <= 57 or 65 <= b <= 90 or 97 <= b <= 122 for b in header[12:44])
            and header[56] in (2, 3, 5))


class Gateway:
    def __init__(self, runtime, networks, max_connections=128):
        self.runtime = runtime
        self.networks = tuple(ipaddress.ip_network(n.strip()) for n in networks if n.strip())
        if any(not n.network_address.is_global or not n.broadcast_address.is_global for n in self.networks):
            raise ValueError('游戏网络白名单必须仅包含公网网段')
        self.max_connections = max_connections
        self.pending = 0
        self.active = {}
        self.loop = None

    async def resolve(self, host, port):
        if port != 8001 or not self.networks:
            raise ValueError('destination forbidden')
        rows = await asyncio.wait_for(asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM), 5)
        addresses = list(dict.fromkeys(r[4][0] for r in rows))
        if not addresses:
            raise ValueError('no destination')
        for address in addresses:
            ip = ipaddress.ip_address(address)
            if not ip.is_global or not any(ip in network for network in self.networks):
                raise ValueError('destination forbidden')
        # Connect the validated numeric address, never resolve again at connect time.
        return addresses[0]

    async def handle(self, reader, writer):
        self.loop = asyncio.get_running_loop()
        account_id, connection_id, remote_writer = None, None, None
        if self.pending >= self.max_connections:
            writer.close()
            return
        self.pending += 1
        try:
            async with asyncio.timeout(12):
                auth = await reader.readexactly(58)
                if auth[56:] != b'\r\n':
                    raise ValueError('authentication failed')
                password_hash = auth[:56].decode('ascii')
                if any(c not in '0123456789abcdef' for c in password_hash):
                    raise ValueError('authentication failed')
                account_id = self.runtime.store.proxy_account(password_hash)
                if not account_id or len(self.active.get(account_id, ())) >= 8:
                    raise ValueError('authentication failed')
                if await reader.readexactly(1) != b'\x01':
                    raise ValueError('only TCP supported')
                host, port = await destination(reader)
                address = await self.resolve(host, port)
                prefix = await reader.readexactly(57)
                if not game_header(prefix):
                    raise ValueError('not game traffic')
                # Recheck revocation after handshake IO.
                if self.runtime.store.proxy_account(password_hash) != account_id:
                    raise ValueError('authentication revoked')
                remote_reader, remote_writer = await asyncio.open_connection(address, port)
                if (self.runtime.store.proxy_account(password_hash) != account_id
                        or len(self.active.get(account_id, ())) >= 8):
                    raise ValueError('authentication revoked or connection limit')
            connection_id = uuid.uuid4().hex
            self.active.setdefault(account_id, set()).add(writer)
            self.runtime.open(account_id, connection_id)
            self.runtime.observe(account_id, connection_id, 'client', prefix)
            remote_writer.write(prefix)
            await remote_writer.drain()

            async def pump(source, target, direction):
                while data := await asyncio.wait_for(source.read(65536), 180):
                    target.write(data)
                    await target.drain()
                    self.runtime.observe(account_id, connection_id, direction, data)

            async def watch_revocation():
                while self.runtime.store.proxy_account(password_hash) == account_id:
                    await asyncio.sleep(2)


            tasks = [asyncio.create_task(pump(reader, remote_writer, 'client')),
                     asyncio.create_task(pump(remote_reader, writer, 'server')),
                     asyncio.create_task(watch_revocation())]
            try:
                await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            finally:
                for task in tasks:
                    task.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)
        except (OSError, ValueError, UnicodeError, asyncio.IncompleteReadError, TimeoutError):
            # Never log destination data, proxy credentials, or game payloads.
            pass
        finally:
            self.pending -= 1
            if account_id and connection_id:
                self.active.get(account_id, set()).discard(writer)
                if not self.active.get(account_id):
                    self.active.pop(account_id, None)
                self.runtime.close(account_id, connection_id)
            for stream in (writer, remote_writer):
                if stream:
                    stream.close()
            for stream in (writer, remote_writer):
                if stream:
                    try:
                        await asyncio.wait_for(stream.wait_closed(), 3)
                    except (OSError, TimeoutError):
                        pass

    def revoke(self, account_id):
        if self.loop:
            def close_all():
                for writer in tuple(self.active.get(account_id, ())):
                    writer.close()
            self.loop.call_soon_threadsafe(close_all)
