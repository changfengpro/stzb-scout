"""Real Bark/ntfy delivery. No redirects and no arbitrary callback hosts."""
import hashlib
import http.client
import ipaddress
import json
import socket
import ssl
import threading
import time
import urllib.parse
from email.header import Header

DELIVERY_TIMEOUT = 8
_RESOLVERS = threading.BoundedSemaphore(4)


def _resolve(host, deadline):
    if not _RESOLVERS.acquire(blocking=False):
        raise ValueError('推送域名解析繁忙，请稍后重试')
    ready, result = threading.Event(), []

    def lookup():
        try:
            result.append(socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM))
        except OSError:
            result.append(None)
        finally:
            _RESOLVERS.release()
            ready.set()

    threading.Thread(target=lookup, name='push-dns', daemon=True).start()
    if not ready.wait(max(0, deadline - time.monotonic())) or not result[0]:
        raise ValueError('推送域名解析失败或超时')
    return result[0]


class _DeadlineResponse(http.client.HTTPResponse):
    def begin(self):
        super().begin()
        # Keep the transport on our one-shot connection until explicit close so
        # the deadline can abort reads even for Connection: close responses.
        self.will_close = False


class _PinnedHTTPS(http.client.HTTPSConnection):
    """Use checked numeric destination with the original TLS hostname."""
    def __init__(self, host, address):
        self.response_class = _DeadlineResponse
        super().__init__(host, timeout=8, context=ssl.create_default_context())
        self.address = address

    def connect(self):
        sock = socket.create_connection((self.address, self.port), self.timeout)
        try:
            self.sock = self._context.wrap_socket(sock, server_hostname=self.host, do_handshake_on_connect=False)
            self.sock.do_handshake()
        except BaseException:
            sock.close()
            raise

    def abort(self):
        sock = self.sock
        if sock:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        self.close()


def validate_endpoint(provider, endpoint, trusted_hosts=()):
    if provider == 'none':
        return ''
    if provider not in ('bark', 'ntfy') or not isinstance(endpoint, str) or len(endpoint) > 2048:
        raise ValueError('请选择 Bark 或 ntfy 并填写 HTTPS 地址')
    try:
        u = urllib.parse.urlsplit(endpoint.strip())
        port = u.port
    except ValueError:
        raise ValueError('推送地址格式无效') from None
    allowed = {'api.day.app'} if provider == 'bark' else {'ntfy.sh'}
    allowed.update(trusted_hosts)
    if (u.scheme != 'https' or u.hostname not in allowed or port not in (None, 443)
            or u.username or u.password or u.query or u.fragment or not u.path.strip('/')
            or any(c in endpoint for c in '\r\n\t')):
        raise ValueError('请使用受信任的 HTTPS 推送地址；自建域名需由管理员加入白名单')
    return urllib.parse.urlunsplit(('https', u.netloc, u.path.rstrip('/'), '', ''))


def send_notification(provider, endpoint, title, body, click_url, trusted_hosts=()):
    endpoint = validate_endpoint(provider, endpoint, trusted_hosts)
    deadline = time.monotonic() + DELIVERY_TIMEOUT
    host = urllib.parse.urlsplit(endpoint).hostname
    # An allowlisted host must still never resolve into an internal network.
    addresses = _resolve(host, deadline)
    if not addresses or any(not ipaddress.ip_address(r[4][0]).is_global for r in addresses):
        raise ValueError('推送域名未解析到公网地址')
    if provider == 'bark':
        data = json.dumps(dict(title=title, body=body, url=click_url, group='率土斥候'), ensure_ascii=False).encode()
        headers = {'Content-Type': 'application/json; charset=utf-8'}
    else:
        data = body.encode()
        headers = {'Content-Type': 'text/plain; charset=utf-8', 'Title': Header(title, 'utf-8').encode(),
                   'Click': click_url, 'Priority': 'default'}
    connection = _PinnedHTTPS(host, addresses[0][4][0])
    connection.timeout = max(.001, deadline - time.monotonic())
    timer = threading.Timer(max(0, deadline - time.monotonic()), connection.abort)
    timer.daemon = True
    timer.start()
    try:
        connection.request('POST', urllib.parse.urlsplit(endpoint).path, body=data, headers=headers)
        response = connection.getresponse()
        # http.client never follows redirects; credentials never reach a new host.
        if not 200 <= response.status < 300:
            raise ValueError('推送服务未接受通知')
        payload = response.read(65537)
        if len(payload) > 65536:
            raise ValueError('推送服务响应过大')
        if provider == 'bark':
            result = json.loads(payload)
            if not isinstance(result, dict) or result.get('code') != 200:
                raise ValueError('Bark 未接受通知，请检查设备密钥')
    finally:
        timer.cancel()
        connection.close()


def coordinate(value):
    return f'{value // 10000}, {value % 10000}'


def describe(march):
    names = {1: '弓', 2: '步', 3: '骑', None: '?'}
    signature = '/'.join(names.get(t, '?') for t in march.get('troop_types', [None]*3))
    history = march.get('history') or {}
    candidates = history.get('candidates', [])
    if candidates:
        lineup = '/'.join(candidates[0]['heroes'])
        detail = f'推测 {lineup}' + (f'（共{history["total_candidates"]}套）' if history.get('total_candidates', 0) > 1 else '')
    else:
        detail = '暂无匹配历史'
    state = '驻守' if march['state'] == 6 else '行军'
    return f'{march.get("player_name") or "未知玩家"} · {state} · {signature} · {detail}'


class Notifier:
    def __init__(self, store, public_url, trusted_hosts=(), sender=send_notification):
        self.store, self.public_url = store, public_url
        self.trusted_hosts, self.sender = trusted_hosts, sender
        self.seen = {}
        self.next_send = {}

    def deliver(self, account_id, title, body):
        account = self.store.account(account_id)
        if not account or account['provider'] == 'none' or not account['notify_enabled']:
            raise ValueError('请先配置并启用手机通知')
        try:
            self.sender(account['provider'], account['endpoint'], title, body, self.public_url, self.trusted_hosts)
        except (OSError, ValueError, http.client.HTTPException):
            self.store.sent(account_id, '推送失败，请检查网络、地址及通知服务状态')
            raise ValueError('推送失败，请检查网络、地址及通知服务状态') from None
        self.store.sent(account_id)

    def update(self, account_id, status):
        account = self.store.account(account_id)
        if not account or not account['notify_enabled'] or account['provider'] == 'none':
            return
        tile = status.get('viewed_tile')
        groups = []
        # Incoming changes take priority over the selected tile during throttling.
        if status.get('incoming'):
            groups.append(('incoming', status['incoming'], '来袭提醒'))
        if tile:
            groups.append((f'tile:{tile["coordinate"]}', tile['marches'], f'地块 {coordinate(tile["coordinate"])}'))
        if not status.get('incoming'):
            self.seen.pop((account_id, 'incoming'), None)
        for key, marches, title in groups:
            evidence = [{k: m.get(k) for k in ('army_id', 'state', 'player_name', 'troop_types', 'origin', 'target', 'arrives_at', 'history')}
                        for m in sorted(marches, key=lambda x: x['army_id'])]
            fingerprint = hashlib.sha256(json.dumps(evidence, sort_keys=True, ensure_ascii=False).encode()).digest()
            cache_key = (account_id, key)
            old = self.seen.get(cache_key)
            if old and old[0] == fingerprint and time.monotonic() - old[1] < 7200:
                continue
            if time.monotonic() < self.next_send.get(account_id, 0):
                continue
            body = '\n'.join(describe(m) for m in marches[:8]) or '当前未观察到关联队伍。'
            if len(marches) > 8:
                body += f'\n另有 {len(marches)-8} 支，请打开战情页。'
            try:
                self.deliver(account_id, f'{title} · {len(marches)} 队', body)
            except ValueError:
                self.next_send[account_id] = time.monotonic() + 30
                continue
            self.seen[cache_key] = (fingerprint, time.monotonic())
            self.next_send[account_id] = time.monotonic() + 2
        # Bound long-lived tile fingerprints across accounts.
        for key in list(self.seen)[:max(0, len(self.seen) - 4096)]:
            self.seen.pop(key, None)
        for key in list(self.next_send)[:max(0, len(self.next_send) - 4096)]:
            self.next_send.pop(key, None)
