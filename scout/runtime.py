"""Process composition: bounded live game sessions, inference and delivery workers."""
import base64
import concurrent.futures
import json
import sqlite3
import threading
import time
import urllib.parse
from pathlib import Path

from .engine import Engine
from .history import History
from .notifications import Notifier
from .protocol import FrameStream
from .store import Store


class Runtime:
    def __init__(self, data_dir, public_url='http://127.0.0.1:8788/', gateway_host='', gateway_port=9443,
                 gateway_tls=False, networks=(), trusted_push_hosts=()):
        self.data_dir = Path(data_dir)
        self.public_url = public_url.rstrip('/') + '/'
        parsed = urllib.parse.urlsplit(self.public_url)
        if parsed.scheme not in ('http', 'https') or not parsed.netloc or parsed.query or parsed.fragment or parsed.username:
            raise ValueError('公开地址必须为无凭据的 HTTP(S) 地址')
        self.gateway_host, self.gateway_port, self.gateway_tls = gateway_host, gateway_port, gateway_tls
        self.websocket_path = ''
        self.trusted_proxies = ()
        self.networks, self.trusted_push_hosts = tuple(networks), tuple(trusted_push_hosts)
        self.store = Store(self.data_dir / 'accounts.db')
        self.history = History(self.data_dir / 'history.db')
        self.notifier = Notifier(self.store, self.public_url, self.trusted_push_hosts)
        self.lock = threading.RLock()
        self.engines, self.streams, self.last_seen, self.errors = {}, {}, {}, {}
        self.gateway = None
        self.admin_secret = ''
        self.stopped = threading.Event()
        self.thread = None

    def engine(self, account_id):
        with self.lock:
            if account_id not in self.engines:
                if not self.store.account(account_id):
                    raise ValueError('账号已删除或停用')
                # Cached engine state is evictable; persistent historical evidence is not.
                if len(self.engines) >= 128:
                    idle = next((key for key in self.engines if not any(k[0] == key for k in self.streams)), None)
                    if idle is None:
                        raise ValueError('当前游戏会话已达上限')
                    del self.engines[idle]
                    self.errors.pop(idle, None)
                    self.last_seen.pop(idle, None)
                self.engines[account_id] = Engine(self.history, account_id)
            return self.engines[account_id]

    def open(self, account_id, connection_id):
        with self.lock:
            self.engine(account_id).open(connection_id)
            self.streams[(account_id, connection_id)] = (FrameStream('client'), FrameStream('server'))
            self.last_seen[account_id] = int(time.time())

    def observe(self, account_id, connection_id, direction, data):
        with self.lock:
            streams = self.streams.get((account_id, connection_id))
            if not streams:
                return
            stream = streams[direction == 'server']
            try:
                for protocol, payload in stream.feed(data):
                    self.engine(account_id).observe(connection_id, protocol, payload)
            except (ValueError, OverflowError, sqlite3.Error):
                # Evidence failures must never break the underlying game forwarding.
                self.errors[account_id] = '部分协议数据无法解析或保存，未知队伍不会猜测。'
            self.last_seen[account_id] = int(time.time())

    def close(self, account_id, connection_id):
        with self.lock:
            if account_id in self.engines:
                self.engines[account_id].close(connection_id)
            self.streams.pop((account_id, connection_id), None)

    def status(self, account_id):
        with self.lock:
            result = self.engine(account_id).status()
            result['notification'] = self.store.notification(account_id)
            result['connection'] = {'active': sum(key[0] == account_id for key in self.streams),
                                    'last_seen': self.last_seen.get(account_id)}
            if self.errors.get(account_id):
                result.setdefault('warnings', []).append(self.errors[account_id])
            result['revision'] = int(time.time())
            # Detach caller-owned JSON from cached state before returning across threads.
            return json.loads(json.dumps(result, ensure_ascii=False))

    def connection(self, account_id):
        account = self.store.account(account_id)
        if account is None:
            raise ValueError('账号已停用')
        host = self.gateway_host
        configured = bool(host and self.gateway_tls and self.networks)
        if host and any(c not in 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-:' for c in host):
            raise ValueError('线路域名格式无效')
        authority = f'[{host}]' if ':' in host else host
        transport = ('type=ws&path=' + urllib.parse.quote(self.websocket_path, safe='') + '&host=' + urllib.parse.quote(host, safe='')) if self.websocket_path else 'type=tcp'
        url = (f'trojan://{urllib.parse.quote(account["proxy_password"], safe="")}@{authority}:{self.gateway_port}'
               f'?security=tls&sni={urllib.parse.quote(host, safe="")}&{transport}#{urllib.parse.quote("率土斥候", safe="")}') if configured else None
        subscription = urllib.parse.urljoin(self.public_url, 'api/subscription') + '?key=' + account['subscription'] if configured else None
        rules = '[General]\nbypass-system = true\n\n[Rule]\n' + ''.join(f'IP-CIDR{6 if ":" in network else ""},{network},PROXY,no-resolve\n' for network in self.networks) + 'FINAL,DIRECT\n' if configured else None
        return dict(host=host, port=self.gateway_port, tls=self.gateway_tls, server_name=host, configured=configured,
                    trojan_url=url, v2rayng_subscription=subscription, shadowrocket_rules=rules,
                    allowed_destinations=list(self.networks),
                    warning='配置和订阅地址等同于线路密钥，请勿分享。仅允许白名单游戏网络 TCP 8001；导入节点后还需按说明配置分流，勿开启全局代理。' if configured else '线路尚未配置公网域名、TLS 证书和游戏服务器白名单，不能连接手机。')

    def subscription(self, account_id):
        url = self.connection(account_id)['trojan_url']
        if not url:
            raise ValueError('线路尚未配置')
        return base64.b64encode((url + '\n').encode())

    def rotate(self, account_id):
        with self.lock:
            self.store.rotate(account_id)
            if self.gateway:
                self.gateway.revoke(account_id)
            for account, connection in list(self.streams):
                if account == account_id:
                    self.close(account, connection)
        return self.connection(account_id)

    def delete_account(self, account_id):
        with self.lock:
            self.history.delete_account(account_id)
            self.store.delete(account_id)
            if self.gateway:
                self.gateway.revoke(account_id)
            for account, connection in list(self.streams):
                if account == account_id:
                    self.close(account, connection)
            for cache in (self.engines, self.last_seen, self.errors, self.notifier.next_send):
                cache.pop(account_id, None)
            for key in list(self.notifier.seen):
                if key[0] == account_id:
                    self.notifier.seen.pop(key, None)

    def start_notifications(self):
        def run():
            with concurrent.futures.ThreadPoolExecutor(max_workers=4, thread_name_prefix='push') as pool:
                pending = {}
                scheduled = {}
                while not self.stopped.wait(1):
                    with self.lock:
                        accounts = sorted(self.engines, key=lambda key: scheduled.get(key, 0))
                    for account_id, future in list(pending.items()):
                        if future.done():
                            try:
                                future.result()
                            except (ValueError, OSError, sqlite3.Error):
                                self.store.sent(account_id, '通知处理失败，请检查服务状态')
                            del pending[account_id]
                    for account_id in accounts:
                        if len(pending) >= 4:
                            break
                        with self.lock:
                            if account_id in pending or not self.store.account(account_id):
                                continue
                            status = self.status(account_id)
                        if status.get('connected'):
                            pending[account_id] = pool.submit(self.notifier.update, account_id, status)
                            scheduled[account_id] = time.monotonic()
                    scheduled = {key: value for key, value in scheduled.items() if key in accounts}
        self.thread = threading.Thread(target=run, name='notification-dispatch', daemon=True)
        self.thread.start()

    def shutdown(self):
        self.stopped.set()
        if self.thread:
            self.thread.join()
        self.history.close()
        self.store.close()
