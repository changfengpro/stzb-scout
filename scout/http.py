"""Same-origin phone UI and credential-protected JSON endpoints."""
import http.cookies
import ipaddress
import json
import mimetypes
import socket
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .notifications import validate_endpoint
from .admin import handle as handle_admin

MAX_BODY = 8192
REQUEST_TIMEOUT = 15
WEB = Path(__file__).with_name('web')
STATIC = {'': 'index.html', 'index.html': 'index.html', 'app.js': 'app.js', 'styles.css': 'styles.css',
          'sw.js': 'sw.js', 'manifest.webmanifest': 'manifest.webmanifest', 'icon.svg': 'icon.svg'}


class Server(ThreadingHTTPServer):
    daemon_threads = False
    request_queue_size = 64

    def __init__(self, address, runtime):
        self.runtime = runtime
        self.attempts = {}
        self.rate_lock = threading.Lock()
        self.slots = threading.BoundedSemaphore(64)
        super().__init__(address, Handler)

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            request.close()
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()

    def handle_error(self, request, client_address):
        # BaseHTTPRequestHandler exceptions must not dump secret-bearing requests.
        print('Scout HTTP request failed; request details suppressed.', flush=True)

    def allow(self, key, limit=30):
        now = time.monotonic()
        with self.rate_lock:
            self.attempts = {k: v for k, v in self.attempts.items() if now - v[0] < 60}
            if key not in self.attempts and len(self.attempts) >= 4096:
                return False
            started, count = self.attempts.get(key, (now, 0))
            self.attempts[key] = (started, count + 1)
            return count < limit


class Handler(BaseHTTPRequestHandler):
    server_version = 'Scout'

    def setup(self):
        super().setup()
        self.connection.settimeout(REQUEST_TIMEOUT)
        self.deadline = threading.Timer(REQUEST_TIMEOUT, self.expire)
        self.deadline.daemon = True
        self.deadline.start()

    def expire(self):
        try:
            self.connection.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    def finish(self):
        try:
            super().finish()
        finally:
            self.deadline.cancel()

    def client_key(self):
        peer = self.client_address[0]
        if peer in self.runtime.trusted_proxies:
            try:
                return str(ipaddress.ip_address(self.headers.get('X-Real-IP', '')))
            except ValueError:
                pass
        return peer

    def log_message(self, *args):
        # Subscription keys, invitations, provider endpoints and cookies must never enter logs.
        pass

    @property
    def runtime(self):
        return self.server.runtime

    def origin(self):
        url = urllib.parse.urlsplit(self.runtime.public_url)
        return f'{url.scheme}://{url.netloc}'

    def prefix(self):
        return urllib.parse.urlsplit(self.runtime.public_url).path or '/'

    def secure(self):
        return self.runtime.public_url.startswith('https://')

    def token(self):
        try:
            cookie = http.cookies.SimpleCookie(self.headers.get('Cookie', ''))
            return cookie['scout_session'].value if 'scout_session' in cookie else ''
        except http.cookies.CookieError:
            return ''

    def response(self, status, value, content_type='application/json; charset=utf-8', extra=()):
        body = json.dumps(value, ensure_ascii=False).encode() if not isinstance(value, bytes) else value
        self.send_response(status)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Referrer-Policy', 'no-referrer')
        self.send_header('Content-Security-Policy', "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; worker-src 'self'; manifest-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'")
        self.send_header('Permissions-Policy', 'camera=(), microphone=(), geolocation=()')
        for key, val in extra:
            self.send_header(key, val)
        self.end_headers()
        self.wfile.write(body)

    def cookie(self, token, age=30*86400):
        return ('Set-Cookie', f'scout_session={token}; Path={self.prefix()}; HttpOnly; SameSite=Strict; Max-Age={age}' + ('; Secure' if self.secure() else ''))

    def body(self):
        if self.headers.get('Transfer-Encoding'):
            raise ValueError('不支持分块请求')
        if not self.headers.get('Content-Type', '').lower().startswith('application/json'):
            raise ValueError('请求需使用 JSON')
        length = int(self.headers.get('Content-Length', '0'))
        if length < 0 or length > MAX_BODY:
            raise ValueError('请求内容过大')
        data = json.loads(self.rfile.read(length))
        if not isinstance(data, dict):
            raise ValueError('请求需为 JSON 对象')
        return data

    def dispatch(self):
        public = urllib.parse.urlsplit(self.runtime.public_url)
        host = self.headers.get('Host', '')
        local = f'{self.server.server_address[0]}:{self.server.server_address[1]}'
        if host not in (public.netloc, local):
            self.response(403, {'error': 'Host 不允许'})
            return
        if self.command != 'GET':
            origin = self.headers.get('Origin')
            expected_origin = self.origin() if host == public.netloc else 'http://' + local
            if origin != expected_origin or self.headers.get('Sec-Fetch-Site') == 'cross-site':
                self.response(403, {'error': '仅接受同源请求'})
                return
        path = urllib.parse.urlsplit(self.path)
        route = urllib.parse.urlsplit(self.path).path.lstrip('/')
        if route == 'internal/admin' and handle_admin(self, route):
            return
        route = path.path.lstrip('/')
        if self.command == 'GET' and route in STATIC:
            file = WEB / STATIC[route]
            mime = 'application/manifest+json' if file.suffix == '.webmanifest' else mimetypes.guess_type(file.name)[0] or 'application/octet-stream'
            if file.suffix in ('.html', '.js', '.css', '.svg'):
                mime += '; charset=utf-8'
            self.response(200, file.read_bytes(), mime)
            return
        if self.command == 'GET' and route == 'health':
            self.response(200, {'ok': True})
            return
        if self.command == 'POST' and route == 'api/session':
            if not self.server.allow(('login', self.client_key()), 10):
                self.response(429, {'error': '尝试过于频繁，请稍后重试'})
                return
            token = self.runtime.store.login(self.body().get('invite'))
            if not token:
                self.response(401, {'error': '邀请无效、已使用或已过期，请向管理员领取新邀请'})
            else:
                self.response(200, {'authenticated': True}, extra=[self.cookie(token)])
            return
        if self.command == 'GET' and route == 'api/subscription':
            if not self.server.allow(('subscription', self.client_key()), 30):
                self.response(429, {'error': '请求过于频繁'})
                return
            key = urllib.parse.parse_qs(path.query).get('key', [''])[0]
            account_id = self.runtime.store.subscription_account(key)
            if not account_id:
                self.response(401, {'error': '订阅无效'})
                return
            self.response(200, self.runtime.subscription(account_id), 'text/plain; charset=utf-8')
            return
        account = self.runtime.store.session(self.token())
        if not account:
            self.response(401, {'error': '请先登录'})
            return
        account_id = account['id']
        if self.command == 'GET':
            if route == 'api/session':
                self.response(200, {'authenticated': True, 'display_name': account['display_name']})
            elif route == 'api/status':
                self.response(200, self.runtime.status(account_id))
            elif route == 'api/connection':
                self.response(200, self.runtime.connection(account_id))
            elif route == 'api/notifications':
                self.response(200, self.runtime.store.notification(account_id))
            else:
                self.response(404, {'error': '未找到'})
            return
        if not self.server.allow(('write', account_id), 30):
            self.response(429, {'error': '操作过于频繁，请稍后重试'})
            return
        data = self.body()
        if self.command == 'POST' and route == 'api/logout':
            self.runtime.store.logout(self.token())
            self.response(200, {'ok': True}, extra=[self.cookie('', 0)])
        elif self.command == 'POST' and route == 'api/connection/rotate':
            self.response(200, self.runtime.rotate(account_id))
        elif self.command == 'PUT' and route == 'api/notifications':
            provider = data.get('provider')
            enabled = data.get('enabled')
            if not isinstance(enabled, bool) or provider not in ('none', 'bark', 'ntfy'):
                raise ValueError('通知设置格式无效')
            old = self.runtime.store.account(account_id)
            endpoint = data.get('endpoint')
            if not isinstance(endpoint, str):
                raise ValueError('请填写推送地址')
            if not endpoint.strip() and provider == old['provider']:
                endpoint = old['endpoint']
            endpoint = validate_endpoint(provider, endpoint, self.runtime.trusted_push_hosts)
            self.runtime.store.set_notification(account_id, provider, endpoint, enabled and provider != 'none')
            self.response(200, self.runtime.store.notification(account_id))
        elif self.command == 'POST' and route == 'api/notifications/test':
            if not self.server.allow(('test', account_id), 3):
                self.response(429, {'error': '每分钟最多测试三次'})
                return
            try:
                self.runtime.notifier.deliver(account_id, '率土斥候 · 测试通知', '连接成功。点击地块后，有变化的队伍识别结果将发送到这里。')
                self.response(200, {'ok': True})
            except ValueError as error:
                self.response(502, {'ok': False, 'error': str(error)})
        else:
            self.response(404, {'error': '未找到'})

    def handle_request(self):
        try:
            self.dispatch()
        except (ValueError, UnicodeError):
            self.response(400, {'error': '请求格式或配置无效，请检查输入'})
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            pass

    do_GET = handle_request
    do_POST = handle_request
    do_PUT = handle_request


def serve(runtime, host='127.0.0.1', port=8788):
    server = Server((host, port), runtime)
    return server
