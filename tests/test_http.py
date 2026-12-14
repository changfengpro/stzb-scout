import base64
import http.client
import json
from pathlib import Path
import threading
import socket
import time
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from scout.http import serve
from scout.runtime import Runtime
from .support import temporary


class PhoneHTTPTests(unittest.TestCase):
    def setUp(self):
        self.temp = temporary()
        self.runtime = Runtime(Path(self.temp.name), 'http://127.0.0.1:8788/')
        self.server = serve(self.runtime, '127.0.0.1', 0)
        self.port = self.server.server_port
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.account, self.invite = self.runtime.store.create_account('我的战情')
        self.other, self.other_invite = self.runtime.store.create_account('另一位玩家')
        self.cookie = ''

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()
        self.runtime.shutdown()
        self.temp.cleanup()

    def request(self, method, path, data=None, origin=True, cookie=None):
        connection = http.client.HTTPConnection('127.0.0.1', self.port, timeout=5)
        headers = {'Content-Type': 'application/json'}
        if origin:
            headers['Origin'] = f'http://127.0.0.1:{self.port}'
        headers['Cookie'] = self.cookie if cookie is None else cookie
        connection.request(method, path, json.dumps(data) if data is not None else None, headers)
        response = connection.getresponse()
        raw, status, out_headers = response.read(), response.status, dict(response.getheaders())
        connection.close()
        return status, raw, out_headers

    def login(self, invite=None):
        status, _, headers = self.request('POST', '/api/session', {'invite': invite or self.invite})
        self.assertEqual(status, 200)
        self.cookie = headers['Set-Cookie'].split(';')[0]
        self.assertIn('HttpOnly', headers['Set-Cookie'])
        self.assertIn('SameSite=Strict', headers['Set-Cookie'])

    def test_invitation_consumption_auth_and_logout(self):
        self.assertEqual(self.request('GET', '/api/status')[0], 401)
        self.assertEqual(self.request('POST', '/api/session', {'invite': self.invite}, origin=False)[0], 403)
        self.login()
        self.assertEqual(self.request('POST', '/api/session', {'invite': self.invite})[0], 401)
        status, body, _ = self.request('GET', '/api/session')
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)['display_name'], '我的战情')
        self.assertEqual(self.request('POST', '/api/logout', {})[0], 200)
        self.assertEqual(self.request('GET', '/api/status')[0], 401)

    def test_no_fabricated_line_and_account_isolated_subscription(self):
        self.login()
        status, raw, headers = self.request('GET', '/api/connection')
        self.assertEqual(status, 200)
        self.assertFalse(json.loads(raw)['configured'])
        self.assertIsNone(json.loads(raw)['trojan_url'])
        self.assertEqual(headers['Cache-Control'], 'no-store')
        self.runtime.gateway_host = 'game.example.com'
        self.runtime.gateway_tls = True
        self.runtime.networks = ('45.253.138.34/32',)
        status, raw, _ = self.request('GET', '/api/connection')
        first = json.loads(raw)
        self.assertTrue(first['configured'])
        self.assertEqual(parse_qs(urlsplit(first['trojan_url']).query)['type'], ['tcp'])
        self.runtime.websocket_path = '/scout/gateway'
        self.runtime.gateway_port = 8443
        status, raw, _ = self.request('GET', '/api/connection')
        first = json.loads(raw)
        parsed = urlsplit(first['trojan_url'])
        self.assertEqual(parsed.port, 8443)
        self.assertEqual(parse_qs(parsed.query)['type'], ['ws'])
        self.assertEqual(parse_qs(parsed.query)['path'], ['/scout/gateway'])
        self.assertEqual(parse_qs(parsed.query)['host'], ['game.example.com'])
        subscription_path = '/api/subscription?' + first['v2rayng_subscription'].split('?', 1)[1]
        status, content, _ = self.request('GET', subscription_path, cookie='')
        self.assertEqual(status, 200)
        self.assertEqual(base64.b64decode(content).decode().strip(), first['trojan_url'])
        old_hash = self.runtime.store.account(self.account)['proxy_hash']
        self.assertEqual(self.request('POST', '/api/connection/rotate', {})[0], 200)
        self.assertEqual(self.request('GET', subscription_path, cookie='')[0], 401)
        self.assertIsNone(self.runtime.store.proxy_account(old_hash))
        other_password = self.runtime.store.account(self.other)['proxy_password']
        self.assertNotIn(other_password, raw.decode())
        self.assertEqual(self.request('GET', '/api/subscription?key=bad', cookie='')[0], 401)

    def test_notifications_redact_preserve_and_test_failure(self):
        self.login()
        body = dict(provider='bark', endpoint='https://api.day.app/private-test-key', enabled=True)
        status, raw, _ = self.request('PUT', '/api/notifications', body)
        self.assertEqual(status, 200)
        self.assertNotIn('private-test-key', raw.decode())
        self.assertTrue(json.loads(raw)['configured'])
        self.assertEqual(self.request('PUT', '/api/notifications', dict(provider='bark', endpoint='', enabled=False))[0], 200)
        self.assertEqual(self.runtime.store.account(self.account)['endpoint'], body['endpoint'])
        self.assertEqual(self.request('PUT', '/api/notifications', dict(provider='ntfy', endpoint='', enabled=True))[0], 400)
        self.assertEqual(self.request('PUT', '/api/notifications', dict(provider='bark', endpoint='https://127.0.0.1/secret', enabled=True))[0], 400)
        self.assertEqual(self.request('POST', '/api/notifications/test', {})[0], 502)
        self.assertEqual(self.request('PUT', '/api/notifications', dict(provider='none', endpoint='', enabled=False))[0], 200)
        self.assertFalse(json.loads(self.request('GET', '/api/notifications')[1])['configured'])

    def test_static_csp_path_and_payload_limits(self):
        status, raw, headers = self.request('GET', '/')
        self.assertEqual(status, 200)
        self.assertIn(b'<html', raw)
        self.assertIn("frame-ancestors 'none'", headers['Content-Security-Policy'])
        self.assertEqual(self.request('GET', '/../accounts.db')[0], 401)
        self.assertEqual(self.request('POST', '/api/session', {'invite': 'x' * 9000})[0], 400)
        self.login()
        self.assertEqual(self.request('GET', '/api/status')[0], 200)
        self.runtime.store.disable(self.account)
        self.assertEqual(self.request('GET', '/api/status')[0], 401)

    def test_absolute_request_deadline_releases_trickling_client(self):
        with patch('scout.http.REQUEST_TIMEOUT', .2):
            connection = socket.create_connection(('127.0.0.1', self.port))
            connection.settimeout(2)
            connection.sendall(b'GET / HTTP/1.1\r\nHost: ')
            time.sleep(.3)
            self.assertEqual(connection.recv(100), b'')
            connection.close()
        self.assertEqual(self.request('GET', '/health')[0], 200)

    def test_forwarding_header_is_trusted_only_from_configured_proxy(self):
        connection = http.client.HTTPConnection('127.0.0.1', self.port)
        headers = {'Content-Type': 'application/json', 'Origin': f'http://127.0.0.1:{self.port}', 'X-Real-IP':'8.8.8.8'}
        connection.request('POST', '/api/session', '{"invite":"wrong"}', headers)
        response = connection.getresponse()
        response.read()
        connection.close()
        self.assertIn(('login','127.0.0.1'), self.server.attempts)
        self.assertNotIn(('login','8.8.8.8'), self.server.attempts)
        self.runtime.trusted_proxies = ('127.0.0.1',)
        connection = http.client.HTTPConnection('127.0.0.1', self.port)
        connection.request('POST', '/api/session', '{"invite":"wrong"}', headers)
        response = connection.getresponse()
        response.read()
        connection.close()
        self.assertIn(('login','8.8.8.8'), self.server.attempts)


if __name__ == '__main__':
    unittest.main()
