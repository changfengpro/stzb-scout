import json
import http.client
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import unittest
from unittest.mock import MagicMock, patch

from scout.notifications import Notifier, _DeadlineResponse, _PinnedHTTPS, _resolve, send_notification, validate_endpoint
from scout.store import Store
from .support import temporary


class NotificationTests(unittest.TestCase):
    def test_provider_allowlist_blocks_ssrf_redirects_and_private_dns(self):
        self.assertEqual(validate_endpoint('bark', 'https://api.day.app/key'), 'https://api.day.app/key')
        self.assertEqual(validate_endpoint('ntfy', 'https://ntfy.sh/topic'), 'https://ntfy.sh/topic')
        for value in ['http://api.day.app/key', 'https://127.0.0.1/key', 'https://api.day.app.evil/key',
                      'https://user:pass@api.day.app/key', 'https://api.day.app:123/key',
                      'https://api.day.app/key?redirect=http://127.0.0.1', 'https://api.day.app/key#fragment']:
            with self.subTest(value=value), self.assertRaises(ValueError):
                validate_endpoint('bark', value)
        with patch('scout.notifications.socket.getaddrinfo', return_value=[(2,1,6,'',('127.0.0.1',443))]):
            with self.assertRaises(ValueError):
                send_notification('bark','https://api.day.app/secret','t','b','https://example.com/')

    def test_provider_response_and_pinned_address(self):
        rows = [(2, 1, 6, '', ('8.8.8.8', 443))]
        with patch('scout.notifications.socket.getaddrinfo', return_value=rows), \
                patch('scout.notifications._PinnedHTTPS') as connection:
            response = MagicMock(status=200)
            response.read.return_value = b'{"code":200}'
            connection.return_value.getresponse.return_value = response
            send_notification('bark', 'https://api.day.app/private', '标题', '正文', 'https://example.com/')
            connection.assert_called_once_with('api.day.app', '8.8.8.8')
            args, kwargs = connection.return_value.request.call_args
            self.assertEqual(args, ('POST', '/private'))
            self.assertEqual(json.loads(kwargs['body'])['body'], '正文')
            for status, payload in [(302, b''), (200, b'{"code":400}'), (200, b'[]'), (200, b'x' * 65537)]:
                response.status, response.read.return_value = status, payload
                with self.subTest(status=status), self.assertRaises(ValueError):
                    send_notification('bark', 'https://api.day.app/private', 't', 'b', 'https://example.com/')
            response.status, response.read.return_value = 200, b'{}'
            send_notification('ntfy', 'https://ntfy.sh/topic', '标题', '正文', 'https://example.com/')
            self.assertEqual(connection.return_value.request.call_args.kwargs['body'], '正文'.encode())

    def test_dns_and_trickling_response_have_overall_deadlines(self):
        release = threading.Event()
        def stalled_dns(*args, **kwargs):
            release.wait(1)
            return [(2,1,6,'',('8.8.8.8',443))]
        try:
            with patch('scout.notifications.socket.getaddrinfo', side_effect=stalled_dns):
                with self.assertRaises(ValueError):
                    _resolve('api.day.app', time.monotonic() + .05)
        finally:
            release.set()

        class SlowHandler(BaseHTTPRequestHandler):
            def do_POST(self):
                self.rfile.read(int(self.headers['Content-Length']))
                self.send_response(200)
                self.send_header('Content-Length','1000')
                self.send_header('Connection','close')
                self.end_headers()
                try:
                    for _ in range(20):
                        self.wfile.write(b'x')
                        self.wfile.flush()
                        time.sleep(.03)
                except OSError:
                    pass
            def log_message(self, *args):
                pass

        class LocalTransport(http.client.HTTPConnection):
            response_class = _DeadlineResponse
            abort = _PinnedHTTPS.abort

        server = ThreadingHTTPServer(('127.0.0.1',0),SlowHandler)
        thread = threading.Thread(target=server.serve_forever,daemon=True)
        thread.start()
        started = time.monotonic()
        try:
            with patch('scout.notifications._resolve', return_value=[(2,1,6,'',('8.8.8.8',443))]), \
                    patch('scout.notifications._PinnedHTTPS', side_effect=lambda *args: LocalTransport('127.0.0.1', server.server_port)), \
                    patch('scout.notifications.DELIVERY_TIMEOUT', .12):
                with self.assertRaises((OSError,ValueError,http.client.HTTPException)):
                    send_notification('bark','https://api.day.app/key','t','b','https://example.com/')
            self.assertLess(time.monotonic()-started, .5)
        finally:
            server.shutdown()
            server.server_close()
            thread.join()

    def test_evidence_changes_deduplicate_reordering_and_isolate_accounts(self):
        with temporary() as root:
            store = Store(Path(root) / 'accounts.db')
            account, _ = store.create_account('A')
            other, _ = store.create_account('B')
            for identity in (account, other):
                store.set_notification(identity, 'bark', 'https://api.day.app/private', True)
            sent = []
            notifier = Notifier(store, 'https://example.com/scout/', sender=lambda *args: sent.append(args))
            def march(army_id, troops):
                return dict(army_id=army_id,state=6,player_name='玩家',troop_types=troops,origin=7780727,
                            target=7780727,arrives_at=100,history={'candidates':[],'total_candidates':0})
            status = dict(viewed_tile={'coordinate':7780727,'marches':[march(1,[2,2,1]),march(2,[3,3,3])]},incoming=[])
            notifier.update(account,status)
            self.assertEqual(len(sent),1)
            self.assertIn('步/步/弓',sent[0][3])
            self.assertNotIn('private',sent[0][3])
            status['viewed_tile']['marches'].reverse()
            notifier.next_send.clear()
            notifier.update(account,status)
            self.assertEqual(len(sent),1)
            notifier.update(other,status)
            self.assertEqual(len(sent),2)
            status['viewed_tile']['marches'][0]['troop_types']=[1,1,1]
            notifier.next_send.clear()
            notifier.update(account,status)
            self.assertEqual(len(sent),3)
            self.assertIsNotNone(store.notification(account)['last_sent_at'])
            store.close()

    def test_failures_are_visible_without_exposing_credentials(self):
        with temporary() as root:
            store = Store(Path(root) / 'accounts.db')
            account, _ = store.create_account('A')
            store.set_notification(account,'ntfy','https://ntfy.sh/private-key',True)
            def fail(*args):
                raise OSError('https://ntfy.sh/private-key unreachable')
            notifier = Notifier(store,'https://example.com/',sender=fail)
            with self.assertRaisesRegex(ValueError,'推送失败'):
                notifier.deliver(account,'t','b')
            result = store.notification(account)
            self.assertIsNone(result['last_sent_at'])
            self.assertNotIn('private-key',json.dumps(result))
            store.close()


if __name__ == '__main__':
    unittest.main()
