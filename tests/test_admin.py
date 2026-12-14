import http.client
import json
from pathlib import Path
import threading
import unittest
from unittest.mock import patch

from scout.http import serve
from scout.runtime import Runtime
from .support import temporary
from .test_history import report


class AdminTests(unittest.TestCase):
    def test_auth_invitation_notification_rotation_and_revocation(self):
        with temporary() as root:
            runtime = Runtime(Path(root), gateway_host='stzb.cc.cd', gateway_tls=True,
                              networks=('45.253.138.34/32',))
            runtime.admin_secret = 'test-admin-secret'
            server = serve(runtime, '127.0.0.1', 0)
            port = server.server_port
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()

            def request(method='GET', data=None, secret='test-admin-secret'):
                connection = http.client.HTTPConnection('127.0.0.1', port, timeout=5)
                connection.request(method, '/internal/admin', json.dumps(data) if data is not None else None,
                    {'Authorization': 'Bearer ' + secret, 'Origin': f'http://127.0.0.1:{port}',
                     'Content-Type': 'application/json'})
                response = connection.getresponse()
                code, result = response.status, json.loads(response.read())
                connection.close()
                return code, result

            try:
                self.assertEqual(request(secret='bad')[0], 403)
                code, created = request('POST', dict(action='create', name='测试斥候'))
                self.assertEqual(code, 200)
                account_id = created['account_id']
                invite = created['setup_url'].split('#invite=')[1]
                token = runtime.store.login(invite)
                self.assertIsNotNone(token)
                self.assertIsNone(runtime.store.login(invite))
                account = runtime.store.account(account_id)
                code, listed = request()
                self.assertEqual(code, 200)
                for key in ('proxy_password', 'proxy_hash', 'subscription', 'invite_hash'):
                    self.assertNotIn(key, listed['items'][0])
                self.assertNotIn(account['proxy_password'], json.dumps(listed))
                config = dict(action='notification', account_id=account_id, provider='bark',
                              endpoint='https://api.day.app/test-private-key', enabled=True)
                self.assertEqual(request('POST', config)[0], 200)
                self.assertNotIn('test-private-key', json.dumps(request()[1]))
                config['endpoint'] = ''
                self.assertEqual(request('POST', config)[0], 200)
                self.assertTrue(runtime.store.account(account_id)['endpoint'])
                with patch.object(runtime.notifier, 'sender', side_effect=OSError('offline')):
                    self.assertEqual(request('POST', dict(action='test', account_id=account_id))[0], 502)
                with patch.object(runtime.notifier, 'sender') as sender:
                    self.assertEqual(request('POST', dict(action='test', account_id=account_id))[0], 200)
                    sender.assert_called_once()
                code, rotated = request('POST', dict(action='rotate', account_id=account_id))
                self.assertEqual(code, 200)
                self.assertTrue(rotated['connection']['configured'])
                self.assertIsNone(runtime.store.proxy_account(account['proxy_hash']))
                self.assertIsNone(runtime.store.subscription_account(account['subscription']))
                self.assertEqual(request('POST', dict(action='disable', account_id=account_id))[0], 200)
                self.assertIsNone(runtime.store.session(token))
                self.assertEqual(request('POST', dict(action='enable', account_id=account_id))[0], 200)
                self.assertIsNotNone(runtime.store.account(account_id))
            finally:
                server.shutdown()
                server.server_close()
                thread.join()
                runtime.shutdown()

    def test_delete_active_and_disabled_accounts_cleans_only_owned_data(self):
        with temporary() as root:
            runtime = Runtime(Path(root))
            runtime.admin_secret = 'delete-test'
            server = serve(runtime, '127.0.0.1', 0)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()

            def delete(account_id, confirmation=None, secret='delete-test'):
                connection = http.client.HTTPConnection('127.0.0.1', server.server_port, timeout=3)
                connection.request('POST', '/internal/admin', json.dumps(dict(
                    action='delete', account_id=account_id, confirmation=confirmation)),
                    {'Authorization': 'Bearer ' + secret, 'Content-Type': 'application/json',
                     'Origin': f'http://127.0.0.1:{server.server_port}'})
                response = connection.getresponse()
                status = response.status
                response.read()
                connection.close()
                return status

            try:
                other, _ = runtime.store.create_account('保留')
                runtime.history.ingest(other + ':server:1', report())
                for disabled in (False, True):
                    with self.subTest(disabled=disabled):
                        account, invite = runtime.store.create_account('删除')
                        credentials = runtime.store.account(account)
                        token = runtime.store.login(invite)
                        fresh_invite = runtime.store.renew_invite(account)
                        runtime.open(account, 'live')
                        for scope in (account, account + ':server:1', account + ':server:2'):
                            runtime.history.ingest(scope, report())
                        runtime.errors[account] = 'old'
                        runtime.notifier.seen[(account, 'incoming')] = (b'x', 1)
                        runtime.notifier.next_send[account] = 1
                        if disabled:
                            runtime.store.disable(account)
                        self.assertEqual(delete(account, account, secret='wrong'), 403)
                        self.assertEqual(delete(account), 400)
                        self.assertEqual(delete(account, 'wrong'), 400)
                        self.assertTrue(any(row['id'] == account for row in runtime.store.admin_accounts()))
                        self.assertEqual(delete(account, account), 200)
                        self.assertEqual(delete(account, account), 404)
                        self.assertIsNone(runtime.store.session(token))
                        self.assertIsNone(runtime.store.login(fresh_invite))
                        self.assertIsNone(runtime.store.proxy_account(credentials['proxy_hash']))
                        self.assertIsNone(runtime.store.subscription_account(credentials['subscription']))
                        self.assertNotIn(account, runtime.engines)
                        self.assertNotIn((account, 'live'), runtime.streams)
                        self.assertNotIn(account, runtime.errors)
                        self.assertNotIn(account, runtime.last_seen)
                        self.assertNotIn((account, 'incoming'), runtime.notifier.seen)
                        self.assertNotIn(account, runtime.notifier.next_send)
                        for scope in (account, account + ':server:1', account + ':server:2'):
                            self.assertEqual(runtime.history.count(scope), 0)
                            self.assertEqual(runtime.history.candidates(scope, '敌军', [2, 2, 1])['total_candidates'], 0)
                        with self.assertRaises(ValueError):
                            runtime.open(account, 'late-handshake')
                        runtime.observe(account, 'live', 'server', b'late bytes')
                        self.assertNotIn(account, runtime.engines)
                        self.assertEqual(runtime.history.count(other + ':server:1'), 1)
                        self.assertIsNotNone(runtime.store.account(other))
            finally:
                server.shutdown()
                server.server_close()
                thread.join()
                runtime.shutdown()
