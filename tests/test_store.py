import hashlib
from pathlib import Path
import time
import unittest
from unittest.mock import patch

from scout.store import Store
from scout.runtime import Runtime
from tests.test_gateway import client_frame
from .support import temporary


class CredentialTests(unittest.TestCase):
    def test_invite_expiry_renewal_session_expiry_and_disable(self):
        with temporary() as root:
            store = Store(Path(root) / 'accounts.db')
            account, invite = store.create_account('A')
            with patch('scout.store.time.time', return_value=time.time() + 73 * 3600):
                self.assertIsNone(store.login(invite))
            renewed = store.renew_invite(account)
            self.assertIsNone(store.login(invite))
            token = store.login(renewed)
            self.assertEqual(store.session(token)['id'], account)
            self.assertIsNone(store.login(renewed))
            with patch('scout.store.time.time', return_value=time.time() + 31 * 86400):
                self.assertIsNone(store.session(token))
            credential = store.account(account)
            self.assertEqual(store.proxy_account(hashlib.sha224(credential['proxy_password'].encode()).hexdigest()), account)
            store.disable(account)
            self.assertIsNone(store.session(token))
            self.assertIsNone(store.proxy_account(credential['proxy_hash']))
            self.assertIsNone(store.subscription_account(credential['subscription']))
            store.close()

    def test_observation_failures_do_not_break_game_and_state_is_isolated(self):
        with temporary() as root:
            runtime = Runtime(root)
            first, _ = runtime.store.create_account('A')
            second, _ = runtime.store.create_account('B')
            runtime.open(first, 'one')
            runtime.open(second, 'two')
            with patch.object(runtime.engine(first), 'observe', side_effect=OverflowError):
                runtime.observe(first, 'one', 'client', client_frame([778, 727]))
            self.assertTrue(runtime.status(first)['connected'])
            self.assertTrue(runtime.status(first)['warnings'])
            runtime.observe(first, 'one', 'client', client_frame([779, 728]))
            self.assertEqual(runtime.status(first)['viewed_tile']['coordinate'], 7790728)
            self.assertIsNone(runtime.status(second)['viewed_tile'])
            runtime.close(first, 'one')
            self.assertFalse(runtime.status(first)['connected'])
            self.assertTrue(runtime.status(second)['connected'])
            runtime.close(second, 'two')
            runtime.shutdown()
