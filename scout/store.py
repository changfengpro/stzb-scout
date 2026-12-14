"""Persistent credentials; only hashes of browser sessions and invitations are kept."""
import hashlib
import secrets
import sqlite3
import threading
import time
from pathlib import Path


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


class Store:
    def __init__(self, path):
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.lock = threading.RLock()
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        path.chmod(0o600)
        self.db.executescript('''
            PRAGMA journal_mode=WAL;
            CREATE TABLE IF NOT EXISTS accounts (
                id TEXT PRIMARY KEY, display_name TEXT NOT NULL,
                invite_hash TEXT UNIQUE, invite_expires INTEGER,
                proxy_password TEXT NOT NULL, proxy_hash TEXT UNIQUE NOT NULL,
                subscription TEXT UNIQUE NOT NULL, enabled INTEGER NOT NULL DEFAULT 1,
                provider TEXT NOT NULL DEFAULT 'none', endpoint TEXT NOT NULL DEFAULT '',
                notify_enabled INTEGER NOT NULL DEFAULT 0,
                last_error TEXT, last_sent_at INTEGER
            );
            CREATE TABLE IF NOT EXISTS sessions (
                hash TEXT PRIMARY KEY, account_id TEXT NOT NULL, expires INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS session_account ON sessions(account_id);
        ''')
        self.db.commit()

    def create_account(self, name):
        if not isinstance(name, str) or not 1 <= len(name.strip()) <= 80:
            raise ValueError('账号名称需为 1 至 80 字')
        account_id, invite = secrets.token_hex(16), secrets.token_urlsafe(32)
        password, subscription = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        with self.lock, self.db:
            self.db.execute('''INSERT INTO accounts
                (id, display_name, invite_hash, invite_expires, proxy_password, proxy_hash, subscription)
                VALUES (?,?,?,?,?,?,?)''', (account_id, name.strip(), digest(invite),
                int(time.time()) + 72 * 3600, password, hashlib.sha224(password.encode()).hexdigest(), subscription))
        return account_id, invite

    def account(self, account_id):
        with self.lock:
            row = self.db.execute('SELECT * FROM accounts WHERE id=? AND enabled=1', (account_id,)).fetchone()
            return dict(row) if row else None

    def accounts(self):
        with self.lock:
            return [dict(r) for r in self.db.execute('SELECT * FROM accounts WHERE enabled=1')]

    def admin_accounts(self):
        with self.lock:
            return [dict(r) for r in self.db.execute('''SELECT id,display_name,enabled,provider,
                notify_enabled,endpoint,last_error,last_sent_at,invite_expires
                FROM accounts ORDER BY rowid DESC''')]

    def admin_enable(self, account_id):
        with self.lock, self.db:
            if not self.db.execute('UPDATE accounts SET enabled=1 WHERE id=?', (account_id,)).rowcount:
                raise ValueError('账号不存在')

    def admin_notification(self, account_id, provider, endpoint, enabled):
        with self.lock, self.db:
            changed = self.db.execute('''UPDATE accounts SET provider=?,endpoint=?,notify_enabled=?,
                last_error=NULL WHERE id=?''', (provider, endpoint, int(enabled), account_id)).rowcount
            if not changed:
                raise ValueError('账号不存在')


    def login(self, invite):
        if not isinstance(invite, str) or len(invite) > 128:
            return None
        now, token = int(time.time()), secrets.token_urlsafe(32)
        with self.lock, self.db:
            row = self.db.execute('SELECT id FROM accounts WHERE invite_hash=? AND invite_expires>? AND enabled=1',
                                  (digest(invite), now)).fetchone()
            if not row:
                return None
            self.db.execute('UPDATE accounts SET invite_hash=NULL,invite_expires=NULL WHERE id=?', (row['id'],))
            self.db.execute('DELETE FROM sessions WHERE expires<=?', (now,))
            self.db.execute('INSERT INTO sessions VALUES (?,?,?)', (digest(token), row['id'], now + 30 * 86400))
            return token

    def session(self, token):
        if not token or len(token) > 128:
            return None
        with self.lock:
            row = self.db.execute('''SELECT a.id,a.display_name FROM accounts a JOIN sessions s
                ON s.account_id=a.id WHERE s.hash=? AND s.expires>? AND a.enabled=1''',
                (digest(token), int(time.time()))).fetchone()
            return dict(row) if row else None

    def logout(self, token):
        with self.lock, self.db:
            self.db.execute('DELETE FROM sessions WHERE hash=?', (digest(token),))

    def renew_invite(self, account_id):
        invite = secrets.token_urlsafe(32)
        with self.lock, self.db:
            if not self.db.execute('UPDATE accounts SET invite_hash=?,invite_expires=? WHERE id=? AND enabled=1',
                                   (digest(invite), int(time.time()) + 72 * 3600, account_id)).rowcount:
                raise ValueError('账号不存在')
        return invite

    def proxy_account(self, password_hash):
        if len(password_hash) != 56:
            return None
        with self.lock:
            row = self.db.execute('SELECT id FROM accounts WHERE proxy_hash=? AND enabled=1', (password_hash,)).fetchone()
            return row['id'] if row else None

    def subscription_account(self, key):
        if not isinstance(key, str) or len(key) > 128:
            return None
        with self.lock:
            row = self.db.execute('SELECT id FROM accounts WHERE subscription=? AND enabled=1', (key,)).fetchone()
            return row['id'] if row else None

    def rotate(self, account_id):
        password = secrets.token_urlsafe(32)
        with self.lock, self.db:
            self.db.execute('UPDATE accounts SET proxy_password=?,proxy_hash=?,subscription=? WHERE id=?',
                (password, hashlib.sha224(password.encode()).hexdigest(), secrets.token_urlsafe(32), account_id))

    def disable(self, account_id):
        with self.lock, self.db:
            if not self.db.execute('UPDATE accounts SET enabled=0 WHERE id=?', (account_id,)).rowcount:
                raise ValueError('账号不存在')
            self.db.execute('DELETE FROM sessions WHERE account_id=?', (account_id,))

    def delete(self, account_id):
        with self.lock, self.db:
            self.db.execute('DELETE FROM sessions WHERE account_id=?', (account_id,))
            self.db.execute('DELETE FROM accounts WHERE id=?', (account_id,))

    def notification(self, account_id):
        a = self.account(account_id)
        if a is None:
            raise ValueError('账号已停用')
        return dict(provider=a['provider'], configured=bool(a['endpoint']), endpoint='',
                    enabled=bool(a['notify_enabled']), last_error=a['last_error'], last_sent_at=a['last_sent_at'])

    def set_notification(self, account_id, provider, endpoint, enabled):
        with self.lock, self.db:
            self.db.execute('UPDATE accounts SET provider=?,endpoint=?,notify_enabled=?,last_error=NULL WHERE id=?',
                            (provider, endpoint, int(enabled), account_id))

    def sent(self, account_id, error=None):
        with self.lock, self.db:
            if error:
                self.db.execute('UPDATE accounts SET last_error=? WHERE id=?', (error, account_id))
            else:
                self.db.execute('UPDATE accounts SET last_error=NULL,last_sent_at=? WHERE id=?', (int(time.time()), account_id))

    def close(self):
        with self.lock:
            self.db.close()
