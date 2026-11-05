"""Levels of Authentication: educational local-only comparison.

Only use made-up usernames and passwords in this demonstration.
"""
import hashlib
import hmac
import os
import sqlite3
import sys

FAILED_LIMIT = 3


class AuthSystem:
    def __init__(self, mode, database=':memory:'):
        if mode not in ('vulnerable', 'secure'):
            raise ValueError('mode must be vulnerable or secure')
        self.mode = mode
        self.db = sqlite3.connect(database)
        self.db.execute('CREATE TABLE IF NOT EXISTS users (username TEXT PRIMARY KEY, password TEXT NOT NULL, role TEXT NOT NULL)')
        self.db.commit()
        self.failures = {}
        self.current_user = None

    def register(self, username, password, role='user'):
        if not username or not password or role not in ('user', 'admin'):
            return False
        if self.mode == 'secure' and len(password) < 8:
            return False
        if self.mode == 'secure':
            salt = os.urandom(16)
            password_to_store = salt.hex() + '$' + hashlib.pbkdf2_hmac('sha256', password.encode(), salt, 200_000).hex()
        else:
            # INTENTIONALLY INSECURE: readable password storage for local demonstration.
            password_to_store = password
        try:
            self.db.execute('INSERT INTO users VALUES (?, ?, ?)', (username, password_to_store, role))
            self.db.commit()
            return True
        except sqlite3.IntegrityError:
            return False

    def login(self, username, password):
        if self.mode == 'secure' and self.failures.get(username, 0) >= FAILED_LIMIT:
            return False, 'Account temporarily locked in this session.'
        row = self.db.execute('SELECT password FROM users WHERE username = ?', (username,)).fetchone()
        if not row:
            ok = False
        elif self.mode == 'vulnerable':
            ok = row[0] == password
        else:
            try:
                salt_hex, expected_hex = row[0].split('$', 1)
                actual = hashlib.pbkdf2_hmac('sha256', password.encode(), bytes.fromhex(salt_hex), 200_000)
                ok = hmac.compare_digest(actual, bytes.fromhex(expected_hex))
            except (ValueError, TypeError):
                ok = False
        if self.mode == 'secure':
            self.failures[username] = 0 if ok else self.failures.get(username, 0) + 1
        self.current_user = username if ok else None
        return ok, 'Login successful.' if ok else 'Invalid username or password.'

    def read_admin_message(self, username):
        if self.mode == 'secure' and self.current_user != username:
            return 'Access denied: login as this user first.'
        row = self.db.execute('SELECT role FROM users WHERE username = ?', (username,)).fetchone()
        if not row:
            return 'Access denied: unknown user.'
        if self.mode == 'secure' and row[0] != 'admin':
            return 'Access denied: admin role required.'
        # INTENTIONALLY INSECURE in vulnerable mode: any registered user can read it.
        return 'ADMIN ONLY: demo inventory report (not real data).'

    def stored_password(self, username):
        row = self.db.execute('SELECT password FROM users WHERE username = ?', (username,)).fetchone()
        return row[0] if row else None


def main():
    if len(sys.argv) != 2 or sys.argv[1] not in ('vulnerable', 'secure'):
        print('Usage: python3 auth_system.py vulnerable|secure')
        return
    mode = sys.argv[1]
    auth = AuthSystem(mode)
    auth.register('alice', 'demo12345', 'user')
    auth.register('admin', 'admin12345', 'admin')
    print(f'\n{mode.upper()} AUTHENTICATION DEMO (local only)')
    print('Demo accounts: alice/demo12345 (user), admin/admin12345 (admin)')
    print('1) Login  2) Inspect demo DB password field  3) Request admin report  4) Exit')
    while True:
        choice = input('\nChoose 1-4: ').strip()
        if choice == '4':
            break
        if choice not in ('1', '2', '3'):
            print('Invalid option.'); continue
        user = input('Username: ').strip()
        if choice == '1':
            password = input('Password: ')
            print(auth.login(user, password)[1])
        elif choice == '2':
            print('Database password field:', auth.stored_password(user))
        else:
            print(auth.read_admin_message(user))


if __name__ == '__main__':
    main()
