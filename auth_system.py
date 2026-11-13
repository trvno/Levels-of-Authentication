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

        # Block login if the secure account has reached the failed attempt limit.
        if self.mode == 'secure' and self.failures.get(username, 0) >= FAILED_LIMIT:
            return False, 'Account temporarily locked in this session.'

        # VULNERABLE MODE
        if self.mode == 'vulnerable':

            # Insert user input directly into the SQL query.
            # This intentionally creates a SQL injection vulnerability.
            query = f"SELECT username FROM users WHERE username = '{username}' AND password = '{password}'"

            # Execute the unsafe query and retrieve the first matching row.
            row = self.db.execute(query).fetchone()

            # If a matching row exists, authentication succeeds.
            ok = row is not None

        # SECURE MODE
        else:

            # Use a parameterized query to prevent SQL injection.
            row = self.db.execute(
                'SELECT password FROM users WHERE username = ?',
                (username,)
            ).fetchone()

            # Reject login if the username does not exist.
            if not row:
                ok = False
            else:
                try:
                    # Separate the stored salt and password hash.
                    salt_hex, expected_hex = row[0].split('$', 1)

                    # Hash the submitted password using the stored salt.
                    actual = hashlib.pbkdf2_hmac(
                        'sha256',
                        password.encode(),
                        bytes.fromhex(salt_hex),
                        200_000
                    )

                    # Compare the calculated hash with the stored hash.
                    ok = hmac.compare_digest(
                        actual,
                        bytes.fromhex(expected_hex)
                    )

                except (ValueError, TypeError):
                    ok = False

        # Update the failed login counter in secure mode.
        if self.mode == 'secure':
            self.failures[username] = 0 if ok else self.failures.get(username, 0) + 1

        # Update the currently authenticated user.
        # Set the authenticated user based on the login result.
        if ok:
            if self.mode == 'vulnerable':
                # Use the actual username returned by the database.
                self.current_user = row[0]
            else:
                # Use the verified username in secure mode.
                self.current_user = username
        else:
            # Clear the authenticated user after a failed login.
            self.current_user = None

        # Return the authentication result.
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
    auth.register('gabriel', 'demo12345', 'user')
    auth.register('bob', '123', 'user')
    auth.register('frank', 'admin12345', 'admin')
    print(f'\n{mode.upper()} AUTHENTICATION DEMO (local only)')
    print('Demo accounts: gabriel/demo12345 (user), frank/admin12345 (admin)')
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
