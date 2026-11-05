# Levels of Authentication — Learning Project

Team: Gabriel Trevino and Francisco Lopez

## Purpose
Compare a deliberately vulnerable login program with a version that uses basic protections from Computer Security class. This is an **offline demonstration only**, not a production login system.

## Requirements
Python 3.9 or newer. No additional libraries are required.

## Start (VS Code terminal)
```bash
python3 auth_system.py vulnerable
python3 auth_system.py secure
```
Demo accounts (fictional): `alice / demo12345` and `admin / admin12345`.

## Run comparison tests
```bash
python3 -m unittest -v
```

## Features
- Vulnerable: plaintext password storage, no login lockout, missing user/admin permission check.
- Secure: salted PBKDF2-HMAC-SHA256 password hashing, three-failure lockout within a running session, and login check and role check for admin messages.
- Both modes use parameterized SQL queries. SQL injection is **not** part of this demonstration.

## Limitations
- Uses an in-memory SQLite database; accounts reset every launch.
- Failed-login tracking resets when restarted; not suitable for deployment.
- CLI examples do not implement web sessions, CSRF protections or network security.
- The CLI login state is a simplified model, not a secure production session mechanism.
- No real user information or actual passwords should be entered. Keep the vulnerable version offline.

## Suggested evidence for interim report
1. Screenshot of both modes launching.
2. Screenshot of `python3 -m unittest -v` after running locally.
3. Explain the comparison: plaintext vs hash; no lockout vs lockout; no role check vs role check.

## GitHub
Create a repository and upload this code + README. Do not commit real credentials or local database files.
