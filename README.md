
# Levels of Authentication — Learning Project

Team: Gabriel Trevino and Francisco Lopez

## Purpose
Compare a deliberately vulnerable login program with a version that uses basic protections from our Computer Security class. This project demonstrates brute-force password guessing and SQL injection attacks to evaluate the effectiveness of different authentication security mechanisms. This is an **offline demonstration only**, not a production login system.

## Requirements
Python 3.9 or newer. No additional libraries are required.

## Start (VS Code terminal)
```bash
python3 auth_system.py vulnerable
python3 auth_system.py secure
```
Demo accounts (fictional): `gabriel / demo12345` and `admin / admin12345`.

## Run comparison tests
```bash
python3 -m unittest -v -b
```

## Run SQL Injection Experiment
```bash
python3 sql_injection_test.py
```

The experiment compares both authentication modes using the same fictional account and SQL injection payload.

- Vulnerable mode: SQL injection bypasses authentication without the correct password.
- Secure mode: Parameterized SQL queries prevent the injection attack.
- Control experiment: Both modes accept legitimate credentials.

## Features
- Vulnerable: plaintext password storage, no login lockout, missing user/admin permission check, and unsafe SQL query construction that allows SQL injection.
- Secure: salted PBKDF2-HMAC-SHA256 password hashing, minimum password length of eight characters, three-failure lockout within a running session, and login check and role check for admin messages.
- Secure mode uses parameterized SQL queries to treat user input as data rather than executable SQL code.
- Vulnerable mode intentionally inserts user input directly into the login query to demonstrate SQL injection.
- Automated tests verify password storage, valid and invalid login, failed attempt limits, role authorization, password policy, and SQL injection behavior.

## Limitations
- Uses an in-memory SQLite database; accounts reset every launch.
- Failed login tracking resets when restarted; not suitable for deployment.
- CLI examples do not implement web sessions, CSRF protections or network security.
- The CLI login state is a simplified model, not a secure production session mechanism.
- The SQL injection experiment demonstrates a specific authentication bypass in a controlled local environment, not a comprehensive evaluation of all SQL injection techniques.
- No real user information or actual passwords should be entered. Keep the vulnerable version offline.
