
# Levels of Authentication — Computer Security Final Project

Team: Gabriel Trevino and Francisco Lopez
Course: CS 5352 - Computer Security
University: University of Texas at El Paso
Semester: Fall 2026

## Purpose
Compare a deliberately vulnerable login program with a version that uses basic protections from our Computer Security class. This project demonstrates brute-force password guessing and SQL injection attacks to evaluate the effectiveness of different authentication security mechanisms. This is an **offline demonstration only**, not a production login system.

## Requirements
Python 3.9 or newer. No additional libraries are required.

## Testing Environment
The project was developed and tested using Python and SQLite
in Ubuntu 22.04.5 LTS virtual machines running in VMware Fusion.

## Project Structure

| File | Description |
|---|---|
| `auth_system.py` | Main authentication system with vulnerable and secure modes. |
| `test_auth_system.py` | Original authentication and security tests. |
| `brute_force_test.py` | Brute-force password guessing experiment. |
| `test_brute_force.py` | Automated tests for brute-force behavior. |
| `sql_injection_test.py` | SQL injection experiment. |
| `test_sql_injection.py` | Automated tests for SQL injection behavior. |
| `README.md` | Project overview, execution instructions, and limitations. |

## Running the Application
```bash
python3 auth_system.py vulnerable
python3 auth_system.py secure
```
### Demo Accounts (Fictional)

| Username | Password | Role |
|---|---|---|
| gabriel | demo12345 | User |
| frank | admin12345 | Administrator |

## Run Comparison Tests
```bash
python3 -m unittest -v -b
```

The complete automated test suite contains 10 tests:
- Six original authentication and security tests.
- Two brute-force regression tests.
- Two SQL injection regression tests.

All 10 tests passed after integrating both experiments into the main branch.

## Run Brute-Force Experiment
```bash
python3 brute_force_test.py
```

The experiment compares both authentication modes using the same fictional account and a fixed sequence of four password guesses.

- Vulnerable mode: The fourth password guess succeeds because there is no failed-attempt limit.
- Secure mode: The account is locked after three failed attempts, preventing the fourth request from authenticating.
- Control experiment: A fresh secure instance accepts the correct password on the first attempt.

## Run SQL Injection Experiment
```bash
python3 sql_injection_test.py
```

The experiment compares both authentication modes using the same fictional account and SQL injection payload.

- Vulnerable mode: SQL injection bypasses authentication without the correct password.
- Secure mode: Parameterized SQL queries prevent the demonstrated injection attack.
- Control experiments: Both modes reject ordinary incorrect passwords and accept legitimate credentials.

## Features
- Vulnerable: plaintext password storage, no login lockout, missing user/admin permission check, and unsafe SQL query construction that allows SQL injection.
- Secure: salted PBKDF2-HMAC-SHA256 password hashing, minimum password length of eight characters, three-failure lockout within a running session, and login check and role check for admin messages.
- Secure mode uses parameterized SQL queries to treat user input as data rather than executable SQL code.
- Vulnerable mode intentionally inserts user input directly into the login query to demonstrate SQL injection.
- Automated tests verify password storage, valid and invalid login, failed attempt limits, role authorization, password policy, brute-force behavior, and SQL injection behavior.

## Results Summary

| Security Mechanism | Vulnerable Mode | Secure Mode |
|---|---|---|
| Password storage | Plaintext | Salted PBKDF2-HMAC-SHA256 |
| Minimum password length | Not enforced | 8 characters |
| Failed login limit | None | 3 failed attempts |
| Unauthorized admin access | Allowed | Denied |
| Brute-force experiment | Successful | Blocked |
| SQL injection experiment | Successful | Blocked |
| Valid login | Successful | Successful |

All 10 automated tests passed after integrating both attack experiments into the main branch.

## Limitations
- Uses an in-memory SQLite database; accounts reset every launch.
- Failed login tracking resets when restarted; not suitable for deployment.
- CLI examples do not implement web sessions, CSRF protections or network security.
- The CLI login state is a simplified model, not a secure production session mechanism.
- The brute-force experiment uses a small, fixed list of password guesses rather than an exhaustive password search or offline password cracking.
- The SQL injection experiment demonstrates a specific authentication bypass in a controlled local environment, not a comprehensive evaluation of all SQL injection techniques.
- No real user information or actual passwords should be entered. Keep the vulnerable version offline.
