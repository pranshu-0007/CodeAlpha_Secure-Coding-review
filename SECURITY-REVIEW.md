# Secure Coding Review

## Scope
- Language: Python
- Application: `app.py`
- Analysis performed: manual line review and static analysis
- Date: 2026-12-27

## Summary

| # | Severity | File | Lines | Vulnerability | Confidence |
|---|----------|------|-------|---------------|------------|
| 1 | 🔴 CRITICAL | app.py | 7-9 | SQL injection enables authentication bypass | 10/10 |
| 2 | 🟠 HIGH | app.py | 7-9 | Plaintext password query/storage risk | 9/10 |
| 3 | 🟠 HIGH | app.py | 16-16 | Password entered through an echoing stdin prompt | 8/10 |
| 4 | 🟡 MEDIUM | app.py | Login flow | No brute-force or login-throttling protection | 8/10 |

## Detailed Findings

### 1. SQL injection (CWE-89)

The original code concatenated untrusted username and password values into a SQL statement and executed it. A crafted username such as `' OR 1=1 -- ` could bypass authentication.

**Remediation:** Use a parameterized `SELECT` that binds the username separately. The updated code uses `?` placeholders.

### 2. Plaintext password handling (CWE-522)

The original query compared credentials in SQL and provided no evidence of password hashing. Password secrets were not protected with a password-specific KDF.

**Remediation:** Store only a salted Scrypt password hash, then verify the candidate password using constant-time comparison. The updated code uses `hashlib.scrypt` and `hmac.compare_digest`.

### 3. Password prompt disclosure (CWE-200)

The original `input()` call echoed entered passwords in terminals.

**Remediation:** The application uses `getpass.getpass()` in an interactive terminal, where input is hidden. In non-interactive sessions, it warns that input will be visible and falls back to `input()` rather than hanging. Use an interactive terminal whenever possible.

### 4. Missing brute-force protection (CWE-307)

The original login loop was not shown to enforce retry limits, delays, or account lockout.

**Remediation:** For a production service, enforce per-account and per-source throttling, use exponential backoff or managed account lockout, and log alerts for repeated failures.

## Secure Coding Best Practices

- Always parameterize SQL statements; never concatenate untrusted values.
- Store passwords with Argon2id or a strong Scrypt configuration, never plaintext or unsalted hashes.
- Avoid echoing passwords and treat secrets as sensitive data in logs and traces.
- Limit and monitor authentication attempts.
- Open SQLite resources with context managers and fail safely.
- Use HTTPS and server-side authorization controls for real network applications.
- Add automated security tests and run static analysis during CI.

## Verification

The application should be tested with:

```powershell
python -m compileall -q app.py
python -m bandit app.py
```
