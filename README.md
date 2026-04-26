# SecureShare System

SecureShare System is a Flask-based web application for secure authentication and protected file sharing. The platform is designed to help teams implement and validate core web security controls for account access, upload handling, and owner-restricted file delivery.

## Project Overview

SecureShare System combines user authentication, secure session management, and file sharing workflows in a single backend application. The current implementation emphasizes defensive defaults, clear authorization boundaries, and practical controls against common web threats.

## Features

- User registration and login with hashed password storage (`Werkzeug`)
- Flask-Login integration for authenticated session management
- CSRF-protected authentication and file upload forms
- Owner-only file listing and backend-enforced download authorization
- Strict upload allowlist (`pdf`, `png`, `jpg`, `jpeg`, `txt`)
- File size limit enforcement (5 MB maximum)
- Randomized server-side storage filenames
- SQLite-backed persistence with parameterized queries
- Login rate limiting and lockout tracking
- Security event logging to `instance/security.log`

## Security Focus

SecureShare System is implemented with an OWASP-aligned mindset and focuses on protections for high-impact web risks:

- Broken Access Control: File downloads are validated against the authenticated owner before file access is granted.
- Cryptographic Failures: Passwords are stored as secure hashes; plaintext passwords are never persisted.
- Injection: Database operations use parameterized SQL queries to reduce SQL injection risk.
- Identification and Authentication Failures: Login workflow includes strong validation and rate limiting against repeated failed attempts.
- Security Misconfiguration: Secure cookie flags and strict session settings are enabled by default.
- Cross-Site Scripting (XSS): Input validation and Jinja auto-escaping reduce reflected and stored script injection risk.

## Architecture and Key Files

- `app.py`: App factory, secure Flask configuration, error handlers, and security headers
- `auth.py`: Authentication blueprint (`register`, `login`, `logout`)
- `files.py`: Protected upload, file listing, and file download routes
- `models.py`: SQLite data layer, validation, and lockout logic
- `templates/`: Jinja templates for authentication, dashboard, uploads, and file views
- `static/style.css`: Frontend styling

## Run Locally

1. Install dependencies:

   ```bash
   pip install -r requirements.txt
   ```

2. Set a strong application secret:

   ```bash
   export SECRET_KEY="replace-with-a-random-secret"
   ```

3. Optional for local HTTP-only testing (not for production):

   ```bash
   export SESSION_COOKIE_SECURE=0
   export REMEMBER_COOKIE_SECURE=0
   ```

4. Start the app:

   ```bash
   flask --app app run
   ```

## Security Controls Summary

- Session cookies are configured with `HttpOnly`, `SameSite=Strict`, and secure transport by default.
- Session lifetime is limited and refreshed on authenticated activity.
- Uploads are validated by extension and content checks before storage.
- File authorization checks are enforced server-side to mitigate IDOR-style access.
- Security-relevant events (for example, denied downloads and rate-limit triggers) are logged.

## Validation Notes

Prior security validation confirmed strong handling of SQL injection, XSS, IDOR attempts, and post-logout access checks in tested scenarios. One known hardening area remains `.txt` upload validation, which should be tightened further to reduce acceptance of disguised risky text payloads.
