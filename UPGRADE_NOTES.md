# Upgrade notes for this CyberGuard package

This package is based on the uploaded CyberSecurityMonitor project.

## Files changed
- `app.py`: integrates the new behavior analysis and file integrity checks into security scans; removes the hard-coded database-password fallback.
- `advanced_detection.py`: new process/network behavior and SHA-256 file integrity engine.
- `templates/threats.html` and `static/js/threats.js`: adds the file-integrity baseline control to the Threat Detection page.
- `config.py`: removes the unsafe development secret-key fallback.
- `requirements.txt`: adds Flask-Bcrypt, pip-audit, and Bandit.
- `tests/test_advanced_detection.py`: adds four focused tests.
- `.env.example`, `.gitignore`, `ADVANCED_SECURITY_FEATURES.md`: safe setup and documentation.

## Before running
1. Keep a backup of your existing project outside this package.
2. Keep your old `.env` private. Do not copy its old database password into a shared archive. Because a credential was present in the uploaded archive, rotate the MySQL password and update your private `.env`.
3. Create your local `.env` from `.env.example`, then enter your new MySQL credentials and a long random `SECRET_KEY`.
4. Install dependencies with `python -m pip install -r requirements.txt`.
5. Start the app using your existing start command.

No database schema changes were made by the new features. The file-integrity baseline is stored under Flask's `instance` directory and is created only after the user clicks the baseline button.

The package excludes `.env`, local database files, logs, generated reports, bytecode caches, and `.dist` output. Your existing database and environment settings are not bundled; preserve them locally and back them up securely.
