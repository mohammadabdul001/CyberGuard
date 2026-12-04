# CyberGuard advanced defensive monitoring

## What was added

- **Process behavior signals:** flags executables launched from common writable/temp/download locations.
- **Process identity checks (Windows):** flags well-known Windows core process names when their executable path is outside the normal Windows system directories. This is a review signal, not proof of malware.
- **Outbound connection fan-out:** flags a process with established connections to 12 or more distinct public IP addresses in one scan. Browsers, sync clients, and security software can legitimately do this.
- **File integrity monitoring:** optional SHA-256 monitoring for files you explicitly configure. Baselines are created only when a signed-in user clicks the baseline button. Changes and missing files become Threat Center alerts.

These checks complement the operating-system firewall. They do not replace antivirus/EDR, patching, backups, least privilege, MFA, or secure configuration, and they cannot guarantee detection of every attack.

## Configure file integrity monitoring

1. Copy `.env.example` to `.env` (do not overwrite an existing working `.env`).
2. Set `CYBERGUARD_MONITORED_FILES` to absolute paths of important files, separated by semicolons.
   - Windows example: `CYBERGUARD_MONITORED_FILES=C:\\MyApp\\config.ini;C:\\MyApp\\settings.json`
   - Linux example: `CYBERGUARD_MONITORED_FILES=/etc/ssh/sshd_config;/etc/hosts`
3. Restart CyberGuard and open **Threat Detection**.
4. Verify the selected files are trusted and unchanged, then click **Create Approved Baseline**.
5. Run a threat scan later. Changed, newly configured, or missing files appear as File Integrity alerts.

The baseline is stored locally under Flask's `instance` directory. Back it up securely. If the baseline file is lost, create a new one only after re-verifying the monitored files.

Limits: up to 50 configured files; each file must be a regular non-symlink file no larger than 25 MiB. Files that cannot be read are reported as errors. The tool does not automatically repair, delete, quarantine, terminate, or block anything.

## Security setup checklist

- Keep `.env`, database files, reports, logs, and the `instance` directory private.
- Rotate any database password or API key that has ever been included in a shared archive.
- Use a dedicated MySQL account with only the permissions the application needs; avoid using the MySQL root account.
- Use a long random `SECRET_KEY`.
- Keep `FLASK_DEBUG=false`; deploy behind HTTPS with `COOKIE_SECURE=true` in production.
- Keep dependencies updated and run `pip-audit` and Bandit.
- Run the monitor with only the OS permissions required. Higher privileges can expose more telemetry but also increase risk.
- Review alerts before taking action. A detection is an indicator, not a verdict.

## Important limitations

This is a defensive monitoring project, not a commercial EDR. It does not inspect encrypted payloads, guarantee malware detection, perform kernel-level monitoring, or automatically enforce firewall policy. Avoid claiming that the project is "unhackable" or "unpredictable"; describe it as layered, behavior-aware monitoring with explainable alerts.
