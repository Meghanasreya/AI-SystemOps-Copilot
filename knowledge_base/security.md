# Security Monitoring & Authentication Troubleshooting Guide

## 1. Authentication Failure Patterns
Authentication logs are a primary signal for both operational misconfigurations and security threats.

### Multiple Failed Login Attempts & Brute-Force Patterns
- **Pattern:** 5 or more failed login attempts (`ssh_login`, `api_auth`, `web_sso`) from the same source IP within a short window (e.g., 10 minutes), often cycling through common usernames (`root`, `admin`, `ubuntu`, `postgres`, `sysadmin`).
- **Risk:** Credential stuffing, SSH brute-force attacks, or automated scanner probing.
- **Severity Classification:**
  - **Low:** Isolated typo / 1–2 failed logins from a known internal IP.
  - **Medium:** Repeated failures (3–4 attempts) or single anomalous service account failure.
  - **High:** 5–9 failed logins from one external IP or repeated invalid API token attempts.
  - **Critical:** 10+ brute-force attempts targeting privileged accounts (`root`, `admin`), successful login from an unknown external IP off-hours, or unauthorized `sudo` escalation attempts.

---

## 2. Unusual Login Activity & Privilege Escalation
- **Off-Hours External Logins:** Successful password logins at unusual hours (e.g., 02:00–05:00 UTC) from `External` or `Unknown` geolocations require immediate verification with the account owner.
- **Service Account Anomalies:** Non-interactive service accounts (e.g., `svc-backup`, `svc-payments`) should never authenticate via interactive SSH passwords or run unexpected `sudo` commands.
- **API Token Abuse:** Repeated `401 Unauthorized` / invalid bearer token attempts from external IPs indicate either a leaked/expired credential or automated probing.

---

## 3. Defensive Containment & Remediation (Non-Offensive)
1. **Verify Legitimacy:** Confirm with on-call engineers whether maintenance or automated jobs triggered the events.
2. **Restrict Access:** Block malicious external source IPs at the perimeter firewall/security group or enable `fail2ban` / rate limiting.
3. **Harden SSH & Auth:** Disable password-based SSH authentication (`PasswordAuthentication no`), enforce SSH keys + MFA, and disable direct `root` SSH login.
4. **Rotate Credentials:** Immediately revoke and rotate any API tokens or service passwords suspected of compromise.
5. **Preserve Evidence:** Export and hash relevant auth logs before rotating or purging log files.
