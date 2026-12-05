# IT Infrastructure & Cybersecurity Incident Response Runbook

## 1. Incident Response Lifecycle (NIST-Aligned)
1. **Preparation:** Maintain baselines, monitoring alerts, backups, and escalation contacts.
2. **Detection & Analysis:** Correlate infrastructure metrics (CPU, memory, latency, packet loss), system logs, and security events. Clearly separate **observed evidence** (timestamps, metrics, exact log lines) from **hypotheses** (possible root causes).
3. **Containment:** Stop the blast radius safely—isolate compromised credentials, rate-limit offending IPs, or drain unhealthy nodes from the load balancer.
4. **Eradication & Recovery:** Fix the root cause (restart crashed daemons after freeing memory, patch vulnerabilities, scale pools), restore service, and monitor stability.
5. **Post-Incident Review:** Document timeline, root cause, MTTR (Mean Time to Recovery), and preventive action items.

---

## 2. Severity Classification Matrix
- **Critical (SEV-1):** Production outage (offline core node), active security compromise/brute-force against privileged accounts, or severe resource exhaustion (>90% CPU/Memory) causing customer-facing 502/504 failures. Immediate escalation required.
- **High (SEV-2):** Severe degradation (packet loss > 2%, latency > 120 ms, repeated auth attacks, frequent application errors). Escalate to on-call SRE/SecOps within 15 minutes.
- **Medium (SEV-3):** Elevated warnings (CPU/Memory 75–85%, isolated slow queries, minor warning spikes) with no immediate outage. Investigate during business hours.
- **Low (SEV-4):** Informational anomalies or minor threshold fluctuations. Monitor and log.

---

## 3. Escalation Guidelines
- **Network Engineering Team:** Escalate when `mtr`/`traceroute` confirms WAN/tunnel packet loss (>2%) or edge gateway degradation.
- **Site Reliability / Platform Team:** Escalate for offline servers, OOM kills, database connection exhaustion, or reverse-proxy 502/504 cascades.
- **Security Operations Center (SOC):** Escalate immediately for external brute-force bursts, off-hours privileged logins, or unauthorized `sudo` attempts.
