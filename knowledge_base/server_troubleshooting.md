# Server Troubleshooting & HTTP Error Reference Guide

## 1. Diagnosing Server Outages
When a server transitions to `offline` or `unreachable` (100% packet loss, missed heartbeats):
1. **Check Downstream Impact:** Identify dependent microservices (for example, `payment-api` failing with `ConnectionRefusedError` when `redis-cache-01` goes down).
2. **Verify Process vs Host Availability:**
   - If the host responds to ICMP ping but TCP port 6379/5432 refuses connections (`ECONNREFUSED`), the **service daemon crashed** (e.g., OOM kill).
   - If the host fails ICMP ping and ARP/heartbeat fails, suspect **OS panic, VM/hypervisor failure, power loss, or network partition**.
3. **Check Console & Out-of-Band Logs:** Review hypervisor console, `/var/log/messages`, and `dmesg` once access is restored.

---

## 2. HTTP Status Codes in Infrastructure Operations
- **400 Bad Request:** Malformed client payload or headers.
- **401 Unauthorized:** Missing, expired, or invalid authentication token/credentials.
- **403 Forbidden:** Valid credentials, but insufficient RBAC permissions or WAF block.
- **404 Not Found:** Incorrect route or missing resource.
- **429 Too Many Requests:** Rate limiter triggered (often during traffic spikes or credential stuffing).
- **500 Internal Server Error:** Unhandled application exception or backend dependency crash.
- **502 Bad Gateway:** Reverse proxy (Nginx/ALB) received an invalid or closed connection from an upstream application server (common when backend workers crash or restart).
- **503 Service Unavailable:** Upstream service is overloaded, in maintenance mode, or has zero healthy targets in the load balancer pool.
- **504 Gateway Timeout:** Upstream server failed to respond within the proxy timeout window (often caused by database lockups, slow queries, or severe network latency).

---

## 3. Database & Cache Failure Patterns
- **PostgreSQL Connection Pool Exhaustion (`FATAL: remaining connection slots are reserved`):** Occurs when slow queries hold connections open or application instances leak connections. Check `pg_stat_activity` for long-running queries and configure `pgbouncer` pooling.
- **Redis OOM / Crash:** When Redis reaches `maxmemory` without an eviction policy or triggers Linux OOM killer, dependent APIs receive `ConnectionRefusedError` and cascade into HTTP 502/504 errors at the reverse proxy.
