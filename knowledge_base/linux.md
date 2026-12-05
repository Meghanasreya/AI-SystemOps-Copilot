# Linux Systems & Resource Troubleshooting Guide

## 1. High CPU Utilization
Sustained CPU usage above 85% causes request queueing, high tail latency, and missed health checks.

### Common Causes
- **Runaway Application Threads / Infinite Loops:** A microservice or worker stuck in tight retry loops.
- **Unindexed or Slow Database Queries:** PostgreSQL workers performing sequential scans on large tables.
- **High Context Switching / I/O Wait (`%wa`):** CPU waiting on slow disk or swap thrashing when RAM is exhausted.

### Diagnostic Commands (Read-Only)
- `top` or `htop`: Identify top CPU-consuming PIDs, load average (1m, 5m, 15m), and `%us` vs `%sy` vs `%wa`.
- `mpstat -P ALL 1`: Check per-core CPU saturation (single-threaded bottlenecks show 100% on one core).
- `pidstat -u 1 5`: Track per-process CPU usage over time.
- `ps aux --sort=-%cpu | head -n 15`: Snapshot top CPU consumers.

---

## 2. High Memory Utilization & OOM Killer
When physical RAM and swap become exhausted, the Linux kernel invokes the **Out-Of-Memory (OOM) Killer**, terminating high-memory processes with `SIGKILL` (exit status 9 / `status=9/KILL`).

### Key Indicators
- `dmesg -T | grep -i -E "oom|killed process"`: Confirms kernel OOM termination.
- `systemd` logs showing `Main process exited, code=killed, status=9/KILL`.
- Swap thrashing (`si`/`so` columns high in `vmstat 1`).

### Diagnostic Commands
- `free -h`: Check total, used, free, buff/cache, and available memory (focus on `available`, not `free`).
- `vmstat 1 5`: Observe memory, swap-in/swap-out (`si`/`so`), and runnable process queue (`r`).
- `ps aux --sort=-%mem | head -n 15`: Find top memory consumers (RSS).

---

## 3. Systemd & Service Inspection
- `systemctl status <service>`: Check whether a daemon is active, failed, or restarting.
- `journalctl -u <service> -n 100 --no-pager`: Inspect recent service logs.
- `df -h` and `df -i`: Verify disk space and inode availability (100% full `/var/log` breaks daemons and databases).
- `lsof -i :<port>` or `ss -tulpn`: Verify whether a service is actually listening on its expected TCP/UDP port.
