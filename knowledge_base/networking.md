# Network Troubleshooting & DNS Reference Guide

## 1. High Network Latency and Packet Loss
Network latency (round-trip time, RTT) measures how long packets take to travel from source to destination and back. Packet loss occurs when packets fail to reach their destination.

### Common Symptoms and Thresholds
- **Normal Latency:** < 50 ms on regional/datacenter links.
- **Warning Latency:** 80–120 ms.
- **Critical Latency:** > 120 ms (causes sluggish API responses, SSH lag, and upstream timeouts).
- **Packet Loss:** Even 1–2% packet loss degrades TCP throughput dramatically due to retransmissions and congestion-window backoff. > 2% is critical.

### Root Causes
1. **Link Congestion / Bandwidth Saturation:** Heavy backups, DDoS traffic, or unthrottled replication saturating an uplink interface.
2. **Faulty Hardware or Cabling:** Bad SFP transceivers, duplex mismatches, or failing switch ports causing CRC errors and frame drops.
3. **Suboptimal Routing / BGP Flap:** Traffic taking longer paths between regions (e.g., Tokyo-Osaka tunnel degradation).
4. **Firewall / NAT State Table Exhaustion:** Middleboxes dropping packets under high connection rates.

### Read-Only Diagnostic Commands
- `ping -c 10 <target_ip>`: Measure baseline RTT, jitter, and packet loss.
- `traceroute <target_ip>` or `mtr -rw <target_ip>`: Identify the exact hop where latency spikes or packets drop.
- `ip -s link show` or `netstat -i`: Check interface RX/TX errors and dropped packets.
- `ss -s` or `ss -tunap`: Inspect active socket states and TCP retransmissions.

---

## 2. DNS Troubleshooting
Domain Name System (DNS) translates hostnames into IP addresses. DNS failures frequently masquerade as total service outages.

### Common DNS Failure Modes
- **NXDOMAIN:** The domain name does not exist or a DNS record was deleted/misconfigured.
- **SERVFAIL:** Upstream authoritative or recursive DNS server failed to resolve the query (often DNSSEC failure or upstream outage).
- **Timeout:** Port 53 (UDP/TCP) blocked by firewall, unreachable resolver in `/etc/resolv.conf`, or overloaded DNS daemon.
- **Stale Cache / High TTL:** Clients continue routing traffic to an old IP address after failover.

### Diagnostic Commands
- `dig +trace example.local`: Trace full DNS delegation path.
- `nslookup hostname 10.10.0.2`: Test resolution against a specific DNS server.
- `cat /etc/resolv.conf`: Verify configured nameservers and search domains.
- `systemd-resolve --status` (or `resolvectl status`): Inspect local caching resolver state on Linux.

---

## 3. Core IT Infrastructure Concepts
- **OSI Model Layers:** Layer 1 (Physical), Layer 2 (Data Link / ARP / Switches), Layer 3 (Network / IP / Routing), Layer 4 (Transport / TCP & UDP), Layer 7 (Application / HTTP, DNS, SSH).
- **Reverse Proxy (Nginx/HAProxy):** Terminates TLS, buffers client requests, load-balances across backend servers, and returns 502/504 errors when upstream services fail or time out.
- **Keepalive & Connection Pooling:** Reuses TCP connections between proxies, APIs, and databases to avoid ephemeral port exhaustion and handshake overhead.
