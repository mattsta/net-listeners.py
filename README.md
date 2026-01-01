# net-listeners.py

Fast, colorized display of listening network sockets with their owning processes.

I originally wrote this [a while ago](https://github.com/mattsta/netmatt) where this could operate if you added a custom linux kernel module exposing a new `pid_inode_map` proc entry (because by default linux thinks you have to be root to read pid to inode usage mappings), but this is a cleaned up modern single-purpose version with more expanded features and still with reasonable performance and it works fine without any extra kernel permissions or modules being added (though it has to run as root still for default linux `/proc` permission issues).

## Overview

`net-listeners.py` parses `/proc/net/*` and `/proc/*/fd/*` directly to show which processes are listening on which ports. It's a lightweight alternative to `netstat`, `ss`, or `lsof` with better output formatting and additional features for security auditing.

**Key features:**

- Colorized output (red = exposed, blue = local-only)
- Compact mode aggregates duplicate workers (e.g., "24x nginx: worker")
- Security audit mode to detect unexpected listeners
- Baseline/diff mode to track changes over time
- Multiple output formats (table, JSON, CSV, Prometheus)
- Fast: ~100ms execution time

## Requirements

- Python 3.10+
- Linux (uses `/proc` filesystem)
- Root access (to read all process file descriptors)

## Installation

```bash
# Copy to system path
sudo cp net-listeners.py /usr/local/bin/
sudo chmod 755 /usr/local/bin/net-listeners.py

# Optional: enable passwordless sudo for non-root users
echo "ALL ALL = (root) NOPASSWD: /usr/local/bin/net-listeners.py" | \
    sudo tee /etc/sudoers.d/net-listeners
```

## Quick Start

```bash
# Basic usage - show all listeners
sudo net-listeners.py

# Compact mode with user column (recommended for servers)
sudo net-listeners.py -cu

# Show only exposed (non-local) listeners
sudo net-listeners.py --exposed

# Watch mode - continuous monitoring
sudo net-listeners.py --watch

# show all relevant listeners, connections, system users, and systemd units
sudo net-listeners.py --all -cu -cU
```

## Usage

```
net-listeners.py [OPTIONS]
```

### Output Formats

| Option         | Description                                               |
| -------------- | --------------------------------------------------------- |
| _(default)_    | Colorized table output                                    |
| `--json`       | JSON format                                               |
| `--csv`        | CSV format                                                |
| `--prometheus` | Prometheus metrics (for node_exporter textfile collector) |

### Filtering Options

| Option                | Short | Description                                         |
| --------------------- | ----- | --------------------------------------------------- |
| `--port PORTS`        | `-p`  | Filter by port(s), comma-separated (e.g., `80,443`) |
| `--port-range RANGES` | `-r`  | Filter by port range(s) (e.g., `1-1024,8000-9000`)  |
| `--privileged`        |       | Show only privileged ports (< 1024)                 |
| `--proto PROTOS`      |       | Filter by protocol: `tcp`, `udp`, `tcp6`, `udp6`    |
| `--process REGEX`     | `-P`  | Filter by process name (regex)                      |
| `--exposed`           | `-e`  | Show only world-accessible listeners                |
| `--local`             | `-l`  | Show only local-only listeners (127.x, ::1, etc.)   |
| `--ipv4`              | `-4`  | Show only IPv4 listeners                            |
| `--ipv6`              | `-6`  | Show only IPv6 listeners                            |

### Display Options

| Option        | Short | Description                                 |
| ------------- | ----- | ------------------------------------------- |
| `--all`       | `-a`  | Show all connections (LISTEN + ESTABLISHED) |
| `--first-pid` |       | Show only the first PID for each listener   |
| `--compact`   | `-c`  | Aggregate duplicate worker processes        |
| `--show-user` | `-u`  | Show the user/owner column                  |
| `--show-unit` | `-U`  | Show the systemd unit name                  |
| `--no-color`  |       | Disable colorized output                    |
| `--sort MODE` | `-s`  | Sort: `pid`, `local`, `public`, `port`      |

### Monitoring

| Option          | Short | Description                                       |
| --------------- | ----- | ------------------------------------------------- |
| `--watch [SEC]` | `-w`  | Continuous monitoring (default: 2 second refresh) |

### Security Audit

| Option                    | Description                                      |
| ------------------------- | ------------------------------------------------ |
| `--audit PORTS`           | Warn on listeners not in allowed ports list      |
| `--audit-exposed PORTS`   | Warn on exposed listeners not in allowed list    |
| `--audit-processes NAMES` | Warn on listeners from unexpected processes      |
| `--audit-exit-code`       | Exit code 1 if violations found (for CI/scripts) |

### Baseline/Diff

| Option                 | Description                              |
| ---------------------- | ---------------------------------------- |
| `--save-baseline FILE` | Save current state to JSON baseline file |
| `--diff FILE`          | Compare current state against baseline   |
| `--diff-exit-code`     | Exit code 1 if differences found         |

## Examples

### Basic Display

```bash
# All listeners with compact output and user column
sudo net-listeners.py -cu

# Output:
# Proto Listening                 User     PID Command
# tcp   0.0.0.0:22                root     892 sshd: /usr/sbin/sshd
# tcp   0.0.0.0:25                root    1204 master
# tcp   0.0.0.0:443               root    (24x) nginx: worker process
# tcp   127.0.0.1:5432            postgres 945 postgres
```

### Filtering

```bash
# Only web ports
sudo net-listeners.py -p 80,443,8080

# Only privileged ports exposed to the world
sudo net-listeners.py --privileged --exposed

# Only nginx processes
sudo net-listeners.py -P nginx

# Only TCP (no UDP)
sudo net-listeners.py --proto tcp,tcp6
```

### Security Auditing

```bash
# Warn if anything besides SSH, HTTP, HTTPS is listening
sudo net-listeners.py --audit 22,80,443

# Warn if unexpected ports are exposed (local listeners OK)
sudo net-listeners.py --audit-exposed 22,80,443

# CI/CD check - fail if unexpected listeners
sudo net-listeners.py --audit 22,80,443 --audit-exit-code || alert "Unexpected listener!"
```

### Baseline/Diff (Change Detection)

```bash
# Save known-good state
sudo net-listeners.py --save-baseline /etc/listeners-baseline.json

# Later: check for changes
sudo net-listeners.py --diff /etc/listeners-baseline.json

# Output:
# Baseline Comparison:
# NEW listeners (not in baseline):
#   + tcp   0.0.0.0:4444 (nc)
#
# REMOVED listeners (no longer present):
#   - tcp   0.0.0.0:3306 (mysqld)
#
# Summary: +1 new, -1 removed

# In cron/CI - alert on changes
sudo net-listeners.py --diff /etc/listeners-baseline.json --diff-exit-code
```

### Prometheus Integration

```bash
# Generate metrics for node_exporter textfile collector
sudo net-listeners.py --prometheus > /var/lib/prometheus/node-exporter/listeners.prom

# Metrics produced:
# net_listener_info{protocol="tcp",ip="0.0.0.0",port="443",process="nginx",...} 1
# net_listener_privileged{protocol="tcp",ip="0.0.0.0",port="443",...} 1
# net_listener_exposed{protocol="tcp",ip="0.0.0.0",port="443",...} 1
```

### Continuous Monitoring

```bash
# Watch with default 2-second refresh
sudo net-listeners.py --watch

# Watch with 5-second refresh, compact mode
sudo net-listeners.py -w 5 -cu
```

## Output Colors

| Color  | Meaning                                            |
| ------ | -------------------------------------------------- |
| Red    | Exposed to network (bound to 0.0.0.0 or public IP) |
| Blue   | Local-only (127.x.x.x, ::1, private ranges)        |
| Yellow | Established connections (with `--all`)             |
| Bold   | Header row                                         |

## How It Works

1. **Parse `/proc/net/{tcp,udp,tcp6,udp6}`** - Get all listening sockets with inodes
2. **Glob `/proc/[0-9]*/fd/*`** - Single fast glob to find socket→PID mappings
3. **Read `/proc/{pid}/{cmdline,status,cgroup}`** - Get process details (batched, cached)
4. **Format and display** - With colors, sorting, aggregation as requested

### Performance

The script is optimized for speed (~100ms typical execution):

- Single `glob.iglob()` call instead of nested directory iteration
- `@lru_cache` for service name lookups
- Batched process info reads (each PID read only once)
- Pre-compiled regex patterns
- Lazy imports for optional features (json, csv, signal, time)

## Use Cases

### Server Hardening

```bash
# Add to login script to show listeners on SSH login
echo 'sudo /usr/local/bin/net-listeners.py -cu --sort local' >> /etc/profile.d/listeners.sh
```

### CI/CD Security Gate

```bash
# In deployment pipeline - fail if unexpected listeners appear
net-listeners.py --audit-exposed 22,80,443 --audit-exit-code
```

### Incident Response

```bash
# Quick check for suspicious listeners
sudo net-listeners.py --exposed --sort port

# Compare against known baseline
sudo net-listeners.py --diff /etc/baseline.json
```

### Monitoring Integration

```bash
# Cron job to update Prometheus metrics
*/5 * * * * root /usr/local/bin/net-listeners.py --prometheus > /var/lib/prometheus/listeners.prom
```

## Comparison with Other Tools

| Feature           | net-listeners.py | ss    | netstat | lsof   |
| ----------------- | ---------------- | ----- | ------- | ------ |
| Colorized output  | Yes              | No    | No      | No     |
| Compact/aggregate | Yes              | No    | No      | No     |
| Security audit    | Yes              | No    | No      | No     |
| Baseline diff     | Yes              | No    | No      | No     |
| JSON output       | Yes              | Yes   | No      | Yes    |
| Prometheus output | Yes              | No    | No      | No     |
| Speed             | ~100ms           | ~50ms | ~200ms  | ~500ms |

## Development

### Architecture

```
ProcNetParser          - Parse /proc/net/* files
FdInodeMapper          - Map inodes to PIDs via /proc/*/fd/*
ListenerScanner        - Orchestrate scanning
ListenerFilter         - Apply user filters
ListenerAnalyzer       - Aggregate for compact mode
TableFormatter         - Colorized table output
JsonFormatter          - JSON output
CsvFormatter           - CSV output
PrometheusFormatter    - Prometheus metrics
SecurityAuditor        - Audit mode
BaselineManager        - Save/load/diff baselines
WatchMode              - Continuous monitoring
```

### Design Goals

1. **Fast** - Minimize syscalls, use bulk operations, cache lookups
2. **Readable output** - Colors, alignment, aggregation for human consumption
3. **Scriptable** - JSON/CSV output, exit codes for CI integration
4. **Self-contained** - Single file, no external dependencies
5. **Modern Python** - Type hints, dataclasses, enums, pathlib

### Running Tests

```bash
# Syntax check
python3 -m py_compile net-listeners.py

# Basic functionality (as root)
sudo ./net-listeners.py
sudo ./net-listeners.py -cu
sudo ./net-listeners.py --json | python3 -m json.tool
```

## See Also

- `ss(8)` - socket statistics
- `netstat(8)` - network statistics
- `lsof(8)` - list open files
- `/proc/net/tcp` - kernel documentation
