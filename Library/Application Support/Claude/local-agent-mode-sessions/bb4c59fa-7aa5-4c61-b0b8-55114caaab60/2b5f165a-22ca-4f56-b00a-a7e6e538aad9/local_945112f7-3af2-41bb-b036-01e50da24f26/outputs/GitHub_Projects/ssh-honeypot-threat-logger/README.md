# SSH Honeypot & Threat Logger

A professional-grade SSH honeypot designed to detect, analyze, and log unauthorized access attempts and credential harvesting attacks.

## Project Overview

This honeypot simulates a vulnerable SSH server to attract and log malicious actors attempting brute-force attacks. It captures connection metadata, failed/successful authentication attempts, and attacker behavior for security research and threat intelligence analysis.

**Purpose**: Educational security research, threat intelligence gathering, and attack pattern analysis.

---

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                    SSH Honeypot Architecture                     │
├─────────────────────────────────────────────────────────────────┤
│                                                                   │
│  ┌──────────────────────────────────────────────────────────┐   │
│  │              SSH Honeypot Server (Port 2222)             │   │
│  │  - Paramiko SSH Protocol Implementation                  │   │
│  │  - Multi-threaded Connection Handler                     │   │
│  │  - Rate Limiting & DDoS Protection                       │   │
│  └───────────────────┬──────────────────────────────────────┘   │
│                      │                                            │
│         ┌────────────┼────────────┐                              │
│         ▼            ▼            ▼                              │
│  ┌────────────┐ ┌────────────┐ ┌────────────┐                  │
│  │  Auth     │ │  Fake      │ │  Threat    │                  │
│  │  Logger   │ │  Shell     │ │  Logger    │                  │
│  │ (user/pw) │ │ (cmd exec) │ │ (JSON logs)│                  │
│  └────────────┘ └────────────┘ └────────────┘                  │
│         │            │            │                              │
│         └────────────┼────────────┘                              │
│                      ▼                                            │
│            ┌──────────────────────┐                             │
│            │  GeoIP Lookup        │                             │
│            │  (ip-api.com/cache)  │                             │
│            └──────────────────────┘                             │
│                      │                                            │
│                      ▼                                            │
│            ┌──────────────────────┐                             │
│            │  Threat Analyzer     │                             │
│            │  - Report Generation │                             │
│            │  - Statistics        │                             │
│            │  - CSV/HTML Export   │                             │
│            └──────────────────────┘                             │
│                      │                                            │
│                      ▼                                            │
│            ┌──────────────────────┐                             │
│            │  Flask Dashboard     │                             │
│            │  - Real-time Stats   │                             │
│            │  - Attack Timeline   │                             │
│            │  - Geographic Map    │                             │
│            └──────────────────────┘                             │
│                                                                   │
└─────────────────────────────────────────────────────────────────┘
```

---

## Features

### Core Honeypot
- **Multi-protocol SSH Server** — Handles concurrent connections with paramiko
- **Realistic SSH Banner** — Simulates various OS banners (Ubuntu, CentOS, etc.)
- **Credential Capture** — Logs all username/password combinations attempted
- **Fake Shell Environment** — Interactive command-line interface with realistic output
  - Supports: `ls`, `pwd`, `whoami`, `uname`, `cat`, `ifconfig`, `ps aux`, etc.
  - Fake filesystem with /etc/passwd, /home, /var logs
  - Command history and environment variables
- **Rate Limiting** — Prevents DoS attacks and limits connection attempts per IP
- **Thread-safe Logging** — Concurrent connection handling with synchronized file writes

### Threat Intelligence
- **Structured JSON Logging** — Machine-readable threat data with timestamps
- **IP Geolocation** — Maps attacker IPs to countries/cities with caching
- **Attack Pattern Analysis** — Frequency analysis, credential intelligence
- **Log Rotation** — Automatic cleanup of old logs
- **Credential Extraction** — Identifies common username/password patterns

### Analysis & Reporting
- **Threat Analyzer** — Generates comprehensive attack reports
  - Top attacking IPs and countries
  - Most common credential combinations
  - Attack timeline visualization
  - Export to CSV and HTML
- **Web Dashboard** — Real-time monitoring with Flask
  - Active connection count
  - Top attackers leaderboard
  - Geographic distribution heatmap
  - Credential frequency analysis

---

## Security Considerations

⚠️ **DISCLAIMER**: This honeypot is designed for authorized security research, education, and threat analysis ONLY. Unauthorized access to computer networks is illegal. Always:

1. **Use on dedicated networks** — Deploy on isolated test networks, not production systems
2. **Obtain proper authorization** — Ensure legal permission before deployment
3. **Monitor responsibly** — Do not use captured credentials for unauthorized access
4. **Secure the honeypot itself** — Use firewalls, secure the host OS, rotate logs
5. **Document everything** — Keep records of all testing and analysis

---

## Installation

### Prerequisites
- Python 3.8+
- pip (Python package manager)
- Docker (optional, for containerized deployment)

### Setup Instructions

1. **Clone and navigate to project**
   ```bash
   cd ssh-honeypot-threat-logger
   ```

2. **Create virtual environment**
   ```bash
   python3 -m venv venv
   source venv/bin/activate  # On Windows: venv\Scripts\activate
   ```

3. **Install dependencies**
   ```bash
   pip install -r requirements.txt
   ```

4. **Generate SSH host keys**
   ```bash
   python keys/generate_keys.py
   ```

5. **Configure the honeypot**
   ```bash
   cp config/config.example.yaml config/config.yaml
   # Edit config/config.yaml to customize settings
   ```

6. **Run the honeypot**
   ```bash
   python -m honeypot.ssh_honeypot --config config/config.yaml
   ```

### Docker Deployment

```bash
docker build -t ssh-honeypot .
docker run -p 2222:2222 -v $(pwd)/logs:/app/logs ssh-honeypot
```

---

## Usage

### Starting the Honeypot

```bash
# Run with default configuration
python -m honeypot.ssh_honeypot

# Run with custom config and port
python -m honeypot.ssh_honeypot --config config/my-config.yaml --port 2222

# Run with debug logging
python -m honeypot.ssh_honeypot --debug
```

### Analyzing Threat Data

```bash
# Generate threat intelligence report
python -m analysis.threat_analyzer --input logs/honeypot.json --output reports/

# Export to CSV
python -m analysis.threat_analyzer --input logs/honeypot.json --format csv

# Generate HTML report
python -m analysis.threat_analyzer --input logs/honeypot.json --format html
```

### Running the Dashboard

```bash
# Start Flask dashboard (default: http://localhost:5000)
python -m analysis.dashboard --log-file logs/honeypot.json

# Custom port and log location
python -m analysis.dashboard --port 8080 --log-file /var/log/honeypot.json
```

### Testing the Honeypot

```bash
# From another terminal, attempt SSH connection
ssh -p 2222 admin@localhost  # Default password: 'admin'
ssh -p 2222 root@localhost   # Default password: 'root'

# Try common credentials (all will fail/succeed per config)
ssh -p 2222 test@localhost
```

---

## Sample Output

### Honeypot Log Entry (JSON)
```json
{
  "timestamp": "2026-04-13T14:32:15.293Z",
  "event_type": "ssh_connection",
  "source_ip": "192.168.1.100",
  "source_port": 54321,
  "username": "admin",
  "password": "12345678",
  "auth_success": false,
  "auth_method": "password",
  "country": "United States",
  "city": "New York",
  "geo_latitude": 40.7128,
  "geo_longitude": -74.0060,
  "connection_duration": 2.45,
  "commands_executed": ["ls -la", "cat /etc/passwd"],
  "ssh_banner": "Ubuntu 20.04.1 LTS (GNU/Linux 5.4.0-42-generic x86_64)"
}
```

### Threat Analysis Report
```
================================================================================
                    SSH HONEYPOT THREAT ANALYSIS REPORT
                            Generated: 2026-04-13
================================================================================

EXECUTIVE SUMMARY
  Total Connections:        1,247
  Unique Source IPs:        342
  Successful Auth Attempts: 23
  Failed Auth Attempts:     1,224
  Countries Represented:    45
  Top Credential Pairs:     4,892

TOP 10 ATTACKING COUNTRIES
  1. China              (456 attacks, 36.6%)
  2. Russia            (234 attacks, 18.8%)
  3. India             (156 attacks, 12.5%)
  4. United States     (89 attacks, 7.1%)
  5. Brazil            (67 attacks, 5.4%)
  ...

TOP 10 ATTACKING IPs
  1. 203.0.113.42      (89 attacks, last: 2026-04-13 14:32:15)
  2. 198.51.100.89     (76 attacks, last: 2026-04-13 14:15:22)
  3. 192.0.2.156       (64 attacks, last: 2026-04-13 12:45:33)
  ...

TOP 20 CREDENTIAL COMBINATIONS
  1. admin:admin                  (267 attempts)
  2. root:root                    (245 attempts)
  3. admin:123456                 (189 attempts)
  4. root:password                (167 attempts)
  5. test:test                    (154 attempts)
  ...

ATTACK TIMELINE (Last 7 Days)
  2026-04-07  ████░░░░░░ 124 attacks
  2026-04-08  ██████░░░░ 167 attacks
  2026-04-09  ████████░░ 198 attacks
  2026-04-10  ██████████ 245 attacks
  2026-04-11  ██████░░░░ 178 attacks
  2026-04-12  ████████░░ 201 attacks
  2026-04-13  ██░░░░░░░░ 87 attacks (in progress)

WORDLIST GENERATION
  Most Common Usernames: admin, root, test, user, oracle, postgres, mysql
  Most Common Passwords: 123456, password, admin, root, 12345678, qwerty

GEOGRAPHIC DISTRIBUTION
  Asia:       487 attacks (39.1%)
  Europe:     234 attacks (18.8%)
  North America: 156 attacks (12.5%)
  South America: 89 attacks (7.1%)
  Africa:      67 attacks (5.4%)
  Oceania:     34 attacks (2.7%)
  Unknown:     80 attacks (6.4%)

================================================================================
```

---

## Project Structure

```
ssh-honeypot-threat-logger/
├── README.md                          # This file
├── requirements.txt                   # Python dependencies
├── Dockerfile                         # Container configuration
├── .gitignore                         # Git exclusions
│
├── config/
│   └── config.example.yaml            # Configuration template
│
├── honeypot/
│   ├── __init__.py
│   ├── ssh_honeypot.py                # Main honeypot server
│   ├── fake_shell.py                  # Shell environment simulator
│   ├── threat_logger.py               # Structured logging module
│   └── geo_lookup.py                  # IP geolocation module
│
├── analysis/
│   ├── __init__.py
│   ├── threat_analyzer.py             # Log analysis & reporting
│   └── dashboard.py                   # Flask web dashboard
│
├── keys/
│   ├── __init__.py
│   ├── generate_keys.py               # SSH key generation script
│   ├── ssh_host_key (generated)
│   └── ssh_host_key.pub (generated)
│
├── logs/                              # Honeypot logs (generated)
│   └── honeypot.json
│
├── reports/                           # Generated threat reports
│   └── threat_report.html
│
└── tests/
    └── test_honeypot.py               # Unit tests
```

---

## Configuration

Edit `config/config.yaml` to customize:

```yaml
honeypot:
  port: 2222                    # Listen port
  host: 0.0.0.0                # Bind address
  timeout: 30                   # Connection timeout (seconds)
  max_auth_attempts: 5          # Failed auth limit
  rate_limit: 10                # Connections per IP per minute

ssh:
  banner: Ubuntu 20.04          # SSH banner string
  host_key_path: keys/ssh_host_key
  enable_shell: true            # Enable fake shell

logging:
  log_file: logs/honeypot.json
  log_level: INFO               # INFO, DEBUG, WARNING
  log_rotation: daily           # daily, weekly, size-based
  max_log_size: 100MB
  retention_days: 90

geolocation:
  enabled: true
  provider: ip-api              # ip-api or maxmind
  cache_file: cache/geoip.json
  cache_ttl_hours: 24
  timeout_seconds: 5

shell:
  enable_interactive: true
  fake_hostname: honeypot-01
  fake_os: Linux 5.4.0
  command_logging: true
  max_command_length: 1000
```

---

## Dependencies

See `requirements.txt` for full list:
- **paramiko** — SSH protocol implementation
- **flask** — Web dashboard
- **requests** — GeoIP API calls
- **pyyaml** — Configuration parsing
- **matplotlib** — Report visualization
- **pandas** — Data analysis

---

## Testing

```bash
# Run unit tests
python -m pytest tests/

# Test honeypot with sample connections
python tests/test_honeypot.py
```

---

## Performance & Scalability

- **Concurrent Connections**: 100+ simultaneous connections
- **Memory Usage**: ~2-5MB per active connection
- **Disk I/O**: Buffered logging (~10KB per connection)
- **CPU**: Minimal, suitable for cloud/VM deployment

---

## Contributing

This is a portfolio project. For improvements, create branches and test thoroughly.

---

## License

MIT License - See LICENSE file for details

**Educational Use Only**: This project is provided for authorized security research, education, and threat analysis purposes. Users are responsible for ensuring legal compliance in their jurisdiction.

---

## Author

Dominic Taylor  
IT Professional | Cybersecurity Degree | Security+ Candidate

---

## References

- [RFC 4252 - SSH Authentication Protocol](https://tools.ietf.org/html/rfc4252)
- [Paramiko Documentation](https://www.paramiko.org/)
- [NIST Cybersecurity Framework](https://www.nist.gov/cyberframework)
- [Honeypot Best Practices](https://www.sans.org/reading-room/whitepapers/)

---

**Last Updated**: 2026-04-13  
**Version**: 1.0.0
