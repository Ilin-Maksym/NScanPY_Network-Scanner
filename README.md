# NScanPY

A TCP/UDP network and port scanner written in Python. NScanPY supports CIDR subnet expansion, live host discovery, reverse-DNS hostname lookup, concurrent port scanning, and lightweight service/banner detection.

> **Authorized Use Only:** Only run NScanPY against networks, IP addresses, and systems you own or have explicit permission to test.

---

## Features

* **Nmap-Style CLI:** Scan a single IP address, hostname, or CIDR block directly (`nscanpy 192.168.1.2` or `nscanpy 192.168.1.0/24`), or run `nscanpy` with no target to view the help menu.
* **Host Discovery:** Identifies live hosts before scanning ports, or runs host-discovery-only mode with `-n` / `--no-ports`.
* **Reverse-DNS Resolution:** Optional `-r` / `--resolve` flag resolves hostnames for live hosts using a short timeout so unresponsive PTR records do not stall scans.
* **TCP & UDP Port Scanning:** Supports `-P tcp` (default) and `-P udp`, accepting individual ports, comma-separated lists, and ranges (`-p 22,80,443` or `-p 1-1024`).
* **Service & Banner Detection:** Optional `-s` / `--service-detection` flag probes open ports to identify running services and capture banners or HTTP/TLS headers.
* **Configurable Concurrency & Timeouts:** Control thread pool size (`-w`) and socket timeouts (`-t`).

---

## Project Structure

```text
scanner/
├── .gitignore
├── main.py
├── pyproject.toml
├── README.md
└── src/
    ├── __init__.py
    ├── arg_parser.py
    └── scanner.py
```

---

## Installation

### Recommended: Install in Editable Mode with `pipx`

From the repository root:

```bash
pipx install -e .
```

Editable mode links `nscanpy` directly to your local source folder, so edits to `main.py` or `src/*.py` take effect immediately without reinstalling. If you modify `pyproject.toml`, reinstall with:

```bash
pipx install --force -e .
```

### Alternative: Run Directly with Python

No third-party dependencies are required (Python 3.10+ standard library only):

```bash
python3 main.py 192.168.1.2
```

---

## Usage

```text
usage: nscanpy [-h] [-v] [-r] [-n] [-s] [-p PORTS] [-P {tcp,udp}]
               [-t TIMEOUT] [-w WORKERS]
               [target]
```

### Options

| Flag     | Long Flag             | Default           | Description                                                           |
| :------- | :-------------------- | :---------------- | :-------------------------------------------------------------------- |
| `target` | —                     | `None`            | Target IP address, hostname, or CIDR network (prints help if omitted) |
| `-v`     | `--version`           | —                 | Show program version and exit                                         |
| `-r`     | `--resolve`           | `False`           | Resolve hostnames via reverse DNS for live hosts                      |
| `-n`     | `--no-ports`          | `False`           | Discover live hosts only and skip port scanning                       |
| `-s`     | `--service-detection` | `False`           | Probe open ports to detect running services and banners               |
| `-p`     | `--ports`             | Protocol defaults | Ports to scan (e.g., `22,80,443`, `1-1024`, or `22,80-85`)            |
| `-P`     | `--protocol`          | `tcp`             | Protocol to scan (`tcp` or `udp`)                                     |
| `-t`     | `--timeout`           | `2.0`             | Socket timeout in seconds                                             |
| `-w`     | `--workers`           | `100`             | Number of concurrent worker threads                                   |

### Default Ports

* **TCP (`-P tcp`):** `22, 80, 443, 3389, 135, 445, 1433, 1521, 3306, 5432`
* **UDP (`-P udp`):** `53, 67, 68, 123, 161, 162, 514, 518, 520, 530`

---

## Examples

```bash
# Display the help menu
nscanpy

# Check installed version
nscanpy -v

# Scan a single host using default TCP ports
nscanpy 192.168.1.2

# Scan specific ports with reverse-DNS lookup and service/banner detection
nscanpy 192.168.1.2 -p 22,80,443,8080 -r -s

# Discover live hosts and resolve hostnames across a subnet without scanning ports
nscanpy 192.168.1.0/24 -n -r

# Scan a subnet with 200 worker threads and a 1.0s socket timeout
nscanpy 192.168.1.0/24 -p 22,80,443 -w 200 -t 1.0

# Run a UDP scan on DNS and NTP ports
nscanpy 192.168.1.2 -P udp -p 53,123
```

---

## Notes & Limitations

* **Host Discovery:** Unprivileged TCP connect discovery probes common ports (`80, 443, 22, 445, 3389`) and marks hosts that return either an open connection or `Connection Refused` as alive. Hosts
behind firewalls that silently drop all TCP packets may not be detected.
* **UDP Scanning:** Unprivileged UDP probes without protocol-specific payloads report `open|filtered` when no UDP reply or ICMP port-unreachable error is received before the timeout expires.
* **Reverse DNS:** Hostname lookup (`-r`) relies on system/network PTR records; local devices without DNS PTR entries will still display their IP address without failing.

## Area for Improvements

* **Automated Unit Tests:** Add test coverage for `parse_ports`, `resolve_targets`, and `scan` using `unittest` or `pytest`.
* **Export Formats:** Support saving scan results to structured formats such as JSON, CSV, or plain text (`-o` / `--output`).
* **Protocol-Specific UDP Payloads:** Send tailored probes (e.g., DNS queries, NTP packets) to reduce `open|filtered` ambiguity on UDP scans.
* **Local Name Resolution Fallbacks:** Integrate optional mDNS/NetBIOS lookups for LAN hosts that lack reverse-DNS PTR records.
* **IPv6 Support:** Extend `resolve_targets` and socket handling to support IPv6 addresses and CIDR blocks.
* **Progress Indicator & Verbosity:** Add a progress bar or `-q` / `--quiet` and `-V` / `--verbose` modes for large subnet scans.

---

## Conclusion

NScanPY provides a lightweight, zero-dependency foundation for learning network reconnaissance concepts and performing quick TCP/UDP discovery from the command line. Its modular architecture and
editable `pipx` setup make it easy to run anywhere and straightforward to extend with new probes, output formats, and tests.

---

## License

This project is licensed under the MIT License — see the `LICENSE` file for details (or add one to the repository root if distributing publicly).
