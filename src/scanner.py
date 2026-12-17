import socket
import ipaddress
import concurrent.futures
import ssl
import errno

from typing import TypedDict

HOST_DISCOVERY_PORTS = [80, 443, 22, 445, 3389]
DEFAULT_TCP_PORTS = [22, 80, 443, 3389, 135, 445, 1433, 1521, 3306, 5432]
DEFAULT_UDP_PORTS = [53, 67, 68, 123, 161, 162, 514, 518, 520, 530]

COMMON_PORT_SERVICES = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    80: "http",
    110: "pop3",
    135: "msrpc",
    143: "imap",
    443: "https",
    445: "smb",
    1433: "mssql",
    1521: "oracle",
    3306: "mysql",
    3389: "rdp",
    5432: "postgresql",
    6379: "redis",
    8080: "http-proxy",
    8443: "https-alt",
}

CLOSED_ERRNOS = {
    errno.ECONNREFUSED,
    getattr(errno, "WSAECONNREFUSED", 10061),
    111,
}

class HostScanResult(TypedDict):
  hostname: str | None
  ports: list[tuple[int, str, str | None]]

def resolve_targets(target: str) -> list[str]:
  if "/" in target:
    network = ipaddress.ip_network(target, strict=False)
    hosts = [str(ip) for ip in network.hosts()]

    return hosts if hosts else [str(network.network_address)]

  try:
    return [str(ipaddress.ip_address(target))]
  except ValueError:
    return [socket.gethostbyname(target)]

def resolve_hostname(ip: str, timeout: float = 0.5) -> str | None:
  def _lookup() -> str | None:
    try:
      hostname, _, _ = socket.gethostbyaddr(ip)

      return hostname or None
    except (socket.herror, socket.gaierror, OSError):
      return None

  with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
    future = pool.submit(_lookup)

    try:
      return future.result(timeout=timeout)
    except concurrent.futures.TimeoutError:
      return None

def _probe_host_alive(ip: str, timeout: float = 1.0) -> bool:
  for port in HOST_DISCOVERY_PORTS:
    try:
      with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        code = sock.connect_ex((ip, port))

        if code == 0 or code in CLOSED_ERRNOS:
          return True
    except OSError:
      continue

  return False

def discover_hosts(target: str, timeout: float = 1.0, max_workers: int = 100) -> list[str]:
  hosts = resolve_targets(target)
  live_hosts: list[str] = []

  with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
    futures = {
      executor.submit(_probe_host_alive, host, timeout): host
      for host in hosts
    }

    for fut in concurrent.futures.as_completed(futures):
      if fut.result():
        live_hosts.append(futures[fut])

  live_hosts.sort(key=ipaddress.ip_address)

  return live_hosts

def _clean_banner(raw: bytes) -> str:
  text = raw.decode("utf-8", errors="ignore")
  first_line = text.splitlines()[0].strip() if text.splitlines() else ""
  printable = "".join(ch for ch in first_line if ch.isprintable())

  return printable[:80]

def detect_service(ip: str, port: int, protocol: str = "tcp", timeout: float = 2.0) -> str:
  fallback = COMMON_PORT_SERVICES.get(port, "unknown")
  probe_timeout = min(timeout, 1.5)

  if protocol == "udp":
    return fallback

  try:
    with socket.create_connection((ip, port), timeout=probe_timeout) as sock:
      sock.settimeout(probe_timeout)

      if port in (443, 8443):
        try:
          ctx = ssl.create_default_context()
          ctx.check_hostname = False
          ctx.verify_mode = ssl.CERT_NONE

          with ctx.wrap_socket(sock, server_hostname=ip) as tls_sock:
            tls_sock.sendall(f"HEAD / HTTP/1.0\r\nHost: {ip}\r\n\r\n".encode("ascii"))
            data = tls_sock.recv(1024)
            banner = _clean_banner(data)

            return f"https ({banner})" if banner else "https"
        except ssl.SSLError:
          return "ssl/tls"

      if port in (80, 8000, 8080, 8888):
        sock.sendall(f"HEAD / HTTP/1.0\r\nHost: {ip}\r\n\r\n".encode("ascii"))
      else:
        sock.sendall(b"\r\n")

      data = sock.recv(1024)
      banner = _clean_banner(data)

      if banner:
        return f"{fallback} ({banner})"

      return fallback
  except (socket.timeout, OSError):
    return fallback

def tcp_connect(ip: str, port: int, timeout: float = 2.0, service_detection: bool = False) -> tuple[str, int, str, str | None]:
  try:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
      sock.settimeout(timeout)
      code = sock.connect_ex((ip, port))

      if code == 0:
        service = (
            detect_service(ip, port, protocol="tcp", timeout=timeout)
            if service_detection
            else None
        )

        return (ip, port, "open", service)

      if code in CLOSED_ERRNOS:
        return (ip, port, "closed", None)

      return (ip, port, f"filtered (errno={code})", None)
  except socket.timeout:
    return (ip, port, "filtered/timeout", None)
  except OSError as e:
    return (ip, port, f"error: {e}", None)

def udp_probe(ip: str, port: int, timeout: float = 2.0, service_detection: bool = False) -> tuple[str, int, str, str | None]:
  try:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
      sock.settimeout(timeout)
      sock.sendto(b"\x00", (ip, port))
      sock.recvfrom(1024)
      service = (
        detect_service(ip, port, protocol="udp", timeout=timeout)
        if service_detection
        else None
      )

      return (ip, port, "open", service)
  except socket.timeout:
    return (ip, port, "open|filtered", None)
  except ConnectionResetError:
    return (ip, port, "closed", None)
  except OSError as e:
    return (ip, port, f"error: {e}", None)

def scan(target: str, ports: list[int] | None = None, protocol: str = "tcp", timeout: float = 2.0, max_workers: int = 100, scan_ports: bool = True, service_detection: bool = False, resolve_names: bool = False) -> dict[str, HostScanResult]:
  protocol = protocol.lower()

  if protocol not in ("tcp", "udp"):
    raise ValueError("protocol must be 'tcp' or 'udp'")
  if max_workers < 1:
    raise ValueError("max_workers must be at least 1")

  discovery_timeout = min(timeout, 1.0)
  live_hosts = discover_hosts(target, timeout=discovery_timeout, max_workers=max_workers)

  hostnames: dict[str, str | None] = {host: None for host in live_hosts}

  if resolve_names and live_hosts:
    lookup_timeout = min(timeout, 0.5)

    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
      future_to_ip = {
        executor.submit(resolve_hostname, host, lookup_timeout): host
        for host in live_hosts
      }

      for fut in concurrent.futures.as_completed(future_to_ip):
        ip = future_to_ip[fut]
        hostnames[ip] = fut.result()

  results_by_host: dict[str, HostScanResult] = {
      host: {"hostname": hostnames[host], "ports": []}
      for host in live_hosts
  }

  if not scan_ports or not live_hosts:
    return results_by_host

  if ports is None:
    ports = DEFAULT_UDP_PORTS if protocol == "udp" else DEFAULT_TCP_PORTS

  probe_fn = tcp_connect if protocol == "tcp" else udp_probe
  tasks = [(host, port) for host in live_hosts for port in ports]

  with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
    futures = [
      executor.submit(probe_fn, host, port, timeout, service_detection)
      for host, port in tasks
    ]

    for fut in concurrent.futures.as_completed(futures):
      host, port, status, service = fut.result()
      results_by_host[host]["ports"].append((port, status, service))

  for host in results_by_host:
    results_by_host[host]["ports"].sort(key=lambda item: item[0])

  return results_by_host
