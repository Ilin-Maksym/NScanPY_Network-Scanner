import argparse
import sys

VERSION = "0.1.0"


def parse_ports(port_spec: str) -> list[int]:
  ports: set[int] = set()

  for part in port_spec.split(","):
    token = part.strip()
    if not token:
      raise ValueError("Empty port entry in --ports.")

    if "-" in token:
      bounds = token.split("-")
      if len(bounds) != 2:
        raise ValueError(f"Invalid port range: '{token}'")
      start, end = int(bounds[0]), int(bounds[1])
      if start > end:
        raise ValueError(f"Port range start greater than end: '{token}'")
      for p in range(start, end + 1):
        if not (1 <= p <= 65535):
          raise ValueError(f"Port out of range (1-65535): {p}")
      ports.update(range(start, end + 1))
    else:
      port = int(token)
      if not (1 <= port <= 65535):
        raise ValueError(f"Port out of range (1-65535): {port}")
      ports.add(port)

  return sorted(ports)


def create_parser() -> argparse.ArgumentParser:
  parser = argparse.ArgumentParser(
      prog="nscanpy",
      description="NScanPY: TCP/UDP network and port scanner",
  )

  parser.add_argument(
      "-v",
      "--version",
      action="version",
      version=f"%(prog)s {VERSION}",
      help="Show program version and exit",
  )
  parser.add_argument(
      "target",
      nargs="?",
      default=None,
      help="Target IP address, hostname, or CIDR network (e.g., 192.168.1.1 or 10.42.181.0/24)",
  )
  parser.add_argument(
      "-r",
      "--resolve",
      action="store_true",
      help="Resolve hostnames via reverse DNS for live hosts",
  )
  parser.add_argument(
      "-n",
      "--no-ports",
      action="store_true",
      help="Discover live hosts only and skip port scanning",
  )
  parser.add_argument(
      "-s",
      "--service-detection",
      action="store_true",
      help="Probe open ports to detect running services and banners",
  )
  parser.add_argument(
      "-p",
      "--ports",
      default=None,
      help="Ports to scan (e.g., 22,80,443 or 1-1024; defaults to common ports)",
  )
  parser.add_argument(
      "-P",
      "--protocol",
      type=str.lower,
      choices=["tcp", "udp"],
      default="tcp",
      help="Protocol to scan: tcp or udp (default: tcp)",
  )
  parser.add_argument(
      "-t",
      "--timeout",
      type=float,
      default=2.0,
      help="Socket timeout in seconds (default: 2.0)",
  )
  parser.add_argument(
      "-w",
      "--workers",
      type=int,
      default=100,
      help="Number of concurrent worker threads (default: 100)",
  )

  return parser


def parse_args() -> argparse.Namespace:
  parser = create_parser()
  args = parser.parse_args()

  if not args.target:
    parser.print_help()
    sys.exit(0)

  if args.workers < 1:
    print("Workers must be at least 1.", file=sys.stderr)
    sys.exit(1)

  if args.timeout <= 0:
    print("Timeout must be greater than 0.", file=sys.stderr)
    sys.exit(1)

  if args.ports is not None:
    try:
      args.ports = parse_ports(args.ports)
    except ValueError as e:
      print(f"Invalid port specification: {e}", file=sys.stderr)
      sys.exit(1)

  return args
