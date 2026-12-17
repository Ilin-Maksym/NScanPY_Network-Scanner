#!/usr/bin/env python3

import socket
import sys

from src import scan
from src import parse_args

def main() -> None:
  args = parse_args()

  try:
    results_by_host = scan(
        target=args.target,
        ports=args.ports,
        protocol=args.protocol,
        timeout=args.timeout,
        max_workers=args.workers,
        scan_ports=not args.no_ports,
        service_detection=args.service_detection,
        resolve_names=args.resolve,
    )
  except (ValueError, socket.gaierror) as e:
    print(f"Scan failed: {e}", file=sys.stderr)
    sys.exit(1)

  if not results_by_host:
    print("No live hosts found.")

    return

  for host, data in results_by_host.items():
    hostname = data["hostname"]
    label = f"{host} ({hostname})" if hostname else host
    print(f"Host {label} is up")

    for port, status, service in data["ports"]:
      if service:
        print(f"  {port}/{args.protocol} -> {status} ({service})")
      else:
        print(f"  {port}/{args.protocol} -> {status}")

if __name__ == "__main__":
  main()
