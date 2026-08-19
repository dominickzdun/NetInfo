# fingerprints services
# gets version numbers
# connects to vulnerability database
# make it a really cool cli tool

import argparse
import pyfiglet
import platform
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
import socket
import time
import errno


ascii_banner = pyfiglet.figlet_format("NetInfo")
print(ascii_banner)


def parse_args():
    parser = argparse.ArgumentParser(
        prog="NetInfo",
        description="Advanced port scanner with service detection",
        epilog="Example: %(prog)s -p 1-1000 --mode stealth 192.168.1.1",
    )

    parser.add_argument("target", help="Target IP, hostname, or CIDR range")
    parser.add_argument(
        "-p", "--ports", default="1-1024", help="Port range (default: 1-1024)"
    )
    parser.add_argument(
        "--threads", type=int, default=200, help="Concurrent threads (default: 200)"
    )
    parser.add_argument(
        "-t", "--timeout", type=float, default=2.0, help="Connection timeout in seconds"
    )
    parser.add_argument(
        "-g", "--grab", action="store_true", help="Grab service banners"
    )
    # parser.add_argument("-v", "--verbose", action="count", default=0,
    #                    help="Increase verbosity (-v, -vv)")
    return parser.parse_args()


def parse_ports(port_string):
    ports = []
    # CHANGE SO YOU CAN DO LIST AND RANGE/SINGLE PORT EX:1-100,443,999
    # range 1-1024
    if "-" in port_string:
        start, end = port_string.split("-")

        ports = range(int(start), int(end) + 1)

    # list 80,443,8080
    elif "," in port_string:
        ports = [int(port) for port in port_string.split(",")]

    # single port 80
    else:
        ports = [int(port_string)]

    return list(ports)


def ping(host):
    parameter = "-n" if platform.system().lower() == "windows" else "-c"
    command = ["ping", parameter, "1", host]

    response = subprocess.call(
        command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )

    return response == 0


def scan_port(target, port, timeout, grab=False):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

    try:
        sock.settimeout(timeout)
        result = sock.connect_ex((target, port))
        if result != 0:
            if result in (
                errno.ECONNREFUSED,
                errno.ECONNRESET,
            ):
                return port, "CLOSED", None

            return port, "FILTERED", None

        banner = None

        if grab:
            try:
                sock.settimeout(5.0)
                banner = sock.recv(1024).decode("utf-8", errors="ignore").strip()

                if not banner:
                    banner = "(no response)"

            except (TimeoutError, OSError):
                banner = "(no response)"

        return port, "OPEN", banner

    except TimeoutError:
        return port, "FILTERED", None

    except OSError as e:
        return port, "ERROR", str(e)

    finally:
        sock.close()


if __name__ == "__main__":
    args = parse_args()

    print(f"Target: {args.target}")
    print(f"Ports: {args.ports}")

    port_list = parse_ports(args.ports)
    total_ports = len(port_list)

    # see if host responds to ICMP packet
    if not ping(args.target):
        print("[!] ICMP ping failed; continuing with TCP scan...")

    try:
        start = time.time()
        open_ports = []

        with ThreadPoolExecutor(max_workers=args.threads) as executor:
            future_to_port = {
                executor.submit(
                    scan_port, args.target, port, args.timeout, args.grab
                ): port
                for port in port_list
            }
            for future in as_completed(future_to_port):
                port, status, banner = future.result()

                if status == "OPEN":
                    if banner:
                        print(f"[+] {port}/tcp - OPEN - {banner}")
                    else:
                        print(f"[+] {port}/tcp - OPEN")

                    open_ports.append(port)

        end = time.time()
        length = end - start

        print(f"\n[✓] Scan complete: {len(open_ports)} open ports found")
        print(f"Took: {round(length, 2)} seconds")

    except KeyboardInterrupt:
        print("\n[!] Scanning interrupted by user")
        sys.exit()
    except socket.gaierror:
        print("\n[!] Hostname Could Not Be Resolved")
        sys.exit()
    except Exception as e:
        print(f"[!] Error: {type(e).__name__}: {e}")
        sys.exit()
