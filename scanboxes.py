# fingerprints services
# gets version numbers
# connects to vulnerability database
# make it a really cool cli tool

import argparse
import pyfiglet
import platform
import subprocess
import sys
import json
from concurrent.futures import ThreadPoolExecutor, as_completed
import socket
import time
import errno
import requests
import ipaddress
import datetime
import shutil


def build_box_lines(msg, indent=1, width=None, title=None):
    lines = msg.split("\n")
    space = " " * indent

    if width is None:
        content_width = max(map(len, lines))
        title_width = len(title) if title else 0
        width = max(content_width, title_width)

    result = []
    result.append(f"╔{'═' * (width + indent * 2)}╗")
    if title:
        result.append(f"║{space}{title:<{width}}{space}║")
        result.append(f"║{space}{'-' * width}{space}║")
    result.extend(f"║{space}{line:<{width}}{space}║" for line in lines)
    result.append(f"╚{'═' * (width + indent * 2)}╝")
    return result


def print_boxes_side_by_side(*messages, indent=1, gap=2, titles=None):
    boxes = []
    for i, msg in enumerate(messages):
        title = titles[i] if titles and i < len(titles) else None
        boxes.append(build_box_lines(msg, indent=indent, title=title))

    max_height = max(len(b) for b in boxes)
    separator = " " * gap
    for i in range(max_height):
        row_parts = []
        for b in boxes:
            if i < len(b):
                row_parts.append(b[i])
            else:
                row_parts.append(" " * len(b[0]))
        print(separator.join(row_parts))


ascii_banner = pyfiglet.figlet_format("ScanBoxes")
print_boxes_side_by_side(ascii_banner)


def resolve_target(target):

    try:
        ipaddress.ip_address(target)
        return target, target
    except ValueError:
        pass

    try:
        ip = socket.gethostbyname(target)
        return target, ip
    except socket.gaierror:
        print(f"[!] Could not resolve hostname: {target}")
        sys.exit(1)


def batch_ip_lookup(ip_list):

    url = "http://ip-api.com/batch"

    payload = ip_list

    response = requests.post(url, json=payload, timeout=1.0)

    response.raise_for_status()

    results = response.json()
    return results


def parse_args():
    parser = argparse.ArgumentParser(
        prog="NetInfo",
        description="Advanced port scanner with service detection",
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
    parser.add_argument("--json", action="store_true", help="Export findings to json")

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
                sock.settimeout(1.0)
                raw = sock.recv(1024)
                banner = raw.decode("utf-8", errors="ignore")

                # Strip control chars in one line
                import re

                banner = re.sub(
                    r"[\x00-\x1f\x7f-\x9f]", "", banner
                )  # ASCII control chars
                banner = banner.replace("\n", " ").replace("\r", "")
                banner = " ".join(banner.split()).strip()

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

    original, actual_ip = resolve_target(args.target)
    # see if host responds to ICMP packet
    if not ping(actual_ip):
        print("[!] ICMP ping failed; continuing with TCP scan...")

    try:
        start = time.time()
        open_ports = []

        port_list = parse_ports(args.ports)
        port_string = ""
        banner_string = ""
        status_string = ""
        total_ports = len(port_list)
        ip_lookup = batch_ip_lookup([actual_ip])[0]
        with ThreadPoolExecutor(max_workers=args.threads) as executor:
            future_to_port = {
                executor.submit(
                    scan_port, actual_ip, port, args.timeout, args.grab
                ): port
                for port in port_list
            }
            for future in as_completed(future_to_port):
                port, status, banner = future.result()
                end = time.time()
                length = end - start
                if status == "OPEN":
                    if banner:
                        max_banner_width = (
                            shutil.get_terminal_size().columns - 30
                        )  # Leave room for borders
                        banner_short = (
                            banner[:max_banner_width] + "..."
                            if len(banner) > max_banner_width
                            else banner
                        )
                        port_string += f"{port}\n"
                        status_string += "OPEN\n"
                        banner_string += f"{banner_short}\n"

                    else:
                        port_string += f"{port}\n"
                        status_string += "OPEN\n"
                    open_ports.append([port, status, banner])

        if args.grab:
            print_boxes_side_by_side(
                port_string,
                status_string,
                banner_string,
                titles=["Port", "Status", "Banner"],
            )
        else:
            print_boxes_side_by_side(
                port_string,
                status_string,
                titles=["Port", "Status"],
            )

        end = time.time()
        length = end - start

        print_boxes_side_by_side(
            args.target,
            args.ports,
            actual_ip,
            titles=[
                "Target",
                "Ports",
                "Actual IP",
            ],
        )
        if ip_lookup["status"] != "fail":
            print_boxes_side_by_side(
                ip_lookup["country"],
                ip_lookup["region"],
                ip_lookup["city"],
                titles=["Country", "Region", "City"],
            )

        print_boxes_side_by_side(
            str(len(open_ports)),
            f"{str(round(length, 2))} seconds",
            titles=["Open ports found:", "Took:"],
        )

        # export file here
        if args.json:
            data = {
                "target": args.target,
                "ports": args.ports,
                "actual_ip": actual_ip,
                "ip_lookup": ip_lookup,
                "open_ports": open_ports,
            }

            timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
            with open(f"boxscan-{args.target}_{timestamp}.json", "w") as f:
                json.dump(data, f)

    except KeyboardInterrupt:
        print("\n[!] Scanning interrupted by user")
        sys.exit()
    except socket.gaierror:
        print("\n[!] Hostname Could Not Be Resolved")
        sys.exit()
    except Exception as e:
        print(f"[!] Error: {type(e).__name__}: {e}")
        sys.exit()
