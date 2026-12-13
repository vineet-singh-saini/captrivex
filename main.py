
import argparse
import hashlib
import json
import sys
from pathlib import Path
import textwrap
from analyzer import analyze_traffic
from detections import detect_port_scans,detect_nxdomain_bursts,detect_rst_bursts,detect_repeated_syn,detect_host_sweeps
from parser import read_packets

CYAN = "\033[96m"
RESET = "\033[0m"



AUTHOR = "Vineet Singh Saini"

def print_banner():
    """Display the CAPTRIVEX terminal startup banner."""

    logo = r"""
  ____      _      ____    _____   ____    ___  __     __  _____  __  __
 / ___|    / \    |  _ \  |_   _| |  _ \  |_ _| \ \   / / | ____| \ \/ /
| |       / _ \   | |_) |   | |   | |_) |  | |   \ \ / /  |  _|    \  /
| |___   / ___ \  |  __/    | |   |  _ <   | |    \ V /   | |___   /  \
 \____| /_/   \_\ |_|       |_|   |_| \_\ |___|    \_/    |_____| /_/\_\
"""

    line = "=" * 76

    print()
    print(f"{CYAN}{line}{RESET}")
    print(f"{CYAN}{logo}{RESET}")
    print(f"{CYAN}{'-' * 76}{RESET}")

    print("  OFFLINE NETWORK FORENSICS & ANOMALY DETECTION")
    print()
    print(f"{CYAN}  [ CAPTURE ] ---- [ ANALYZE ] ---- [ DETECT ]{RESET}")
    print()
    print("  Version    : 1.0")
    print("  Engine     : Python / Scapy")
    print("  Interface  : Command Line")
    print("  Mode       : Offline PCAP Analysis")
    print(f"  Developer  : {AUTHOR}")

    print(f"{CYAN}{line}{RESET}")
    print(f"{CYAN}  [*] Every packet leaves a trace.{RESET}")
    print()



def filter_packets(packets, protocol=None):
    filtered = []

    for packet in packets:
        if protocol is None or packet['protocol'] == protocol:
            filtered.append(packet)

    return filtered





def capture_hash(file_path):

    digest = hashlib.sha256()
    with file_path.open("rb") as capture:
        while True:
            chunk = capture.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def print_counts(title, counts):
    print(f"\n{title}")
    print("-" * 45)
    if not counts:
        print("No data")
    for name, count in counts.items():
        print(f"{str(name):<30} {count:>8}")




def inspect_packet(packet):
    print("\n" + "=" * 55)
    print("           CAPTRIVEX - PACKET INSPECTOR")
    print("=" * 55)

    print("\n[+] PACKET INFORMATION")
    print("-" * 55)
    print(f"Packet Number    : {packet['number']}")
    print(f"Timestamp        : {packet['time_utc']}")
    print(f"Packet Size      : {packet['size']} bytes")

    print("\n[+] NETWORK LAYER")
    print("-" * 55)
    print(f"Source IP        : {packet['source_ip'] or 'N/A'}")
    print(f"Destination IP   : {packet['destination_ip'] or 'N/A'}")

    print("\n[+] TRANSPORT LAYER")
    print("-" * 55)
    print(f"Protocol         : {packet['protocol']}")

    if packet["protocol"] in ("TCP", "UDP"):
        print(f"Source Port      : {packet['source_port']}")
        print(f"Destination Port : {packet['destination_port']}")

    if packet["protocol"] == "TCP":
        print(f"TCP Flags        : {packet['tcp_flags']}")

    if packet["dns_type"] is not None:
        print("\n[+] DNS INFORMATION")
        print("-" * 55)
        print(f"Message Type     : {packet['dns_type']}")
        print(f"Domain           : {packet['dns_domain']}")

        if packet["dns_type"] == "response":
            print(f"Response Code    : {packet['dns_rcode']}")


    if packet["protocol"] == "ICMP":
        print("\n[+] ICMP INFORMATION")
        print("-" * 55)

        icmp_names = {
            0: "Echo Reply",
            3: "Destination Unreachable",
            8: "Echo Request",
            11: "Time Exceeded"
        }

        icmp_type = packet["icmp_type"]
        message = icmp_names.get(icmp_type, "Other")

        print(f"ICMP Type : {icmp_type} ({message})")
        print(f"ICMP Code : {packet['icmp_code']}")

    if packet["protocol"] == "ARP":
        print("\n[+] ARP INFORMATION")
        print("-" * 55)

        operation = "Request" if packet["arp_op"] == 1 else (
            "Reply" if packet["arp_op"] == 2 else "Other"
        )

        print(f"Operation  : {operation}")
        print(f"Sender IP  : {packet['arp_sender_ip']}")
        print(f"Target IP  : {packet['arp_target_ip']}")
        print(f"Sender MAC : {packet['arp_sender_mac']}")
        print(f"Target MAC : {packet['arp_target_mac']}")



    print("\n[+] Packet inspection completed.\n")




def print_traffic_summary(summary):
    total = summary["total_packets"]

    def heading(number, title):
        print(f"\n{CYAN}[{number}] {title}{RESET}")
        print(f"{CYAN}{'-' * 50}{RESET}")

    def print_table(number, title, data, column="ADDRESS"):
        heading(number, title)
        print(f"  {column:<30} PACKETS")

        if not data:
            print("  No data available")
            return

        for name, count in data.items():
            print(f"  {str(name):<30} {count:>7}")

    print(f"\n{CYAN}{'=' * 50}")
    print("       CAPTRIVEX / TRAFFIC ANALYSIS")
    print(f"{'=' * 50}{RESET}")

    heading("01", "CAPTURE OVERVIEW")
    print(f"  Packets analyzed  : {total:,}")
    print(f"  Captured bytes    : {summary['total_bytes']:,}")
    print(f"  Capture duration  : {summary['duration_seconds']} seconds")

    heading("02", "PROTOCOL DISTRIBUTION")

    for protocol, count in summary["protocols"].items():
        percentage = (count / total * 100) if total else 0
        filled = round(percentage / 5)
        bar = "#" * filled + "." * (20 - filled)

        print(
            f"  {protocol:<7} {count:>4}  "
            f"{CYAN}[{bar}]{RESET} {percentage:>5.1f}%"
        )

    print_table(
        "03", "TOP SOURCE ADDRESSES",
        summary["top_source_ips"]
    )

    print_table(
        "04", "TOP DESTINATION ADDRESSES",
        summary["top_destination_ips"]
    )

    print_table(
        "05", "MOST TARGETED PORTS",
        summary["top_destination_ports"],
        column="PORT"
    )

    print_table(
        "06", "MOST QUERIED DOMAINS",
        summary["top_domains"],
        column="DOMAIN"
    )

    heading("07", "DNS & TCP STATISTICS")
    print(f"  DNS Queries       : {summary['dns_queries']}")
    print(f"  DNS Responses     : {summary['dns_responses']}")
    print(f"  NXDOMAIN Responses: {summary['nxdomain_responses']}")
    print(f"  TCP SYN Packets   : {summary['tcp_syn_packets']}")
    print(f"  TCP RST Packets   : {summary['tcp_rst_packets']}")

    heading("08", "ICMP & ARP STATISTICS")
    print(f"  ICMP Echo Requests: {summary.get('icmp_echo_requests', 0)}")
    print(f"  ICMP Echo Replies : {summary.get('icmp_echo_replies', 0)}")
    print(f"  ARP Requests      : {summary.get('arp_requests', 0)}")
    print(f"  ARP Replies       : {summary.get('arp_replies', 0)}")

    print(f"\n{CYAN}{'-' * 50}")
    print("[+] Traffic analysis completed.")
    print(f"{'-' * 50}{RESET}\n")





def print_security_findings(findings):
    print(f"\n{CYAN}{'=' * 50}")
    print("       CAPTRIVEX / SECURITY DETECTION REPORT")
    print(f"{'=' * 50}{RESET}")

    print(f"\n  Total security findings : {len(findings)}")

    if not findings:
        print("\n  [+] No configured detection rules matched.")
        return

    for number, finding in enumerate(findings, start=1):
        print(f"\n{CYAN}[{number:02}] {finding['title'].upper()}")
        print(f"{'-' * 50}{RESET}")

        print(f"  Severity          : {finding['severity'].upper()}")

        if "source_ip" in finding:
            print(f"  Source IP         : {finding['source_ip']}")

        if "destination_ip" in finding:
            print(f"  Destination IP    : {finding['destination_ip']}")

        if "client_ip" in finding:
            print(f"  Client IP         : {finding['client_ip']}")

        if "distinct_ports" in finding:
            print(f"  Distinct ports    : {finding['distinct_ports']}")

        if "ports" in finding:
            ports = ", ".join(map(str, finding["ports"]))
            print(f"  Target ports      : {ports}")

        if "target_port" in finding:
            print(f"  Target port       : {finding['target_port']}")

        if "count" in finding:
            print(f"  NXDOMAIN count    : {finding['count']}")

        if "rst_count" in finding:
            print(f"  TCP RST packets   : {finding['rst_count']}")

        if "syn_count" in finding:
            print(f"  TCP SYN packets   : {finding['syn_count']}")

        if "distinct_hosts" in finding:
            print(f"  Hosts contacted   : {finding['distinct_hosts']}")

        if "destination_ips" in finding:
            print(f"\n{CYAN}  DESTINATION HOSTS{RESET}")

            for ip in finding["destination_ips"]:
                print(f"    - {ip}")

        print(f"\n{CYAN}  EVIDENCE{RESET}")

        packets = ", ".join(map(str, finding["packet_numbers"]))
        print(f"  Packet numbers    : {packets}")

        if "start_time" in finding:
            print(f"  First seen        : {finding['start_time']}")
            print(f"  Last seen         : {finding['end_time']}")

        print(f"\n{CYAN}  DETECTION RULE{RESET}")
        print(textwrap.fill(
            finding["rule"],
            width=65,
            initial_indent="    ",
            subsequent_indent="    "
        ))

        print(f"\n{CYAN}  ANALYST NOTE{RESET}")
        print(textwrap.fill(
            finding["note"],
            width=65,
            initial_indent="    ",
            subsequent_indent="    "
        ))

    print(f"\n{CYAN}{'-' * 50}")
    print("[+] Security analysis completed.")
    print(f"{'-' * 50}{RESET}\n")





def print_results(summary, findings):
    print_traffic_summary(summary)
    print_security_findings(findings)




def main():
    cli = argparse.ArgumentParser(description="Offline network traffic analyzer")
    cli.add_argument("capture", type=Path, help="Path to a .pcap capture")
    cli.add_argument("--all", action="store_true", help="Show complete traffic statistics and security findings")
    cli.add_argument("--show-packets", action="store_true", help="Print each parsed packet")
    cli.add_argument("--packet", type=int, metavar="N", help="Inspect a specific packet using its packet number")
    cli.add_argument("--json", type=Path, help="Save the results as JSON")
    cli.add_argument("--min-ports", type=int, default=5, help="Port-scan threshold (default: 5)")
    cli.add_argument("--window", type=float, default=10, help="Time window in seconds (default: 10)")
    cli.add_argument("--protocol", type=str.upper, choices=["TCP", "UDP","ICMP", "ARP", "OTHER"], help="Filter displayed packets by protocol")
    args = cli.parse_args()
    print_banner()

    if args.min_ports < 2 or args.window <= 0:
        cli.error("--min-ports must be >= 2 and --window must be > 0")

    if args.json and args.json.resolve() == args.capture.resolve():
        cli.error("JSON output cannot overwrite the input capture")

    try:
        packets = read_packets(args.capture)


        if args.packet is not None:
            if args.packet < 1 or args.packet > len(packets):
                raise ValueError(
                    f"Packet number must be between 1 and {len(packets)}"
                )

            selected_packet = packets[args.packet - 1]
            inspect_packet(selected_packet)


        summary = analyze_traffic(packets)
        findings = detect_port_scans(packets, args.min_ports, args.window)
        findings.extend(detect_nxdomain_bursts(packets))
        findings.extend(detect_rst_bursts(packets))
        findings.extend(detect_repeated_syn(packets))
        findings.extend(detect_host_sweeps(packets))
        filtered_packets = filter_packets(packets, args.protocol)

        if args.all:
            print_results(summary, findings)

        if args.show_packets or args.protocol:
            print(f"\nMATCHING PACKETS: {len(filtered_packets)} / {len(packets)} \n")

            for packet in filtered_packets:

                if packet["protocol"] == "ARP":
                    details = (
                        f"{packet['arp_sender_ip']} -> {packet['arp_target_ip']} "
                        f"ARP Operation: {packet['arp_op']}"
                    )

                elif packet["protocol"] == "ICMP":
                    details = (
                        f"{packet['source_ip']} -> {packet['destination_ip']} "
                        f"ICMP Type: {packet['icmp_type']} "
                        f"Code: {packet['icmp_code']}"
                    )

                else:
                    details = (
                        f"{packet['source_ip']} -> {packet['destination_ip']} "
                        f"{packet['protocol']} Port: {packet['destination_port']}"
                    )

                print(f"Packet {packet['number']}: {details}")




        if args.json:
            result = {
                "capture_file": args.capture.name,
                "capture_sha256": capture_hash(args.capture),
                "summary": summary,
                "findings": findings,
                "packets": packets,
            }
            args.json.parent.mkdir(parents=True, exist_ok=True)
            args.json.write_text(json.dumps(result, indent=2), encoding="utf-8")
            print(f"\nJSON saved to: {args.json}")

        return 0
    except (OSError, ValueError) as error:
        import traceback
        traceback.print_exc()
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
