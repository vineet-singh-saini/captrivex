
from datetime import datetime, timezone
from pathlib import Path
from scapy.layers.l2 import ARP
from scapy.error import Scapy_Exception
from scapy.layers.dns import DNS
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.inet6 import IPv6
from scapy.utils import PcapReader


def read_packets(file_path):

    file_path = Path(file_path)

    if not file_path.is_file():
        raise FileNotFoundError(f"Capture not found: {file_path}")

    records = []

    try:
        with PcapReader(str(file_path)) as capture:
            for number, packet in enumerate(capture, start=1):
                timestamp = float(packet.time)

                record = {
                    "number": number,
                    "timestamp": timestamp,
                    "time_utc": datetime.fromtimestamp(
                        timestamp, timezone.utc
                    ).isoformat(timespec="microseconds"),
                    "size": len(packet),
                    "source_ip": None,
                    "destination_ip": None,
                    "protocol": "OTHER",
                    "source_port": None,
                    "destination_port": None,
                    "tcp_flags": None,
                    "icmp_type": None,
                    "icmp_code": None,

                    "arp_op": None,
                    "arp_sender_ip": None,
                    "arp_target_ip": None,
                    "arp_sender_mac": None,
                    "arp_target_mac": None,
                    "dns_type": None,
                    "dns_domain": None,
                    "dns_rcode": None,
                }

                if packet.haslayer(IP):
                    record["source_ip"] = packet[IP].src
                    record["destination_ip"] = packet[IP].dst
                elif packet.haslayer(IPv6):
                    record["source_ip"] = packet[IPv6].src
                    record["destination_ip"] = packet[IPv6].dst

                if packet.haslayer(TCP):
                    tcp = packet[TCP]
                    record["protocol"] = "TCP"
                    record["source_port"] = int(tcp.sport)
                    record["destination_port"] = int(tcp.dport)
                    record["tcp_flags"] = str(tcp.flags)
                elif packet.haslayer(UDP):
                    udp = packet[UDP]
                    record["protocol"] = "UDP"
                    record["source_port"] = int(udp.sport)
                    record["destination_port"] = int(udp.dport)

                elif packet.haslayer(ICMP):
                    icmp = packet[ICMP]

                    record["protocol"] = "ICMP"
                    record["icmp_type"] = int(icmp.type)
                    record["icmp_code"] = int(icmp.code)

                elif packet.haslayer(ARP):
                    arp = packet[ARP]

                    record["protocol"] = "ARP"
                    record["arp_op"] = int(arp.op)

                    record["arp_sender_ip"] = arp.psrc
                    record["arp_target_ip"] = arp.pdst

                    record["arp_sender_mac"] = arp.hwsrc
                    record["arp_target_mac"] = arp.hwdst

                if packet.haslayer(DNS):
                    dns = packet[DNS]
                    if dns.qr == 1:
                        record["dns_type"] = "response"
                    else:
                        record["dns_type"] = "query"

                    if dns.qr == 1:
                        record["dns_rcode"] = int(dns.rcode)

                    if dns.qd:

                        if isinstance(dns.qd, list):
                            question = dns.qd[0]
                        else:
                            question = dns.qd
                        name = question.qname
                        if isinstance(name, bytes):
                            name = name.decode("ascii", errors="replace")
                        record["dns_domain"] = str(name).rstrip(".").lower()

                records.append(record)

    except (Scapy_Exception, OSError, EOFError, ValueError) as error:
        raise ValueError(f"Unable to read the capture: {error}") from error

    return records
