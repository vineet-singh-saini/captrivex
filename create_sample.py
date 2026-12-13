"""Create 200 completely synthetic packets for testing CAPTRIVEX.

This script only writes a PCAP file. It never sends or captures traffic.
All addresses are reserved documentation examples or dummy MAC addresses.
"""

from pathlib import Path

from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Raw
from scapy.utils import wrpcap

BASE_TIME = 1735689600  # 2025-01-01 00:00:00 UTC
MAC_A = "02:00:00:00:00:10"  # Dummy, locally administered MAC
MAC_B = "02:00:00:00:00:20"  # Dummy, locally administered MAC
BROADCAST = "ff:ff:ff:ff:ff:ff"

packets = []


def add(packet, seconds):
    packet.time = BASE_TIME + seconds
    packets.append(packet)


def make_tcp(src, dst, sport, dport, flags):
    return Ether(src=MAC_A, dst=MAC_B) / IP(src=src, dst=dst) / TCP(
        sport=sport, dport=dport, flags=flags
    )


def make_udp(src, dst, sport, dport, payload=None):
    packet = Ether(src=MAC_A, dst=MAC_B) / IP(src=src, dst=dst) / UDP(
        sport=sport, dport=dport
    )
    if payload is not None:
        packet = packet / payload
    return packet


# 1. Possible TCP port scan: six different ports on one host (6 packets).
for i, port in enumerate([21, 22, 23, 80, 443, 8080]):
    add(make_tcp("192.0.2.30", "198.51.100.20", 41000 + i, port, "S"), i * 0.5)

# 2. NXDOMAIN burst: six failed DNS responses to one client (6 packets).
for i in range(6):
    domain = f"missing-{i}.example.test."
    response = DNS(
        id=1000 + i, qr=1, rd=1, ra=1, rcode=3,
        qd=DNSQR(qname=domain, qtype="A")
    )
    add(make_udp("192.0.2.53", "192.0.2.40", 53, 53000 + i, response), 20 + i * 0.5)

# 3. TCP RST burst: six resets between two addresses (6 packets).
for i in range(6):
    add(make_tcp("198.51.100.30", "192.0.2.50", 443, 42000 + i, "RA"), 40 + i * 0.5)

# 4. Repeated SYN: six attempts to the same host and port (6 packets).
for i in range(6):
    add(make_tcp("192.0.2.60", "198.51.100.40", 48000 + i, 443, "S"), 60 + i * 0.5)

# 5. Host sweep: one source contacts six destination IPs (6 packets).
for i in range(6):
    destination = f"198.51.100.{101 + i}"
    add(make_tcp("192.0.2.70", destination, 49000 + i, 22, "S"), 80 + i * 0.5)

# 6. Normal TCP handshakes: SYN, SYN-ACK, ACK (30 packets).
for i in range(10):
    client = f"192.0.2.{100 + i}"
    server = "203.0.113.20"
    port = 51000 + i
    t = 120 + i * 5
    add(make_tcp(client, server, port, 443, "S"), t)
    add(make_tcp(server, client, 443, port, "SA"), t + 0.1)
    add(make_tcp(client, server, port, 443, "A"), t + 0.2)

# 7. Successful DNS queries and matching responses (40 packets).
for i in range(20):
    domain = f"www{i}.example.test."
    query = DNS(id=2000 + i, rd=1, qd=DNSQR(qname=domain, qtype="A"))
    answer = DNSRR(rrname=domain, type="A", ttl=60, rdata="203.0.113.80")
    response = DNS(
        id=2000 + i, qr=1, rd=1, ra=1, rcode=0,
        qd=DNSQR(qname=domain, qtype="A"), an=answer
    )
    t = 180 + i * 4
    add(make_udp("192.0.2.80", "192.0.2.53", 54000 + i, 53, query), t)
    add(make_udp("192.0.2.53", "192.0.2.80", 53, 54000 + i, response), t + 0.1)

# 8. ICMPv4 ping requests and replies (40 packets).
for i in range(20):
    request = Ether(src=MAC_A, dst=MAC_B) / IP(
        src="192.0.2.90", dst="198.51.100.90"
    ) / ICMP(type=8, code=0, id=1234, seq=i + 1)
    reply = Ether(src=MAC_B, dst=MAC_A) / IP(
        src="198.51.100.90", dst="192.0.2.90"
    ) / ICMP(type=0, code=0, id=1234, seq=i + 1)
    t = 300 + i * 4
    add(request, t)
    add(reply, t + 0.2)

# 9. ARP requests and replies (30 packets).
for i in range(15):
    request = Ether(src=MAC_A, dst=BROADCAST) / ARP(
        op=1, hwsrc=MAC_A, psrc="192.0.2.110",
        hwdst="00:00:00:00:00:00", pdst="192.0.2.1"
    )
    reply = Ether(src=MAC_B, dst=MAC_A) / ARP(
        op=2, hwsrc=MAC_B, psrc="192.0.2.1",
        hwdst=MAC_A, pdst="192.0.2.110"
    )
    t = 400 + i * 4
    add(request, t)
    add(reply, t + 0.2)

# 10. Ordinary non-DNS UDP traffic (10 packets).
for i in range(10):
    payload = Raw(load=f"SYNTHETIC-UDP-{i}".encode("ascii"))
    add(make_udp("192.0.2.120", "203.0.113.120", 55000 + i, 9000, payload), 500 + i * 3)

# 11. IPv6 UDP traffic, using reserved 2001:db8:: addresses (10 packets).
for i in range(10):
    packet = Ether(src=MAC_A, dst=MAC_B) / IPv6(
        src="2001:db8::10", dst="2001:db8::20"
    ) / UDP(sport=56000 + i, dport=9001) / Raw(load=b"SYNTHETIC-IPV6")
    add(packet, 550 + i * 3)

# 12. IPv6 TCP SYN and SYN-ACK pairs (10 packets).
for i in range(5):
    client = f"2001:db8::{100 + i}"
    server = "2001:db8::40"
    port = 57000 + i
    syn = Ether(src=MAC_A, dst=MAC_B) / IPv6(
        src=client, dst=server
    ) / TCP(sport=port, dport=443, flags="S")
    syn_ack = Ether(src=MAC_B, dst=MAC_A) / IPv6(
        src=server, dst=client
    ) / TCP(sport=443, dport=port, flags="SA")
    t = 600 + i * 3
    add(syn, t)
    add(syn_ack, t + 0.1)

assert len(packets) == 200, f"Expected 200 packets, got {len(packets)}"

output = Path(__file__).resolve().parent / "captures" / "sample_200.pcap"
output.parent.mkdir(parents=True, exist_ok=True)
wrpcap(str(output), packets)

print(f"[+] Created {len(packets)} synthetic packets")
print(f"[+] Saved to: {output}")
print("[+] Documentation-only IPs, dummy MACs, .test domains")
print("[+] No packets sent on the network")
