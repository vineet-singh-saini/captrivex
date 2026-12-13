# Source execution companion

This companion records the actual reviewed source, all import bindings, every function/method signature and a statement-by-statement execution map. Read a code block with its subsequent numbered notes and the matching project deep dive. Repeated print statements remain visible so presentation is not confused with analysis.

Line ranges below refer to the pinned source revision, not to pagination in this document. Notes describe syntax/control flow; the main manual supplies project-specific intent, limits, dry runs and oral answers.

# CAPTRIVEX source map

Reviewed revision: `eb335506d5e120a6355d2083093ede8445552474`.

## analyzer.py

[Open pinned source](https://github.com/vineet-singh-saini/captrivex/blob/eb335506d5e120a6355d2083093ede8445552474/analyzer.py).

### Exact function and method signatures

- [analyze_traffic](https://github.com/vineet-singh-saini/captrivex/blob/eb335506d5e120a6355d2083093ede8445552474/analyzer.py#L5): `analyze_traffic(packets)`.

### Import bindings

- Line 2: `Counter` is bound from `collections.Counter`.

### Source with original line numbers

```python
0001
0002  from collections import Counter
0003
0004
0005  def analyze_traffic(packets):
0006
0007      protocols = Counter()
0008      sources = Counter()
0009      destinations = Counter()
0010      ports = Counter()
0011      domains = Counter()
0012
0013      dns_queries = 0
0014      dns_responses = 0
0015      nxdomain_responses = 0
0016      syn_packets = 0
0017      rst_packets = 0
0018      total_bytes = 0
0019      icmp_echo_requests = 0
0020      icmp_echo_replies = 0
0021
0022      arp_requests = 0
0023      arp_replies = 0
0024
0025
0026
0027      for packet in packets:
0028          protocols[packet["protocol"]] += 1
0029          total_bytes += packet["size"]
0030
0031          if packet["source_ip"]:
0032              sources[packet["source_ip"]] += 1
0033          if packet["destination_ip"]:
0034              destinations[packet["destination_ip"]] += 1
0035          if packet["destination_port"] is not None:
0036              ports[str(packet["destination_port"])] += 1
0037
0038          if packet["dns_type"] == "query":
0039              dns_queries += 1
0040              if packet["dns_domain"]:
0041                  domains[packet["dns_domain"]] += 1
0042          elif packet["dns_type"] == "response":
0043              dns_responses += 1
0044              if packet["dns_rcode"] == 3:
0045                  nxdomain_responses += 1
0046
0047          flags = packet["tcp_flags"] or ""
0048          if "S" in flags:
0049              syn_packets += 1
0050          if "R" in flags:
0051              rst_packets += 1
0052
0053          if packet["protocol"] == "ICMP":
0054              if packet["icmp_type"] == 8:
0055                  icmp_echo_requests += 1
0056
0057              elif packet["icmp_type"] == 0:
0058                  icmp_echo_replies += 1
0059
0060          elif packet["protocol"] == "ARP":
0061              if packet["arp_op"] == 1:
0062                  arp_requests += 1
0063
0064              elif packet["arp_op"] == 2:
0065                  arp_replies += 1
0066
0067
0068      timestamps = [packet["timestamp"] for packet in packets]
0069      duration = max(timestamps) - min(timestamps) if timestamps else 0
0070
0071      return {
0072          "total_packets": len(packets),
0073          "total_bytes": total_bytes,
0074          "duration_seconds": round(duration, 3),
0075          "protocols": dict(protocols),
0076          "top_source_ips": dict(sources.most_common(5)),
0077          "top_destination_ips": dict(destinations.most_common(5)),
0078          "top_destination_ports": dict(ports.most_common(5)),
0079          "top_domains": dict(domains.most_common(5)),
0080          "dns_queries": dns_queries,
0081          "dns_responses": dns_responses,
0082          "nxdomain_responses": nxdomain_responses,
0083          "tcp_syn_packets": syn_packets,
0084          "tcp_rst_packets": rst_packets,
0085          "icmp_echo_requests": icmp_echo_requests,
0086          "icmp_echo_replies": icmp_echo_replies,
0087          "arp_requests": arp_requests,
0088          "arp_replies": arp_replies,
0089      }
```

### Execution notes by statement

- **Line 2:** Import selected names from `collections`. The library reference explains their purpose; this statement makes those names available to later code.
- **Line 5 (block through 89):** Define `analyze_traffic` with parameters `packets`. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 7:** Evaluate `Counter()` and assign/unpack the result to `protocols`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 8:** Evaluate `Counter()` and assign/unpack the result to `sources`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 9:** Evaluate `Counter()` and assign/unpack the result to `destinations`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 10:** Evaluate `Counter()` and assign/unpack the result to `ports`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 11:** Evaluate `Counter()` and assign/unpack the result to `domains`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 13:** Evaluate `0` and assign/unpack the result to `dns_queries`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 14:** Evaluate `0` and assign/unpack the result to `dns_responses`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 15:** Evaluate `0` and assign/unpack the result to `nxdomain_responses`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 16:** Evaluate `0` and assign/unpack the result to `syn_packets`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 17:** Evaluate `0` and assign/unpack the result to `rst_packets`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 18:** Evaluate `0` and assign/unpack the result to `total_bytes`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 19:** Evaluate `0` and assign/unpack the result to `icmp_echo_requests`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 20:** Evaluate `0` and assign/unpack the result to `icmp_echo_replies`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 22:** Evaluate `0` and assign/unpack the result to `arp_requests`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 23:** Evaluate `0` and assign/unpack the result to `arp_replies`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 27 (block through 65):** Iterate `packets` and bind/unpack each item into `packet`. The body repeats per item; continue skips an iteration, break stops this loop, and return would exit the function.
- **Line 28:** Update `protocols[packet['protocol']]`: add `1`. For a Counter/subscript this changes the stored count, including shared dictionaries passed by the caller.
- **Line 29:** Update `total_bytes`: add `packet['size']`. For a Counter/subscript this changes the stored count, including shared dictionaries passed by the caller.
- **Line 31 (block through 32):** Evaluate `packet['source_ip']` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 32:** Update `sources[packet['source_ip']]`: add `1`. For a Counter/subscript this changes the stored count, including shared dictionaries passed by the caller.
- **Line 33 (block through 34):** Evaluate `packet['destination_ip']` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 34:** Update `destinations[packet['destination_ip']]`: add `1`. For a Counter/subscript this changes the stored count, including shared dictionaries passed by the caller.
- **Line 35 (block through 36):** Evaluate `packet['destination_port'] is not None` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 36:** Update `ports[str(packet['destination_port'])]`: add `1`. For a Counter/subscript this changes the stored count, including shared dictionaries passed by the caller.
- **Line 38 (block through 45):** Evaluate `packet['dns_type'] == 'query'` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 39:** Update `dns_queries`: add `1`. For a Counter/subscript this changes the stored count, including shared dictionaries passed by the caller.
- **Line 40 (block through 41):** Evaluate `packet['dns_domain']` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 41:** Update `domains[packet['dns_domain']]`: add `1`. For a Counter/subscript this changes the stored count, including shared dictionaries passed by the caller.
- **Line 42 (block through 45):** Evaluate `packet['dns_type'] == 'response'` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 43:** Update `dns_responses`: add `1`. For a Counter/subscript this changes the stored count, including shared dictionaries passed by the caller.
- **Line 44 (block through 45):** Evaluate `packet['dns_rcode'] == 3` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 45:** Update `nxdomain_responses`: add `1`. For a Counter/subscript this changes the stored count, including shared dictionaries passed by the caller.
- **Line 47:** Evaluate `packet['tcp_flags'] or ''` and assign/unpack the result to `flags`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 48 (block through 49):** Evaluate `'S' in flags` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 49:** Update `syn_packets`: add `1`. For a Counter/subscript this changes the stored count, including shared dictionaries passed by the caller.
- **Line 50 (block through 51):** Evaluate `'R' in flags` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 51:** Update `rst_packets`: add `1`. For a Counter/subscript this changes the stored count, including shared dictionaries passed by the caller.
- **Line 53 (block through 65):** Evaluate `packet['protocol'] == 'ICMP'` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 54 (block through 58):** Evaluate `packet['icmp_type'] == 8` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 55:** Update `icmp_echo_requests`: add `1`. For a Counter/subscript this changes the stored count, including shared dictionaries passed by the caller.
- **Line 57 (block through 58):** Evaluate `packet['icmp_type'] == 0` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 58:** Update `icmp_echo_replies`: add `1`. For a Counter/subscript this changes the stored count, including shared dictionaries passed by the caller.
- **Line 60 (block through 65):** Evaluate `packet['protocol'] == 'ARP'` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 61 (block through 65):** Evaluate `packet['arp_op'] == 1` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 62:** Update `arp_requests`: add `1`. For a Counter/subscript this changes the stored count, including shared dictionaries passed by the caller.
- **Line 64 (block through 65):** Evaluate `packet['arp_op'] == 2` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 65:** Update `arp_replies`: add `1`. For a Counter/subscript this changes the stored count, including shared dictionaries passed by the caller.
- **Line 68:** Evaluate `[packet['timestamp'] for packet in packets]` and assign/unpack the result to `timestamps`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 69:** Evaluate `max(timestamps) - min(timestamps) if timestamps else 0` and assign/unpack the result to `duration`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 71–89:** Exit this function and return `{'total_packets': len(packets), 'total_bytes': total_bytes, 'duration_seconds': round(duration, 3), 'protocols': dict(protocols), 'top_source_ips': dict(sources.most_common(5)),...`. No later statement in this function executes on this path; callers may still continue their own processing.

## create_sample.py

[Open pinned source](https://github.com/vineet-singh-saini/captrivex/blob/eb335506d5e120a6355d2083093ede8445552474/create_sample.py).

### Exact function and method signatures

- [add](https://github.com/vineet-singh-saini/captrivex/blob/eb335506d5e120a6355d2083093ede8445552474/create_sample.py#L24): `add(packet, seconds)`.
- [make_tcp](https://github.com/vineet-singh-saini/captrivex/blob/eb335506d5e120a6355d2083093ede8445552474/create_sample.py#L29): `make_tcp(src, dst, sport, dport, flags)`.
- [make_udp](https://github.com/vineet-singh-saini/captrivex/blob/eb335506d5e120a6355d2083093ede8445552474/create_sample.py#L35): `make_udp(src, dst, sport, dport, payload=None)`.

### Import bindings

- Line 7: `Path` is bound from `pathlib.Path`.
- Line 9: `DNS` is bound from `scapy.layers.dns.DNS`.
- Line 9: `DNSQR` is bound from `scapy.layers.dns.DNSQR`.
- Line 9: `DNSRR` is bound from `scapy.layers.dns.DNSRR`.
- Line 10: `ICMP` is bound from `scapy.layers.inet.ICMP`.
- Line 10: `IP` is bound from `scapy.layers.inet.IP`.
- Line 10: `TCP` is bound from `scapy.layers.inet.TCP`.
- Line 10: `UDP` is bound from `scapy.layers.inet.UDP`.
- Line 11: `IPv6` is bound from `scapy.layers.inet6.IPv6`.
- Line 12: `ARP` is bound from `scapy.layers.l2.ARP`.
- Line 12: `Ether` is bound from `scapy.layers.l2.Ether`.
- Line 13: `Raw` is bound from `scapy.packet.Raw`.
- Line 14: `wrpcap` is bound from `scapy.utils.wrpcap`.

### Source with original line numbers

```python
0001  """Create 200 completely synthetic packets for testing CAPTRIVEX.
0002
0003  This script only writes a PCAP file. It never sends or captures traffic.
0004  All addresses are reserved documentation examples or dummy MAC addresses.
0005  """
0006
0007  from pathlib import Path
0008
0009  from scapy.layers.dns import DNS, DNSQR, DNSRR
0010  from scapy.layers.inet import ICMP, IP, TCP, UDP
0011  from scapy.layers.inet6 import IPv6
0012  from scapy.layers.l2 import ARP, Ether
0013  from scapy.packet import Raw
0014  from scapy.utils import wrpcap
0015
0016  BASE_TIME = 1735689600  # 2025-01-01 00:00:00 UTC
0017  MAC_A = "02:00:00:00:00:10"  # Dummy, locally administered MAC
0018  MAC_B = "02:00:00:00:00:20"  # Dummy, locally administered MAC
0019  BROADCAST = "ff:ff:ff:ff:ff:ff"
0020
0021  packets = []
0022
0023
0024  def add(packet, seconds):
0025      packet.time = BASE_TIME + seconds
0026      packets.append(packet)
0027
0028
0029  def make_tcp(src, dst, sport, dport, flags):
0030      return Ether(src=MAC_A, dst=MAC_B) / IP(src=src, dst=dst) / TCP(
0031          sport=sport, dport=dport, flags=flags
0032      )
0033
0034
0035  def make_udp(src, dst, sport, dport, payload=None):
0036      packet = Ether(src=MAC_A, dst=MAC_B) / IP(src=src, dst=dst) / UDP(
0037          sport=sport, dport=dport
0038      )
0039      if payload is not None:
0040          packet = packet / payload
0041      return packet
0042
0043
0044  # 1. Possible TCP port scan: six different ports on one host (6 packets).
0045  for i, port in enumerate([21, 22, 23, 80, 443, 8080]):
0046      add(make_tcp("192.0.2.30", "198.51.100.20", 41000 + i, port, "S"), i * 0.5)
0047
0048  # 2. NXDOMAIN burst: six failed DNS responses to one client (6 packets).
0049  for i in range(6):
0050      domain = f"missing-{i}.example.test."
0051      response = DNS(
0052          id=1000 + i, qr=1, rd=1, ra=1, rcode=3,
0053          qd=DNSQR(qname=domain, qtype="A")
0054      )
0055      add(make_udp("192.0.2.53", "192.0.2.40", 53, 53000 + i, response), 20 + i * 0.5)
0056
0057  # 3. TCP RST burst: six resets between two addresses (6 packets).
0058  for i in range(6):
0059      add(make_tcp("198.51.100.30", "192.0.2.50", 443, 42000 + i, "RA"), 40 + i * 0.5)
0060
0061  # 4. Repeated SYN: six attempts to the same host and port (6 packets).
0062  for i in range(6):
0063      add(make_tcp("192.0.2.60", "198.51.100.40", 48000 + i, 443, "S"), 60 + i * 0.5)
0064
0065  # 5. Host sweep: one source contacts six destination IPs (6 packets).
0066  for i in range(6):
0067      destination = f"198.51.100.{101 + i}"
0068      add(make_tcp("192.0.2.70", destination, 49000 + i, 22, "S"), 80 + i * 0.5)
0069
0070  # 6. Normal TCP handshakes: SYN, SYN-ACK, ACK (30 packets).
0071  for i in range(10):
0072      client = f"192.0.2.{100 + i}"
0073      server = "203.0.113.20"
0074      port = 51000 + i
0075      t = 120 + i * 5
0076      add(make_tcp(client, server, port, 443, "S"), t)
0077      add(make_tcp(server, client, 443, port, "SA"), t + 0.1)
0078      add(make_tcp(client, server, port, 443, "A"), t + 0.2)
0079
0080  # 7. Successful DNS queries and matching responses (40 packets).
0081  for i in range(20):
0082      domain = f"www{i}.example.test."
0083      query = DNS(id=2000 + i, rd=1, qd=DNSQR(qname=domain, qtype="A"))
0084      answer = DNSRR(rrname=domain, type="A", ttl=60, rdata="203.0.113.80")
0085      response = DNS(
0086          id=2000 + i, qr=1, rd=1, ra=1, rcode=0,
0087          qd=DNSQR(qname=domain, qtype="A"), an=answer
0088      )
0089      t = 180 + i * 4
0090      add(make_udp("192.0.2.80", "192.0.2.53", 54000 + i, 53, query), t)
0091      add(make_udp("192.0.2.53", "192.0.2.80", 53, 54000 + i, response), t + 0.1)
0092
0093  # 8. ICMPv4 ping requests and replies (40 packets).
0094  for i in range(20):
0095      request = Ether(src=MAC_A, dst=MAC_B) / IP(
0096          src="192.0.2.90", dst="198.51.100.90"
0097      ) / ICMP(type=8, code=0, id=1234, seq=i + 1)
0098      reply = Ether(src=MAC_B, dst=MAC_A) / IP(
0099          src="198.51.100.90", dst="192.0.2.90"
0100      ) / ICMP(type=0, code=0, id=1234, seq=i + 1)
0101      t = 300 + i * 4
0102      add(request, t)
0103      add(reply, t + 0.2)
0104
0105  # 9. ARP requests and replies (30 packets).
0106  for i in range(15):
0107      request = Ether(src=MAC_A, dst=BROADCAST) / ARP(
0108          op=1, hwsrc=MAC_A, psrc="192.0.2.110",
0109          hwdst="00:00:00:00:00:00", pdst="192.0.2.1"
0110      )
0111      reply = Ether(src=MAC_B, dst=MAC_A) / ARP(
0112          op=2, hwsrc=MAC_B, psrc="192.0.2.1",
0113          hwdst=MAC_A, pdst="192.0.2.110"
0114      )
0115      t = 400 + i * 4
0116      add(request, t)
0117      add(reply, t + 0.2)
0118
0119  # 10. Ordinary non-DNS UDP traffic (10 packets).
0120  for i in range(10):
0121      payload = Raw(load=f"SYNTHETIC-UDP-{i}".encode("ascii"))
0122      add(make_udp("192.0.2.120", "203.0.113.120", 55000 + i, 9000, payload), 500 + i * 3)
0123
0124  # 11. IPv6 UDP traffic, using reserved 2001:db8:: addresses (10 packets).
0125  for i in range(10):
0126      packet = Ether(src=MAC_A, dst=MAC_B) / IPv6(
0127          src="2001:db8::10", dst="2001:db8::20"
0128      ) / UDP(sport=56000 + i, dport=9001) / Raw(load=b"SYNTHETIC-IPV6")
0129      add(packet, 550 + i * 3)
0130
0131  # 12. IPv6 TCP SYN and SYN-ACK pairs (10 packets).
0132  for i in range(5):
0133      client = f"2001:db8::{100 + i}"
0134      server = "2001:db8::40"
0135      port = 57000 + i
0136      syn = Ether(src=MAC_A, dst=MAC_B) / IPv6(
0137          src=client, dst=server
0138      ) / TCP(sport=port, dport=443, flags="S")
0139      syn_ack = Ether(src=MAC_B, dst=MAC_A) / IPv6(
0140          src=server, dst=client
0141      ) / TCP(sport=443, dport=port, flags="SA")
0142      t = 600 + i * 3
0143      add(syn, t)
0144      add(syn_ack, t + 0.1)
0145
0146  assert len(packets) == 200, f"Expected 200 packets, got {len(packets)}"
0147
0148  output = Path(__file__).resolve().parent / "captures" / "sample_200.pcap"
0149  output.parent.mkdir(parents=True, exist_ok=True)
0150  wrpcap(str(output), packets)
0151
0152  print(f"[+] Created {len(packets)} synthetic packets")
0153  print(f"[+] Saved to: {output}")
0154  print("[+] Documentation-only IPs, dummy MACs, .test domains")
0155  print("[+] No packets sent on the network")
```

### Execution notes by statement

- **Line 1–5:** String documentation/literal expression. A leading function/module/class string can be a docstring; text alone does not execute a scan or establish a security guarantee.
- **Line 7:** Import selected names from `pathlib`. The library reference explains their purpose; this statement makes those names available to later code.
- **Line 9:** Import selected names from `scapy.layers.dns`. The library reference explains their purpose; this statement makes those names available to later code.
- **Line 10:** Import selected names from `scapy.layers.inet`. The library reference explains their purpose; this statement makes those names available to later code.
- **Line 11:** Import selected names from `scapy.layers.inet6`. The library reference explains their purpose; this statement makes those names available to later code.
- **Line 12:** Import selected names from `scapy.layers.l2`. The library reference explains their purpose; this statement makes those names available to later code.
- **Line 13:** Import selected names from `scapy.packet`. The library reference explains their purpose; this statement makes those names available to later code.
- **Line 14:** Import selected names from `scapy.utils`. The library reference explains their purpose; this statement makes those names available to later code.
- **Line 16:** Evaluate `1735689600` and assign/unpack the result to `BASE_TIME`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 17:** Evaluate `'02:00:00:00:00:10'` and assign/unpack the result to `MAC_A`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 18:** Evaluate `'02:00:00:00:00:20'` and assign/unpack the result to `MAC_B`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 19:** Evaluate `'ff:ff:ff:ff:ff:ff'` and assign/unpack the result to `BROADCAST`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 21:** Create a list and bind/unpack it into `packets`. Lists retain ordered references and can be changed later with append/extend.
- **Line 24 (block through 26):** Define `add` with parameters `packet, seconds`. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 25:** Evaluate `BASE_TIME + seconds` and assign/unpack the result to `packet.time`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 26:** Call `packets.append`. Append one object/reference to the list/deque. It does not flatten an input list or deep-copy the object.
- **Line 29 (block through 32):** Define `make_tcp` with parameters `src, dst, sport, dport, flags`. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 30–32:** Exit this function and return `Ether(src=MAC_A, dst=MAC_B) / IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags=flags)`. No later statement in this function executes on this path; callers may still continue their own processing.
- **Line 35 (block through 41):** Define `make_udp` with parameters `src, dst, sport, dport, payload=None`. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 36–38:** Evaluate `Ether(src=MAC_A, dst=MAC_B) / IP(src=src, dst=dst) / UDP(sport=sport, dport=dport)` and assign/unpack the result to `packet`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 39 (block through 40):** Evaluate `payload is not None` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 40:** Evaluate `packet / payload` and assign/unpack the result to `packet`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 41:** Exit this function and return `packet`. No later statement in this function executes on this path; callers may still continue their own processing.
- **Line 45 (block through 46):** Iterate `enumerate([21, 22, 23, 80, 443, 8080])` and bind/unpack each item into `(i, port)`. The body repeats per item; continue skips an iteration, break stops this loop, and return would exit the function.
- **Line 46:** Call `add`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 49 (block through 55):** Iterate `range(6)` and bind/unpack each item into `i`. The body repeats per item; continue skips an iteration, break stops this loop, and return would exit the function.
- **Line 50:** Evaluate `f'missing-{i}.example.test.'` and assign/unpack the result to `domain`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 51–54:** Evaluate `DNS(id=1000 + i, qr=1, rd=1, ra=1, rcode=3, qd=DNSQR(qname=domain, qtype='A'))` and assign/unpack the result to `response`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 55:** Call `add`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 58 (block through 59):** Iterate `range(6)` and bind/unpack each item into `i`. The body repeats per item; continue skips an iteration, break stops this loop, and return would exit the function.
- **Line 59:** Call `add`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 62 (block through 63):** Iterate `range(6)` and bind/unpack each item into `i`. The body repeats per item; continue skips an iteration, break stops this loop, and return would exit the function.
- **Line 63:** Call `add`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 66 (block through 68):** Iterate `range(6)` and bind/unpack each item into `i`. The body repeats per item; continue skips an iteration, break stops this loop, and return would exit the function.
- **Line 67:** Evaluate `f'198.51.100.{101 + i}'` and assign/unpack the result to `destination`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 68:** Call `add`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 71 (block through 78):** Iterate `range(10)` and bind/unpack each item into `i`. The body repeats per item; continue skips an iteration, break stops this loop, and return would exit the function.
- **Line 72:** Evaluate `f'192.0.2.{100 + i}'` and assign/unpack the result to `client`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 73:** Evaluate `'203.0.113.20'` and assign/unpack the result to `server`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 74:** Evaluate `51000 + i` and assign/unpack the result to `port`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 75:** Evaluate `120 + i * 5` and assign/unpack the result to `t`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 76:** Call `add`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 77:** Call `add`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 78:** Call `add`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 81 (block through 91):** Iterate `range(20)` and bind/unpack each item into `i`. The body repeats per item; continue skips an iteration, break stops this loop, and return would exit the function.
- **Line 82:** Evaluate `f'www{i}.example.test.'` and assign/unpack the result to `domain`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 83:** Evaluate `DNS(id=2000 + i, rd=1, qd=DNSQR(qname=domain, qtype='A'))` and assign/unpack the result to `query`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 84:** Evaluate `DNSRR(rrname=domain, type='A', ttl=60, rdata='203.0.113.80')` and assign/unpack the result to `answer`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 85–88:** Evaluate `DNS(id=2000 + i, qr=1, rd=1, ra=1, rcode=0, qd=DNSQR(qname=domain, qtype='A'), an=answer)` and assign/unpack the result to `response`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 89:** Evaluate `180 + i * 4` and assign/unpack the result to `t`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 90:** Call `add`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 91:** Call `add`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 94 (block through 103):** Iterate `range(20)` and bind/unpack each item into `i`. The body repeats per item; continue skips an iteration, break stops this loop, and return would exit the function.
- **Line 95–97:** Evaluate `Ether(src=MAC_A, dst=MAC_B) / IP(src='192.0.2.90', dst='198.51.100.90') / ICMP(type=8, code=0, id=1234, seq=i + 1)` and assign/unpack the result to `request`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 98–100:** Evaluate `Ether(src=MAC_B, dst=MAC_A) / IP(src='198.51.100.90', dst='192.0.2.90') / ICMP(type=0, code=0, id=1234, seq=i + 1)` and assign/unpack the result to `reply`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 101:** Evaluate `300 + i * 4` and assign/unpack the result to `t`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 102:** Call `add`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 103:** Call `add`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 106 (block through 117):** Iterate `range(15)` and bind/unpack each item into `i`. The body repeats per item; continue skips an iteration, break stops this loop, and return would exit the function.
- **Line 107–110:** Evaluate `Ether(src=MAC_A, dst=BROADCAST) / ARP(op=1, hwsrc=MAC_A, psrc='192.0.2.110', hwdst='00:00:00:00:00:00', pdst='192.0.2.1')` and assign/unpack the result to `request`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 111–114:** Evaluate `Ether(src=MAC_B, dst=MAC_A) / ARP(op=2, hwsrc=MAC_B, psrc='192.0.2.1', hwdst=MAC_A, pdst='192.0.2.110')` and assign/unpack the result to `reply`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 115:** Evaluate `400 + i * 4` and assign/unpack the result to `t`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 116:** Call `add`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 117:** Call `add`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 120 (block through 122):** Iterate `range(10)` and bind/unpack each item into `i`. The body repeats per item; continue skips an iteration, break stops this loop, and return would exit the function.
- **Line 121:** Evaluate `Raw(load=f'SYNTHETIC-UDP-{i}'.encode('ascii'))` and assign/unpack the result to `payload`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 122:** Call `add`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 125 (block through 129):** Iterate `range(10)` and bind/unpack each item into `i`. The body repeats per item; continue skips an iteration, break stops this loop, and return would exit the function.
- **Line 126–128:** Evaluate `Ether(src=MAC_A, dst=MAC_B) / IPv6(src='2001:db8::10', dst='2001:db8::20') / UDP(sport=56000 + i, dport=9001) / Raw(load=b'SYNTHETIC-IPV6')` and assign/unpack the result to `packet`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 129:** Call `add`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 132 (block through 144):** Iterate `range(5)` and bind/unpack each item into `i`. The body repeats per item; continue skips an iteration, break stops this loop, and return would exit the function.
- **Line 133:** Evaluate `f'2001:db8::{100 + i}'` and assign/unpack the result to `client`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 134:** Evaluate `'2001:db8::40'` and assign/unpack the result to `server`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 135:** Evaluate `57000 + i` and assign/unpack the result to `port`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 136–138:** Evaluate `Ether(src=MAC_A, dst=MAC_B) / IPv6(src=client, dst=server) / TCP(sport=port, dport=443, flags='S')` and assign/unpack the result to `syn`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 139–141:** Evaluate `Ether(src=MAC_B, dst=MAC_A) / IPv6(src=server, dst=client) / TCP(sport=443, dport=port, flags='SA')` and assign/unpack the result to `syn_ack`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 142:** Evaluate `600 + i * 3` and assign/unpack the result to `t`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 143:** Call `add`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 144:** Call `add`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 146:** Require `len(packets) == 200` during the test/fixture assertion. Failure raises AssertionError. This is an executable expectation, not proof that every other input behaves correctly.
- **Line 148:** Evaluate `Path(__file__).resolve().parent / 'captures' / 'sample_200.pcap'` and assign/unpack the result to `output`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 149:** Call `output.parent.mkdir`. Create the selected directory, including parents/allowing existing directory if those options are set.
- **Line 150:** Call `wrpcap`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 152:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 153:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 154:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 155:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.

## detections.py

[Open pinned source](https://github.com/vineet-singh-saini/captrivex/blob/eb335506d5e120a6355d2083093ede8445552474/detections.py).

### Exact function and method signatures

- [detect_port_scans](https://github.com/vineet-singh-saini/captrivex/blob/eb335506d5e120a6355d2083093ede8445552474/detections.py#L5): `detect_port_scans(packets, min_ports=5, window_seconds=10)`.
- [detect_nxdomain_bursts](https://github.com/vineet-singh-saini/captrivex/blob/eb335506d5e120a6355d2083093ede8445552474/detections.py#L68): `detect_nxdomain_bursts(packets, min_responses=4, window_seconds=10)`.
- [detect_rst_bursts](https://github.com/vineet-singh-saini/captrivex/blob/eb335506d5e120a6355d2083093ede8445552474/detections.py#L114): `detect_rst_bursts(packets, min_resets=5, window_seconds=10)`.
- [detect_repeated_syn](https://github.com/vineet-singh-saini/captrivex/blob/eb335506d5e120a6355d2083093ede8445552474/detections.py#L171): `detect_repeated_syn(packets, min_syn=5, window_seconds=10)`.
- [detect_host_sweeps](https://github.com/vineet-singh-saini/captrivex/blob/eb335506d5e120a6355d2083093ede8445552474/detections.py#L229): `detect_host_sweeps(packets, min_hosts=5, window_seconds=10)`.

### Import bindings

- Line 2: `Counter` is bound from `collections.Counter`.
- Line 2: `defaultdict` is bound from `collections.defaultdict`.
- Line 2: `deque` is bound from `collections.deque`.

### Source with original line numbers

```python
0001
0002  from collections import Counter, defaultdict, deque
0003
0004
0005  def detect_port_scans(packets, min_ports=5, window_seconds=10):
0006
0007      if min_ports < 2 or window_seconds <= 0:
0008          raise ValueError("min_ports must be >= 2 and window_seconds must be > 0")
0009
0010      groups = defaultdict(list)
0011
0012      for packet in packets:
0013          flags = packet["tcp_flags"] or ""
0014
0015
0016          is_syn_attempt = "S" in flags and "A" not in flags
0017          if not is_syn_attempt:
0018              continue
0019          if not packet["source_ip"] or not packet["destination_ip"]:
0020              continue
0021          if packet["destination_port"] is None:
0022              continue
0023
0024          pair = (packet["source_ip"], packet["destination_ip"])
0025          groups[pair].append(packet)
0026
0027      findings = []
0028
0029      for (source, destination), attempts in groups.items():
0030          attempts.sort(key=lambda packet: packet["timestamp"])
0031          window = deque()
0032          port_counts = Counter()
0033
0034          for packet in attempts:
0035              window.append(packet)
0036              port_counts[packet["destination_port"]] += 1
0037
0038
0039              while packet["timestamp"] - window[0]["timestamp"] > window_seconds:
0040                  old_packet = window.popleft()
0041                  old_port = old_packet["destination_port"]
0042                  port_counts[old_port] -= 1
0043                  if port_counts[old_port] == 0:
0044                      del port_counts[old_port]
0045
0046              if len(port_counts) >= min_ports:
0047                  findings.append({
0048                      "title": "Possible TCP port scan",
0049                      "severity": "medium",
0050                      "source_ip": source,
0051                      "destination_ip": destination,
0052                      "distinct_ports": len(port_counts),
0053                      "ports": sorted(port_counts),
0054                      "packet_numbers": [item["number"] for item in window],
0055                      "start_time": window[0]["time_utc"],
0056                      "end_time": window[-1]["time_utc"],
0057                      "rule": f"At least {min_ports} distinct TCP destination ports "
0058                              f"within {window_seconds} seconds using SYN attempts",
0059                      "note": "This pattern can also come from legitimate diagnostics "
0060                              "or monitoring. Investigate before claiming an attack.",
0061                  })
0062                  break
0063
0064      return findings
0065
0066
0067
0068  def detect_nxdomain_bursts(packets, min_responses=4, window_seconds=10):
0069
0070      if min_responses < 2 or window_seconds <=0:
0071          raise ValueError("Invalid Detection Thresholds")
0072
0073      groups = defaultdict(list)
0074
0075      for packet in packets:
0076          if packet["dns_type"] == "response" and packet["dns_rcode"] == 3:
0077              client_ip = packet["destination_ip"]
0078
0079              if client_ip:
0080                  groups[client_ip].append(packet)
0081
0082      findings = []
0083
0084      for client_ip, responses in groups.items():
0085          responses.sort(key=lambda packet: packet["timestamp"])
0086          window = deque()
0087
0088          for packet in responses:
0089              window.append(packet)
0090
0091              while packet["timestamp"] - window[0]["timestamp"] > window_seconds:
0092                  window.popleft()
0093
0094              if len(window) >= min_responses:
0095                  findings.append(
0096                      {
0097                      "title": "DNS NXDOMAIN burst",
0098                      "severity": "low",
0099                      "client_ip": client_ip,
0100                      "count": len(window),
0101                      "packet_numbers": [item["number"] for item in window],
0102                      "start_time": window[0]["time_utc"],
0103                      "end_time": window[-1]["time_utc"],
0104                      "rule": f"At least {min_responses} NXDOMAIN responses "
0105                              f"within {window_seconds} seconds",
0106                      "note": "Could be typos, misconfiguration, or automated "
0107                              "DNS queries; not proof of malware.",
0108                      }
0109                  )
0110                  break
0111      return findings
0112
0113
0114  def detect_rst_bursts(packets, min_resets=5, window_seconds=10):
0115
0116      if min_resets < 2 or window_seconds <=0:
0117          raise ValueError("Invalid RST detection thresholds")
0118
0119      groups = defaultdict(list)
0120
0121      for packet in packets:
0122          flags = packet["tcp_flags"] or ""
0123
0124          if "R" not in flags:
0125              continue
0126
0127          source = packet["source_ip"]
0128          destination = packet["destination_ip"]
0129
0130          if not source or not destination:
0131              continue
0132
0133          pair = (source,destination)
0134          groups[pair].append(packet)
0135
0136      findings=[]
0137
0138      for (source, destination), resets in groups.items():
0139          resets.sort(key=lambda packet: packet["timestamp"])
0140          window = deque()
0141
0142          for packet in resets:
0143              window.append(packet)
0144
0145              while packet["timestamp"] - window[0]["timestamp"] > window_seconds:
0146                  window.popleft()
0147
0148              if len(window) >= min_resets:
0149                  findings.append(
0150                      {
0151                      "title": "TCP RST burst",
0152                      "severity": "low",
0153                      "source_ip": source,
0154                      "destination_ip": destination,
0155                      "rst_count": len(window),
0156                      "packet_numbers": [item["number"] for item in window],
0157                      "start_time": window[0]["time_utc"],
0158                      "end_time": window[-1]["time_utc"],
0159                      "rule": f"At least {min_resets} TCP RST packets "
0160                              f"within {window_seconds} seconds",
0161                      "note": "Frequent resets may indicate connection "
0162                              "failures or unusual activity. Not proof "
0163                              "of an attack.",
0164                      }
0165                  )
0166                  break
0167
0168      return findings
0169
0170
0171  def detect_repeated_syn(packets, min_syn=5, window_seconds=10):
0172
0173      if min_syn < 2 or window_seconds <=0:
0174          raise ValueError("Invalid SYN Detection Thresholds")
0175
0176      groups = defaultdict(list)
0177
0178      for packet in packets:
0179          flags = packet["tcp_flags"] or ""
0180
0181          if "S" not in flags or "A" in flags:
0182              continue
0183
0184          source = packet["source_ip"]
0185          destination = packet["destination_ip"]
0186          port = packet["destination_port"]
0187
0188          if not source or not destination or port is None:
0189              continue
0190
0191          key = (source,destination,port)
0192          groups[key].append(packet)
0193
0194      findings = []
0195
0196      for (source,destination,port), attempts in groups.items():
0197          attempts.sort(key=lambda packet: packet["timestamp"])
0198          window = deque()
0199
0200          for packet in attempts:
0201              window.append(packet)
0202
0203              while packet["timestamp"] - window[0]["timestamp"] > window_seconds:
0204                  window.popleft()
0205
0206              if len(window) >= min_syn:
0207                  findings.append (
0208                      {
0209                      "title": "Repeated TCP SYN activity",
0210                      "severity": "low",
0211                      "source_ip": source,
0212                      "destination_ip": destination,
0213                      "target_port": port,
0214                      "syn_count": len(window),
0215                      "packet_numbers": [item["number"] for item in window],
0216                      "start_time": window[0]["time_utc"],
0217                      "end_time": window[-1]["time_utc"],
0218                      "rule": f"At least {min_syn} TCP SYN packets to the "
0219                              f"same destination port within {window_seconds} seconds",
0220                      "note": "Repeated SYN packets may be caused by retransmissions, "
0221                              "connection problems, or automated traffic. "
0222                              "This does not confirm a SYN flood.",
0223                      }
0224                  )
0225                  break
0226      return findings
0227
0228
0229  def detect_host_sweeps(packets, min_hosts=5, window_seconds= 10):
0230
0231      if min_hosts < 2 or window_seconds <=0:
0232          raise ValueError("Invalid Host Sweep Thresholds")
0233
0234      groups = defaultdict(list)
0235
0236      for packet in packets:
0237          flags = packet["tcp_flags"] or ""
0238
0239          if "S" not in flags or "A" in flags:
0240              continue
0241
0242          source = packet["source_ip"]
0243          destination = packet["destination_ip"]
0244
0245          if not source or not destination:
0246              continue
0247
0248          groups[source].append(packet)
0249
0250      findings = []
0251
0252      for source, attempts in groups.items():
0253          attempts.sort(key=lambda packet: packet["timestamp"])
0254
0255          window = deque()
0256          host_counts = Counter()
0257
0258          for packet in attempts:
0259              window.append(packet)
0260
0261              destination = packet["destination_ip"]
0262              host_counts[destination] += 1
0263
0264              while packet["timestamp"] - window[0]["timestamp"] > window_seconds:
0265                  old_packet = window.popleft()
0266                  old_host = old_packet["destination_ip"]
0267
0268                  host_counts[old_host] -= 1
0269
0270                  if host_counts[old_host] == 0:
0271                      del host_counts[old_host]
0272
0273              if len(host_counts) >= min_hosts:
0274                  findings.append({
0275                      "title": "Possible network host sweep",
0276                      "severity": "medium",
0277                      "source_ip": source,
0278                      "distinct_hosts": len(host_counts),
0279                      "destination_ips": sorted(host_counts),
0280                      "packet_numbers": [item["number"] for item in window],
0281                      "start_time": window[0]["time_utc"],
0282                      "end_time": window[-1]["time_utc"],
0283                      "rule": f"At least {min_hosts} different destination IPs "
0284                              f"contacted using TCP SYN within {window_seconds} seconds",
0285                      "note": "May indicate network reconnaissance or legitimate "
0286                              "monitoring. Investigate before concluding an attack.",
0287                  })
0288                  break
0289
0290      return findings
```

### Execution notes by statement

- **Line 2:** Import selected names from `collections`. The library reference explains their purpose; this statement makes those names available to later code.
- **Line 5 (block through 64):** Define `detect_port_scans` with parameters `packets, min_ports=5, window_seconds=10`. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 7 (block through 8):** Evaluate `min_ports < 2 or window_seconds <= 0` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 8:** Raise `ValueError('min_ports must be >= 2 and window_seconds must be > 0')`, interrupting normal control flow until a matching handler catches it. This path is not equivalent to an empty clean result.
- **Line 10:** Evaluate `defaultdict(list)` and assign/unpack the result to `groups`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 12 (block through 25):** Iterate `packets` and bind/unpack each item into `packet`. The body repeats per item; continue skips an iteration, break stops this loop, and return would exit the function.
- **Line 13:** Evaluate `packet['tcp_flags'] or ''` and assign/unpack the result to `flags`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 16:** Evaluate `'S' in flags and 'A' not in flags` and assign/unpack the result to `is_syn_attempt`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 17 (block through 18):** Evaluate `not is_syn_attempt` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 18:** Skip the remainder of this nearest-loop iteration. Check which validation/denial/depth condition led here because evidence below it is not inspected on this path.
- **Line 19 (block through 20):** Evaluate `not packet['source_ip'] or not packet['destination_ip']` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 20:** Skip the remainder of this nearest-loop iteration. Check which validation/denial/depth condition led here because evidence below it is not inspected on this path.
- **Line 21 (block through 22):** Evaluate `packet['destination_port'] is None` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 22:** Skip the remainder of this nearest-loop iteration. Check which validation/denial/depth condition led here because evidence below it is not inspected on this path.
- **Line 24:** Evaluate `(packet['source_ip'], packet['destination_ip'])` and assign/unpack the result to `pair`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 25:** Call `groups[pair].append`. Append one object/reference to the list/deque. It does not flatten an input list or deep-copy the object.
- **Line 27:** Create a list and bind/unpack it into `findings`. Lists retain ordered references and can be changed later with append/extend.
- **Line 29 (block through 62):** Iterate `groups.items()` and bind/unpack each item into `((source, destination), attempts)`. The body repeats per item; continue skips an iteration, break stops this loop, and return would exit the function.
- **Line 30:** Call `attempts.sort`. Sort this list in place using the supplied key. Group lists are ordered by timestamp before sliding-window expiry.
- **Line 31:** Evaluate `deque()` and assign/unpack the result to `window`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 32:** Evaluate `Counter()` and assign/unpack the result to `port_counts`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 34 (block through 62):** Iterate `attempts` and bind/unpack each item into `packet`. The body repeats per item; continue skips an iteration, break stops this loop, and return would exit the function.
- **Line 35:** Call `window.append`. Append one object/reference to the list/deque. It does not flatten an input list or deep-copy the object.
- **Line 36:** Update `port_counts[packet['destination_port']]`: add `1`. For a Counter/subscript this changes the stored count, including shared dictionaries passed by the caller.
- **Line 39 (block through 44):** Repeat while `packet['timestamp'] - window[0]['timestamp'] > window_seconds` remains true. Re-evaluate after each body run; the detector's expiry loop may remove several old events before a threshold is checked.
- **Line 40:** Evaluate `window.popleft()` and assign/unpack the result to `old_packet`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 41:** Evaluate `old_packet['destination_port']` and assign/unpack the result to `old_port`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 42:** Update `port_counts[old_port]`: subtract `1`. For a Counter/subscript this changes the stored count, including shared dictionaries passed by the caller.
- **Line 43 (block through 44):** Evaluate `port_counts[old_port] == 0` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 44:** Delete `port_counts[old_port]`. In active Counter logic, deleting zero-count keys makes len(counter) count only active distinct values.
- **Line 46 (block through 62):** Evaluate `len(port_counts) >= min_ports` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 47–61:** Call `findings.append`. Append one object/reference to the list/deque. It does not flatten an input list or deep-copy the object.
- **Line 62:** Exit the nearest loop. In first-trigger detector loops, this prevents later windows in the current group from emitting more findings; other groups can still be processed.
- **Line 64:** Exit this function and return `findings`. No later statement in this function executes on this path; callers may still continue their own processing.
- **Line 68 (block through 111):** Define `detect_nxdomain_bursts` with parameters `packets, min_responses=4, window_seconds=10`. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 70 (block through 71):** Evaluate `min_responses < 2 or window_seconds <= 0` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 71:** Raise `ValueError('Invalid Detection Thresholds')`, interrupting normal control flow until a matching handler catches it. This path is not equivalent to an empty clean result.
- **Line 73:** Evaluate `defaultdict(list)` and assign/unpack the result to `groups`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 75 (block through 80):** Iterate `packets` and bind/unpack each item into `packet`. The body repeats per item; continue skips an iteration, break stops this loop, and return would exit the function.
- **Line 76 (block through 80):** Evaluate `packet['dns_type'] == 'response' and packet['dns_rcode'] == 3` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 77:** Evaluate `packet['destination_ip']` and assign/unpack the result to `client_ip`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 79 (block through 80):** Evaluate `client_ip` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 80:** Call `groups[client_ip].append`. Append one object/reference to the list/deque. It does not flatten an input list or deep-copy the object.
- **Line 82:** Create a list and bind/unpack it into `findings`. Lists retain ordered references and can be changed later with append/extend.
- **Line 84 (block through 110):** Iterate `groups.items()` and bind/unpack each item into `(client_ip, responses)`. The body repeats per item; continue skips an iteration, break stops this loop, and return would exit the function.
- **Line 85:** Call `responses.sort`. Sort this list in place using the supplied key. Group lists are ordered by timestamp before sliding-window expiry.
- **Line 86:** Evaluate `deque()` and assign/unpack the result to `window`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 88 (block through 110):** Iterate `responses` and bind/unpack each item into `packet`. The body repeats per item; continue skips an iteration, break stops this loop, and return would exit the function.
- **Line 89:** Call `window.append`. Append one object/reference to the list/deque. It does not flatten an input list or deep-copy the object.
- **Line 91 (block through 92):** Repeat while `packet['timestamp'] - window[0]['timestamp'] > window_seconds` remains true. Re-evaluate after each body run; the detector's expiry loop may remove several old events before a threshold is checked.
- **Line 92:** Call `window.popleft`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 94 (block through 110):** Evaluate `len(window) >= min_responses` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 95–109:** Call `findings.append`. Append one object/reference to the list/deque. It does not flatten an input list or deep-copy the object.
- **Line 110:** Exit the nearest loop. In first-trigger detector loops, this prevents later windows in the current group from emitting more findings; other groups can still be processed.
- **Line 111:** Exit this function and return `findings`. No later statement in this function executes on this path; callers may still continue their own processing.
- **Line 114 (block through 168):** Define `detect_rst_bursts` with parameters `packets, min_resets=5, window_seconds=10`. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 116 (block through 117):** Evaluate `min_resets < 2 or window_seconds <= 0` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 117:** Raise `ValueError('Invalid RST detection thresholds')`, interrupting normal control flow until a matching handler catches it. This path is not equivalent to an empty clean result.
- **Line 119:** Evaluate `defaultdict(list)` and assign/unpack the result to `groups`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 121 (block through 134):** Iterate `packets` and bind/unpack each item into `packet`. The body repeats per item; continue skips an iteration, break stops this loop, and return would exit the function.
- **Line 122:** Evaluate `packet['tcp_flags'] or ''` and assign/unpack the result to `flags`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 124 (block through 125):** Evaluate `'R' not in flags` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 125:** Skip the remainder of this nearest-loop iteration. Check which validation/denial/depth condition led here because evidence below it is not inspected on this path.
- **Line 127:** Evaluate `packet['source_ip']` and assign/unpack the result to `source`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 128:** Evaluate `packet['destination_ip']` and assign/unpack the result to `destination`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 130 (block through 131):** Evaluate `not source or not destination` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 131:** Skip the remainder of this nearest-loop iteration. Check which validation/denial/depth condition led here because evidence below it is not inspected on this path.
- **Line 133:** Evaluate `(source, destination)` and assign/unpack the result to `pair`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 134:** Call `groups[pair].append`. Append one object/reference to the list/deque. It does not flatten an input list or deep-copy the object.
- **Line 136:** Create a list and bind/unpack it into `findings`. Lists retain ordered references and can be changed later with append/extend.
- **Line 138 (block through 166):** Iterate `groups.items()` and bind/unpack each item into `((source, destination), resets)`. The body repeats per item; continue skips an iteration, break stops this loop, and return would exit the function.
- **Line 139:** Call `resets.sort`. Sort this list in place using the supplied key. Group lists are ordered by timestamp before sliding-window expiry.
- **Line 140:** Evaluate `deque()` and assign/unpack the result to `window`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 142 (block through 166):** Iterate `resets` and bind/unpack each item into `packet`. The body repeats per item; continue skips an iteration, break stops this loop, and return would exit the function.
- **Line 143:** Call `window.append`. Append one object/reference to the list/deque. It does not flatten an input list or deep-copy the object.
- **Line 145 (block through 146):** Repeat while `packet['timestamp'] - window[0]['timestamp'] > window_seconds` remains true. Re-evaluate after each body run; the detector's expiry loop may remove several old events before a threshold is checked.
- **Line 146:** Call `window.popleft`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 148 (block through 166):** Evaluate `len(window) >= min_resets` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 149–165:** Call `findings.append`. Append one object/reference to the list/deque. It does not flatten an input list or deep-copy the object.
- **Line 166:** Exit the nearest loop. In first-trigger detector loops, this prevents later windows in the current group from emitting more findings; other groups can still be processed.
- **Line 168:** Exit this function and return `findings`. No later statement in this function executes on this path; callers may still continue their own processing.
- **Line 171 (block through 226):** Define `detect_repeated_syn` with parameters `packets, min_syn=5, window_seconds=10`. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 173 (block through 174):** Evaluate `min_syn < 2 or window_seconds <= 0` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 174:** Raise `ValueError('Invalid SYN Detection Thresholds')`, interrupting normal control flow until a matching handler catches it. This path is not equivalent to an empty clean result.
- **Line 176:** Evaluate `defaultdict(list)` and assign/unpack the result to `groups`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 178 (block through 192):** Iterate `packets` and bind/unpack each item into `packet`. The body repeats per item; continue skips an iteration, break stops this loop, and return would exit the function.
- **Line 179:** Evaluate `packet['tcp_flags'] or ''` and assign/unpack the result to `flags`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 181 (block through 182):** Evaluate `'S' not in flags or 'A' in flags` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 182:** Skip the remainder of this nearest-loop iteration. Check which validation/denial/depth condition led here because evidence below it is not inspected on this path.
- **Line 184:** Evaluate `packet['source_ip']` and assign/unpack the result to `source`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 185:** Evaluate `packet['destination_ip']` and assign/unpack the result to `destination`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 186:** Evaluate `packet['destination_port']` and assign/unpack the result to `port`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 188 (block through 189):** Evaluate `not source or not destination or port is None` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 189:** Skip the remainder of this nearest-loop iteration. Check which validation/denial/depth condition led here because evidence below it is not inspected on this path.
- **Line 191:** Evaluate `(source, destination, port)` and assign/unpack the result to `key`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 192:** Call `groups[key].append`. Append one object/reference to the list/deque. It does not flatten an input list or deep-copy the object.
- **Line 194:** Create a list and bind/unpack it into `findings`. Lists retain ordered references and can be changed later with append/extend.
- **Line 196 (block through 225):** Iterate `groups.items()` and bind/unpack each item into `((source, destination, port), attempts)`. The body repeats per item; continue skips an iteration, break stops this loop, and return would exit the function.
- **Line 197:** Call `attempts.sort`. Sort this list in place using the supplied key. Group lists are ordered by timestamp before sliding-window expiry.
- **Line 198:** Evaluate `deque()` and assign/unpack the result to `window`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 200 (block through 225):** Iterate `attempts` and bind/unpack each item into `packet`. The body repeats per item; continue skips an iteration, break stops this loop, and return would exit the function.
- **Line 201:** Call `window.append`. Append one object/reference to the list/deque. It does not flatten an input list or deep-copy the object.
- **Line 203 (block through 204):** Repeat while `packet['timestamp'] - window[0]['timestamp'] > window_seconds` remains true. Re-evaluate after each body run; the detector's expiry loop may remove several old events before a threshold is checked.
- **Line 204:** Call `window.popleft`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 206 (block through 225):** Evaluate `len(window) >= min_syn` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 207–224:** Call `findings.append`. Append one object/reference to the list/deque. It does not flatten an input list or deep-copy the object.
- **Line 225:** Exit the nearest loop. In first-trigger detector loops, this prevents later windows in the current group from emitting more findings; other groups can still be processed.
- **Line 226:** Exit this function and return `findings`. No later statement in this function executes on this path; callers may still continue their own processing.
- **Line 229 (block through 290):** Define `detect_host_sweeps` with parameters `packets, min_hosts=5, window_seconds=10`. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 231 (block through 232):** Evaluate `min_hosts < 2 or window_seconds <= 0` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 232:** Raise `ValueError('Invalid Host Sweep Thresholds')`, interrupting normal control flow until a matching handler catches it. This path is not equivalent to an empty clean result.
- **Line 234:** Evaluate `defaultdict(list)` and assign/unpack the result to `groups`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 236 (block through 248):** Iterate `packets` and bind/unpack each item into `packet`. The body repeats per item; continue skips an iteration, break stops this loop, and return would exit the function.
- **Line 237:** Evaluate `packet['tcp_flags'] or ''` and assign/unpack the result to `flags`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 239 (block through 240):** Evaluate `'S' not in flags or 'A' in flags` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 240:** Skip the remainder of this nearest-loop iteration. Check which validation/denial/depth condition led here because evidence below it is not inspected on this path.
- **Line 242:** Evaluate `packet['source_ip']` and assign/unpack the result to `source`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 243:** Evaluate `packet['destination_ip']` and assign/unpack the result to `destination`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 245 (block through 246):** Evaluate `not source or not destination` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 246:** Skip the remainder of this nearest-loop iteration. Check which validation/denial/depth condition led here because evidence below it is not inspected on this path.
- **Line 248:** Call `groups[source].append`. Append one object/reference to the list/deque. It does not flatten an input list or deep-copy the object.
- **Line 250:** Create a list and bind/unpack it into `findings`. Lists retain ordered references and can be changed later with append/extend.
- **Line 252 (block through 288):** Iterate `groups.items()` and bind/unpack each item into `(source, attempts)`. The body repeats per item; continue skips an iteration, break stops this loop, and return would exit the function.
- **Line 253:** Call `attempts.sort`. Sort this list in place using the supplied key. Group lists are ordered by timestamp before sliding-window expiry.
- **Line 255:** Evaluate `deque()` and assign/unpack the result to `window`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 256:** Evaluate `Counter()` and assign/unpack the result to `host_counts`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 258 (block through 288):** Iterate `attempts` and bind/unpack each item into `packet`. The body repeats per item; continue skips an iteration, break stops this loop, and return would exit the function.
- **Line 259:** Call `window.append`. Append one object/reference to the list/deque. It does not flatten an input list or deep-copy the object.
- **Line 261:** Evaluate `packet['destination_ip']` and assign/unpack the result to `destination`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 262:** Update `host_counts[destination]`: add `1`. For a Counter/subscript this changes the stored count, including shared dictionaries passed by the caller.
- **Line 264 (block through 271):** Repeat while `packet['timestamp'] - window[0]['timestamp'] > window_seconds` remains true. Re-evaluate after each body run; the detector's expiry loop may remove several old events before a threshold is checked.
- **Line 265:** Evaluate `window.popleft()` and assign/unpack the result to `old_packet`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 266:** Evaluate `old_packet['destination_ip']` and assign/unpack the result to `old_host`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 268:** Update `host_counts[old_host]`: subtract `1`. For a Counter/subscript this changes the stored count, including shared dictionaries passed by the caller.
- **Line 270 (block through 271):** Evaluate `host_counts[old_host] == 0` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 271:** Delete `host_counts[old_host]`. In active Counter logic, deleting zero-count keys makes len(counter) count only active distinct values.
- **Line 273 (block through 288):** Evaluate `len(host_counts) >= min_hosts` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 274–287:** Call `findings.append`. Append one object/reference to the list/deque. It does not flatten an input list or deep-copy the object.
- **Line 288:** Exit the nearest loop. In first-trigger detector loops, this prevents later windows in the current group from emitting more findings; other groups can still be processed.
- **Line 290:** Exit this function and return `findings`. No later statement in this function executes on this path; callers may still continue their own processing.

## main.py

[Open pinned source](https://github.com/vineet-singh-saini/captrivex/blob/eb335506d5e120a6355d2083093ede8445552474/main.py).

### Exact function and method signatures

- [print_banner](https://github.com/vineet-singh-saini/captrivex/blob/eb335506d5e120a6355d2083093ede8445552474/main.py#L19): `print_banner()`.
- [filter_packets](https://github.com/vineet-singh-saini/captrivex/blob/eb335506d5e120a6355d2083093ede8445552474/main.py#L53): `filter_packets(packets, protocol=None)`.
- [capture_hash](https://github.com/vineet-singh-saini/captrivex/blob/eb335506d5e120a6355d2083093ede8445552474/main.py#L66): `capture_hash(file_path)`.
- [print_counts](https://github.com/vineet-singh-saini/captrivex/blob/eb335506d5e120a6355d2083093ede8445552474/main.py#L78): `print_counts(title, counts)`.
- [inspect_packet](https://github.com/vineet-singh-saini/captrivex/blob/eb335506d5e120a6355d2083093ede8445552474/main.py#L89): `inspect_packet(packet)`.
- [print_traffic_summary](https://github.com/vineet-singh-saini/captrivex/blob/eb335506d5e120a6355d2083093ede8445552474/main.py#L164): `print_traffic_summary(summary)`.
- [print_traffic_summary.heading](https://github.com/vineet-singh-saini/captrivex/blob/eb335506d5e120a6355d2083093ede8445552474/main.py#L167): `heading(number, title)`.
- [print_traffic_summary.print_table](https://github.com/vineet-singh-saini/captrivex/blob/eb335506d5e120a6355d2083093ede8445552474/main.py#L171): `print_table(number, title, data, column='ADDRESS')`.
- [print_security_findings](https://github.com/vineet-singh-saini/captrivex/blob/eb335506d5e120a6355d2083093ede8445552474/main.py#L246): `print_security_findings(findings)`.
- [print_results](https://github.com/vineet-singh-saini/captrivex/blob/eb335506d5e120a6355d2083093ede8445552474/main.py#L333): `print_results(summary, findings)`.
- [main](https://github.com/vineet-singh-saini/captrivex/blob/eb335506d5e120a6355d2083093ede8445552474/main.py#L340): `main()`.

### Import bindings

- Line 2: `argparse` is bound from `argparse`.
- Line 3: `hashlib` is bound from `hashlib`.
- Line 4: `json` is bound from `json`.
- Line 5: `sys` is bound from `sys`.
- Line 6: `Path` is bound from `pathlib.Path`.
- Line 7: `textwrap` is bound from `textwrap`.
- Line 8: `analyze_traffic` is bound from `analyzer.analyze_traffic`.
- Line 9: `detect_port_scans` is bound from `detections.detect_port_scans`.
- Line 9: `detect_nxdomain_bursts` is bound from `detections.detect_nxdomain_bursts`.
- Line 9: `detect_rst_bursts` is bound from `detections.detect_rst_bursts`.
- Line 9: `detect_repeated_syn` is bound from `detections.detect_repeated_syn`.
- Line 9: `detect_host_sweeps` is bound from `detections.detect_host_sweeps`.
- Line 10: `read_packets` is bound from `parser.read_packets`.
- Line 427: `traceback` is bound from `traceback`.

### Source with original line numbers

```python
0001
0002  import argparse
0003  import hashlib
0004  import json
0005  import sys
0006  from pathlib import Path
0007  import textwrap
0008  from analyzer import analyze_traffic
0009  from detections import detect_port_scans,detect_nxdomain_bursts,detect_rst_bursts,detect_repeated_syn,detect_host_sweeps
0010  from parser import read_packets
0011
0012  CYAN = "\033[96m"
0013  RESET = "\033[0m"
0014
0015
0016
0017  AUTHOR = "Vineet Singh Saini"
0018
0019  def print_banner():
0020      """Display the CAPTRIVEX terminal startup banner."""
0021
0022      logo = r"""
0023    ____      _      ____    _____   ____    ___  __     __  _____  __  __
0024   / ___|    / \    |  _ \  |_   _| |  _ \  |_ _| \ \   / / | ____| \ \/ /
0025  | |       / _ \   | |_) |   | |   | |_) |  | |   \ \ / /  |  _|    \  /
0026  | |___   / ___ \  |  __/    | |   |  _ <   | |    \ V /   | |___   /  \
0027   \____| /_/   \_\ |_|       |_|   |_| \_\ |___|    \_/    |_____| /_/\_\
0028  """
0029
0030      line = "=" * 76
0031
0032      print()
0033      print(f"{CYAN}{line}{RESET}")
0034      print(f"{CYAN}{logo}{RESET}")
0035      print(f"{CYAN}{'-' * 76}{RESET}")
0036
0037      print("  OFFLINE NETWORK FORENSICS & ANOMALY DETECTION")
0038      print()
0039      print(f"{CYAN}  [ CAPTURE ] ---- [ ANALYZE ] ---- [ DETECT ]{RESET}")
0040      print()
0041      print("  Version    : 1.0")
0042      print("  Engine     : Python / Scapy")
0043      print("  Interface  : Command Line")
0044      print("  Mode       : Offline PCAP Analysis")
0045      print(f"  Developer  : {AUTHOR}")
0046
0047      print(f"{CYAN}{line}{RESET}")
0048      print(f"{CYAN}  [*] Every packet leaves a trace.{RESET}")
0049      print()
0050
0051
0052
0053  def filter_packets(packets, protocol=None):
0054      filtered = []
0055
0056      for packet in packets:
0057          if protocol is None or packet['protocol'] == protocol:
0058              filtered.append(packet)
0059
0060      return filtered
0061
0062
0063
0064
0065
0066  def capture_hash(file_path):
0067
0068      digest = hashlib.sha256()
0069      with file_path.open("rb") as capture:
0070          while True:
0071              chunk = capture.read(1024 * 1024)
0072              if not chunk:
0073                  break
0074              digest.update(chunk)
0075      return digest.hexdigest()
0076
0077
0078  def print_counts(title, counts):
0079      print(f"\n{title}")
0080      print("-" * 45)
0081      if not counts:
0082          print("No data")
0083      for name, count in counts.items():
0084          print(f"{str(name):<30} {count:>8}")
0085
0086
0087
0088
0089  def inspect_packet(packet):
0090      print("\n" + "=" * 55)
0091      print("           CAPTRIVEX - PACKET INSPECTOR")
0092      print("=" * 55)
0093
0094      print("\n[+] PACKET INFORMATION")
0095      print("-" * 55)
0096      print(f"Packet Number    : {packet['number']}")
0097      print(f"Timestamp        : {packet['time_utc']}")
0098      print(f"Packet Size      : {packet['size']} bytes")
0099
0100      print("\n[+] NETWORK LAYER")
0101      print("-" * 55)
0102      print(f"Source IP        : {packet['source_ip'] or 'N/A'}")
0103      print(f"Destination IP   : {packet['destination_ip'] or 'N/A'}")
0104
0105      print("\n[+] TRANSPORT LAYER")
0106      print("-" * 55)
0107      print(f"Protocol         : {packet['protocol']}")
0108
0109      if packet["protocol"] in ("TCP", "UDP"):
0110          print(f"Source Port      : {packet['source_port']}")
0111          print(f"Destination Port : {packet['destination_port']}")
0112
0113      if packet["protocol"] == "TCP":
0114          print(f"TCP Flags        : {packet['tcp_flags']}")
0115
0116      if packet["dns_type"] is not None:
0117          print("\n[+] DNS INFORMATION")
0118          print("-" * 55)
0119          print(f"Message Type     : {packet['dns_type']}")
0120          print(f"Domain           : {packet['dns_domain']}")
0121
0122          if packet["dns_type"] == "response":
0123              print(f"Response Code    : {packet['dns_rcode']}")
0124
0125
0126      if packet["protocol"] == "ICMP":
0127          print("\n[+] ICMP INFORMATION")
0128          print("-" * 55)
0129
0130          icmp_names = {
0131              0: "Echo Reply",
0132              3: "Destination Unreachable",
0133              8: "Echo Request",
0134              11: "Time Exceeded"
0135          }
0136
0137          icmp_type = packet["icmp_type"]
0138          message = icmp_names.get(icmp_type, "Other")
0139
0140          print(f"ICMP Type : {icmp_type} ({message})")
0141          print(f"ICMP Code : {packet['icmp_code']}")
0142
0143      if packet["protocol"] == "ARP":
0144          print("\n[+] ARP INFORMATION")
0145          print("-" * 55)
0146
0147          operation = "Request" if packet["arp_op"] == 1 else (
0148              "Reply" if packet["arp_op"] == 2 else "Other"
0149          )
0150
0151          print(f"Operation  : {operation}")
0152          print(f"Sender IP  : {packet['arp_sender_ip']}")
0153          print(f"Target IP  : {packet['arp_target_ip']}")
0154          print(f"Sender MAC : {packet['arp_sender_mac']}")
0155          print(f"Target MAC : {packet['arp_target_mac']}")
0156
0157
0158
0159      print("\n[+] Packet inspection completed.\n")
0160
0161
0162
0163
0164  def print_traffic_summary(summary):
0165      total = summary["total_packets"]
0166
0167      def heading(number, title):
0168          print(f"\n{CYAN}[{number}] {title}{RESET}")
0169          print(f"{CYAN}{'-' * 50}{RESET}")
0170
0171      def print_table(number, title, data, column="ADDRESS"):
0172          heading(number, title)
0173          print(f"  {column:<30} PACKETS")
0174
0175          if not data:
0176              print("  No data available")
0177              return
0178
0179          for name, count in data.items():
0180              print(f"  {str(name):<30} {count:>7}")
0181
0182      print(f"\n{CYAN}{'=' * 50}")
0183      print("       CAPTRIVEX / TRAFFIC ANALYSIS")
0184      print(f"{'=' * 50}{RESET}")
0185
0186      heading("01", "CAPTURE OVERVIEW")
0187      print(f"  Packets analyzed  : {total:,}")
0188      print(f"  Captured bytes    : {summary['total_bytes']:,}")
0189      print(f"  Capture duration  : {summary['duration_seconds']} seconds")
0190
0191      heading("02", "PROTOCOL DISTRIBUTION")
0192
0193      for protocol, count in summary["protocols"].items():
0194          percentage = (count / total * 100) if total else 0
0195          filled = round(percentage / 5)
0196          bar = "#" * filled + "." * (20 - filled)
0197
0198          print(
0199              f"  {protocol:<7} {count:>4}  "
0200              f"{CYAN}[{bar}]{RESET} {percentage:>5.1f}%"
0201          )
0202
0203      print_table(
0204          "03", "TOP SOURCE ADDRESSES",
0205          summary["top_source_ips"]
0206      )
0207
0208      print_table(
0209          "04", "TOP DESTINATION ADDRESSES",
0210          summary["top_destination_ips"]
0211      )
0212
0213      print_table(
0214          "05", "MOST TARGETED PORTS",
0215          summary["top_destination_ports"],
0216          column="PORT"
0217      )
0218
0219      print_table(
0220          "06", "MOST QUERIED DOMAINS",
0221          summary["top_domains"],
0222          column="DOMAIN"
0223      )
0224
0225      heading("07", "DNS & TCP STATISTICS")
0226      print(f"  DNS Queries       : {summary['dns_queries']}")
0227      print(f"  DNS Responses     : {summary['dns_responses']}")
0228      print(f"  NXDOMAIN Responses: {summary['nxdomain_responses']}")
0229      print(f"  TCP SYN Packets   : {summary['tcp_syn_packets']}")
0230      print(f"  TCP RST Packets   : {summary['tcp_rst_packets']}")
0231
0232      heading("08", "ICMP & ARP STATISTICS")
0233      print(f"  ICMP Echo Requests: {summary.get('icmp_echo_requests', 0)}")
0234      print(f"  ICMP Echo Replies : {summary.get('icmp_echo_replies', 0)}")
0235      print(f"  ARP Requests      : {summary.get('arp_requests', 0)}")
0236      print(f"  ARP Replies       : {summary.get('arp_replies', 0)}")
0237
0238      print(f"\n{CYAN}{'-' * 50}")
0239      print("[+] Traffic analysis completed.")
0240      print(f"{'-' * 50}{RESET}\n")
0241
0242
0243
0244
0245
0246  def print_security_findings(findings):
0247      print(f"\n{CYAN}{'=' * 50}")
0248      print("       CAPTRIVEX / SECURITY DETECTION REPORT")
0249      print(f"{'=' * 50}{RESET}")
0250
0251      print(f"\n  Total security findings : {len(findings)}")
0252
0253      if not findings:
0254          print("\n  [+] No configured detection rules matched.")
0255          return
0256
0257      for number, finding in enumerate(findings, start=1):
0258          print(f"\n{CYAN}[{number:02}] {finding['title'].upper()}")
0259          print(f"{'-' * 50}{RESET}")
0260
0261          print(f"  Severity          : {finding['severity'].upper()}")
0262
0263          if "source_ip" in finding:
0264              print(f"  Source IP         : {finding['source_ip']}")
0265
0266          if "destination_ip" in finding:
0267              print(f"  Destination IP    : {finding['destination_ip']}")
0268
0269          if "client_ip" in finding:
0270              print(f"  Client IP         : {finding['client_ip']}")
0271
0272          if "distinct_ports" in finding:
0273              print(f"  Distinct ports    : {finding['distinct_ports']}")
0274
0275          if "ports" in finding:
0276              ports = ", ".join(map(str, finding["ports"]))
0277              print(f"  Target ports      : {ports}")
0278
0279          if "target_port" in finding:
0280              print(f"  Target port       : {finding['target_port']}")
0281
0282          if "count" in finding:
0283              print(f"  NXDOMAIN count    : {finding['count']}")
0284
0285          if "rst_count" in finding:
0286              print(f"  TCP RST packets   : {finding['rst_count']}")
0287
0288          if "syn_count" in finding:
0289              print(f"  TCP SYN packets   : {finding['syn_count']}")
0290
0291          if "distinct_hosts" in finding:
0292              print(f"  Hosts contacted   : {finding['distinct_hosts']}")
0293
0294          if "destination_ips" in finding:
0295              print(f"\n{CYAN}  DESTINATION HOSTS{RESET}")
0296
0297              for ip in finding["destination_ips"]:
0298                  print(f"    - {ip}")
0299
0300          print(f"\n{CYAN}  EVIDENCE{RESET}")
0301
0302          packets = ", ".join(map(str, finding["packet_numbers"]))
0303          print(f"  Packet numbers    : {packets}")
0304
0305          if "start_time" in finding:
0306              print(f"  First seen        : {finding['start_time']}")
0307              print(f"  Last seen         : {finding['end_time']}")
0308
0309          print(f"\n{CYAN}  DETECTION RULE{RESET}")
0310          print(textwrap.fill(
0311              finding["rule"],
0312              width=65,
0313              initial_indent="    ",
0314              subsequent_indent="    "
0315          ))
0316
0317          print(f"\n{CYAN}  ANALYST NOTE{RESET}")
0318          print(textwrap.fill(
0319              finding["note"],
0320              width=65,
0321              initial_indent="    ",
0322              subsequent_indent="    "
0323          ))
0324
0325      print(f"\n{CYAN}{'-' * 50}")
0326      print("[+] Security analysis completed.")
0327      print(f"{'-' * 50}{RESET}\n")
0328
0329
0330
0331
0332
0333  def print_results(summary, findings):
0334      print_traffic_summary(summary)
0335      print_security_findings(findings)
0336
0337
0338
0339
0340  def main():
0341      cli = argparse.ArgumentParser(description="Offline network traffic analyzer")
0342      cli.add_argument("capture", type=Path, help="Path to a .pcap capture")
0343      cli.add_argument("--all", action="store_true", help="Show complete traffic statistics and security findings")
0344      cli.add_argument("--show-packets", action="store_true", help="Print each parsed packet")
0345      cli.add_argument("--packet", type=int, metavar="N", help="Inspect a specific packet using its packet number")
0346      cli.add_argument("--json", type=Path, help="Save the results as JSON")
0347      cli.add_argument("--min-ports", type=int, default=5, help="Port-scan threshold (default: 5)")
0348      cli.add_argument("--window", type=float, default=10, help="Time window in seconds (default: 10)")
0349      cli.add_argument("--protocol", type=str.upper, choices=["TCP", "UDP","ICMP", "ARP", "OTHER"], help="Filter displayed packets by protocol")
0350      args = cli.parse_args()
0351      print_banner()
0352
0353      if args.min_ports < 2 or args.window <= 0:
0354          cli.error("--min-ports must be >= 2 and --window must be > 0")
0355
0356      if args.json and args.json.resolve() == args.capture.resolve():
0357          cli.error("JSON output cannot overwrite the input capture")
0358
0359      try:
0360          packets = read_packets(args.capture)
0361
0362
0363          if args.packet is not None:
0364              if args.packet < 1 or args.packet > len(packets):
0365                  raise ValueError(
0366                      f"Packet number must be between 1 and {len(packets)}"
0367                  )
0368
0369              selected_packet = packets[args.packet - 1]
0370              inspect_packet(selected_packet)
0371
0372
0373          summary = analyze_traffic(packets)
0374          findings = detect_port_scans(packets, args.min_ports, args.window)
0375          findings.extend(detect_nxdomain_bursts(packets))
0376          findings.extend(detect_rst_bursts(packets))
0377          findings.extend(detect_repeated_syn(packets))
0378          findings.extend(detect_host_sweeps(packets))
0379          filtered_packets = filter_packets(packets, args.protocol)
0380
0381          if args.all:
0382              print_results(summary, findings)
0383
0384          if args.show_packets or args.protocol:
0385              print(f"\nMATCHING PACKETS: {len(filtered_packets)} / {len(packets)} \n")
0386
0387              for packet in filtered_packets:
0388
0389                  if packet["protocol"] == "ARP":
0390                      details = (
0391                          f"{packet['arp_sender_ip']} -> {packet['arp_target_ip']} "
0392                          f"ARP Operation: {packet['arp_op']}"
0393                      )
0394
0395                  elif packet["protocol"] == "ICMP":
0396                      details = (
0397                          f"{packet['source_ip']} -> {packet['destination_ip']} "
0398                          f"ICMP Type: {packet['icmp_type']} "
0399                          f"Code: {packet['icmp_code']}"
0400                      )
0401
0402                  else:
0403                      details = (
0404                          f"{packet['source_ip']} -> {packet['destination_ip']} "
0405                          f"{packet['protocol']} Port: {packet['destination_port']}"
0406                      )
0407
0408                  print(f"Packet {packet['number']}: {details}")
0409
0410
0411
0412
0413          if args.json:
0414              result = {
0415                  "capture_file": args.capture.name,
0416                  "capture_sha256": capture_hash(args.capture),
0417                  "summary": summary,
0418                  "findings": findings,
0419                  "packets": packets,
0420              }
0421              args.json.parent.mkdir(parents=True, exist_ok=True)
0422              args.json.write_text(json.dumps(result, indent=2), encoding="utf-8")
0423              print(f"\nJSON saved to: {args.json}")
0424
0425          return 0
0426      except (OSError, ValueError) as error:
0427          import traceback
0428          traceback.print_exc()
0429          return 1
0430
0431
0432  if __name__ == "__main__":
0433      raise SystemExit(main())
```

### Execution notes by statement

- **Line 2:** Import the named module(s) and bind them in this module's namespace. Importing can execute a module's top-level code; it does not execute every function body.
- **Line 3:** Import the named module(s) and bind them in this module's namespace. Importing can execute a module's top-level code; it does not execute every function body.
- **Line 4:** Import the named module(s) and bind them in this module's namespace. Importing can execute a module's top-level code; it does not execute every function body.
- **Line 5:** Import the named module(s) and bind them in this module's namespace. Importing can execute a module's top-level code; it does not execute every function body.
- **Line 6:** Import selected names from `pathlib`. The library reference explains their purpose; this statement makes those names available to later code.
- **Line 7:** Import the named module(s) and bind them in this module's namespace. Importing can execute a module's top-level code; it does not execute every function body.
- **Line 8:** Import selected names from `analyzer`. The library reference explains their purpose; this statement makes those names available to later code.
- **Line 9:** Import selected names from `detections`. The library reference explains their purpose; this statement makes those names available to later code.
- **Line 10:** Import selected names from `parser`. The library reference explains their purpose; this statement makes those names available to later code.
- **Line 12:** Evaluate `'\x1b[96m'` and assign/unpack the result to `CYAN`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 13:** Evaluate `'\x1b[0m'` and assign/unpack the result to `RESET`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 17:** Evaluate `'Vineet Singh Saini'` and assign/unpack the result to `AUTHOR`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 19 (block through 49):** Define `print_banner` with parameters ``. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 20:** String documentation/literal expression. A leading function/module/class string can be a docstring; text alone does not execute a scan or establish a security guarantee.
- **Line 22–28:** Evaluate `'\n  ____      _      ____    _____   ____    ___  __     __  _____  __  __\n / ___|    / \\    |  _ \\  |_   _| |  _ \\  |_ _| \\ \\   / / | ____| \\ \\/ /\n| |       / _ \\   ...` and assign/unpack the result to `logo`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 30:** Evaluate `'=' * 76` and assign/unpack the result to `line`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 32:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 33:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 34:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 35:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 37:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 38:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 39:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 40:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 41:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 42:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 43:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 44:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 45:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 47:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 48:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 49:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 53 (block through 60):** Define `filter_packets` with parameters `packets, protocol=None`. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 54:** Create a list and bind/unpack it into `filtered`. Lists retain ordered references and can be changed later with append/extend.
- **Line 56 (block through 58):** Iterate `packets` and bind/unpack each item into `packet`. The body repeats per item; continue skips an iteration, break stops this loop, and return would exit the function.
- **Line 57 (block through 58):** Evaluate `protocol is None or packet['protocol'] == protocol` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 58:** Call `filtered.append`. Append one object/reference to the list/deque. It does not flatten an input list or deep-copy the object.
- **Line 60:** Exit this function and return `filtered`. No later statement in this function executes on this path; callers may still continue their own processing.
- **Line 66 (block through 75):** Define `capture_hash` with parameters `file_path`. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 68:** Evaluate `hashlib.sha256()` and assign/unpack the result to `digest`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 69 (block through 74):** Enter context manager(s): `file_path.open('rb')`. The context exit runs on leaving the block, allowing files/readers/sockets to release resources.
- **Line 70 (block through 74):** Repeat while `True` remains true. Re-evaluate after each body run; the detector's expiry loop may remove several old events before a threshold is checked.
- **Line 71:** Evaluate `capture.read(1024 * 1024)` and assign/unpack the result to `chunk`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 72 (block through 73):** Evaluate `not chunk` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 73:** Exit the nearest loop. In first-trigger detector loops, this prevents later windows in the current group from emitting more findings; other groups can still be processed.
- **Line 74:** Call `digest.update`. Update the receiver with the supplied data: a digest incorporates bytes, while a mapping incorporates key/value entries. The receiver's type determines the operation.
- **Line 75:** Exit this function and return `digest.hexdigest()`. No later statement in this function executes on this path; callers may still continue their own processing.
- **Line 78 (block through 84):** Define `print_counts` with parameters `title, counts`. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 79:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 80:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 81 (block through 82):** Evaluate `not counts` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 82:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 83 (block through 84):** Iterate `counts.items()` and bind/unpack each item into `(name, count)`. The body repeats per item; continue skips an iteration, break stops this loop, and return would exit the function.
- **Line 84:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 89 (block through 159):** Define `inspect_packet` with parameters `packet`. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 90:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 91:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 92:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 94:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 95:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 96:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 97:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 98:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 100:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 101:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 102:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 103:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 105:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 106:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 107:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 109 (block through 111):** Evaluate `packet['protocol'] in ('TCP', 'UDP')` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 110:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 111:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 113 (block through 114):** Evaluate `packet['protocol'] == 'TCP'` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 114:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 116 (block through 123):** Evaluate `packet['dns_type'] is not None` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 117:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 118:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 119:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 120:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 122 (block through 123):** Evaluate `packet['dns_type'] == 'response'` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 123:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 126 (block through 141):** Evaluate `packet['protocol'] == 'ICMP'` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 127:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 128:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 130–135:** Create the dictionary assigned to `icmp_names`. Each key maps to the corresponding expression's value; mutable fields/objects are not automatically deep-copied. Field meanings are in the project deep dive.
- **Line 137:** Evaluate `packet['icmp_type']` and assign/unpack the result to `icmp_type`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 138:** Evaluate `icmp_names.get(icmp_type, 'Other')` and assign/unpack the result to `message`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 140:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 141:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 143 (block through 155):** Evaluate `packet['protocol'] == 'ARP'` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 144:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 145:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 147–149:** Evaluate `'Request' if packet['arp_op'] == 1 else 'Reply' if packet['arp_op'] == 2 else 'Other'` and assign/unpack the result to `operation`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 151:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 152:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 153:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 154:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 155:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 159:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 164 (block through 240):** Define `print_traffic_summary` with parameters `summary`. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 165:** Evaluate `summary['total_packets']` and assign/unpack the result to `total`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 167 (block through 169):** Define `heading` with parameters `number, title`. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 168:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 169:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 171 (block through 180):** Define `print_table` with parameters `number, title, data, column='ADDRESS'`. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 172:** Call `heading`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 173:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 175 (block through 177):** Evaluate `not data` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 176:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 177:** Exit this function and return `None`. No later statement in this function executes on this path; callers may still continue their own processing.
- **Line 179 (block through 180):** Iterate `data.items()` and bind/unpack each item into `(name, count)`. The body repeats per item; continue skips an iteration, break stops this loop, and return would exit the function.
- **Line 180:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 182:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 183:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 184:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 186:** Call `heading`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 187:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 188:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 189:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 191:** Call `heading`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 193 (block through 201):** Iterate `summary['protocols'].items()` and bind/unpack each item into `(protocol, count)`. The body repeats per item; continue skips an iteration, break stops this loop, and return would exit the function.
- **Line 194:** Evaluate `count / total * 100 if total else 0` and assign/unpack the result to `percentage`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 195:** Evaluate `round(percentage / 5)` and assign/unpack the result to `filled`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 196:** Evaluate `'#' * filled + '.' * (20 - filled)` and assign/unpack the result to `bar`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 198–201:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 203–206:** Call `print_table`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 208–211:** Call `print_table`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 213–217:** Call `print_table`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 219–223:** Call `print_table`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 225:** Call `heading`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 226:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 227:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 228:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 229:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 230:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 232:** Call `heading`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 233:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 234:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 235:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 236:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 238:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 239:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 240:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 246 (block through 327):** Define `print_security_findings` with parameters `findings`. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 247:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 248:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 249:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 251:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 253 (block through 255):** Evaluate `not findings` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 254:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 255:** Exit this function and return `None`. No later statement in this function executes on this path; callers may still continue their own processing.
- **Line 257 (block through 323):** Iterate `enumerate(findings, start=1)` and bind/unpack each item into `(number, finding)`. The body repeats per item; continue skips an iteration, break stops this loop, and return would exit the function.
- **Line 258:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 259:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 261:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 263 (block through 264):** Evaluate `'source_ip' in finding` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 264:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 266 (block through 267):** Evaluate `'destination_ip' in finding` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 267:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 269 (block through 270):** Evaluate `'client_ip' in finding` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 270:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 272 (block through 273):** Evaluate `'distinct_ports' in finding` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 273:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 275 (block through 277):** Evaluate `'ports' in finding` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 276:** Evaluate `', '.join(map(str, finding['ports']))` and assign/unpack the result to `ports`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 277:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 279 (block through 280):** Evaluate `'target_port' in finding` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 280:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 282 (block through 283):** Evaluate `'count' in finding` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 283:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 285 (block through 286):** Evaluate `'rst_count' in finding` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 286:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 288 (block through 289):** Evaluate `'syn_count' in finding` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 289:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 291 (block through 292):** Evaluate `'distinct_hosts' in finding` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 292:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 294 (block through 298):** Evaluate `'destination_ips' in finding` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 295:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 297 (block through 298):** Iterate `finding['destination_ips']` and bind/unpack each item into `ip`. The body repeats per item; continue skips an iteration, break stops this loop, and return would exit the function.
- **Line 298:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 300:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 302:** Evaluate `', '.join(map(str, finding['packet_numbers']))` and assign/unpack the result to `packets`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 303:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 305 (block through 307):** Evaluate `'start_time' in finding` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 306:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 307:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 309:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 310–315:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 317:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 318–323:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 325:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 326:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 327:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 333 (block through 335):** Define `print_results` with parameters `summary, findings`. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 334:** Call `print_traffic_summary`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 335:** Call `print_security_findings`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 340 (block through 429):** Define `main` with parameters ``. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 341:** Evaluate `argparse.ArgumentParser(description='Offline network traffic analyzer')` and assign/unpack the result to `cli`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 342:** Call `cli.add_argument`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 343:** Call `cli.add_argument`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 344:** Call `cli.add_argument`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 345:** Call `cli.add_argument`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 346:** Call `cli.add_argument`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 347:** Call `cli.add_argument`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 348:** Call `cli.add_argument`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 349:** Call `cli.add_argument`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 350:** Evaluate `cli.parse_args()` and assign/unpack the result to `args`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 351:** Call `print_banner`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 353 (block through 354):** Evaluate `args.min_ports < 2 or args.window <= 0` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 354:** Call `cli.error`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 356 (block through 357):** Evaluate `args.json and args.json.resolve() == args.capture.resolve()` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 357:** Call `cli.error`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 359 (block through 429):** Execute the protected block. Listed except clauses handle matching failures; other exceptions propagate. Any finally block runs as execution leaves this try, but does not cover operations before the try begins.
- **Line 360:** Evaluate `read_packets(args.capture)` and assign/unpack the result to `packets`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 363 (block through 370):** Evaluate `args.packet is not None` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 364 (block through 367):** Evaluate `args.packet < 1 or args.packet > len(packets)` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 365–367:** Raise `ValueError(f'Packet number must be between 1 and {len(packets)}')`, interrupting normal control flow until a matching handler catches it. This path is not equivalent to an empty clean result.
- **Line 369:** Evaluate `packets[args.packet - 1]` and assign/unpack the result to `selected_packet`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 370:** Call `inspect_packet`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 373:** Evaluate `analyze_traffic(packets)` and assign/unpack the result to `summary`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 374:** Evaluate `detect_port_scans(packets, args.min_ports, args.window)` and assign/unpack the result to `findings`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 375:** Call `findings.extend`. Add each element of the supplied iterable to the result list. This keeps finding dictionaries as individual elements rather than nesting a returned list.
- **Line 376:** Call `findings.extend`. Add each element of the supplied iterable to the result list. This keeps finding dictionaries as individual elements rather than nesting a returned list.
- **Line 377:** Call `findings.extend`. Add each element of the supplied iterable to the result list. This keeps finding dictionaries as individual elements rather than nesting a returned list.
- **Line 378:** Call `findings.extend`. Add each element of the supplied iterable to the result list. This keeps finding dictionaries as individual elements rather than nesting a returned list.
- **Line 379:** Evaluate `filter_packets(packets, args.protocol)` and assign/unpack the result to `filtered_packets`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 381 (block through 382):** Evaluate `args.all` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 382:** Call `print_results`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 384 (block through 408):** Evaluate `args.show_packets or args.protocol` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 385:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 387 (block through 408):** Iterate `filtered_packets` and bind/unpack each item into `packet`. The body repeats per item; continue skips an iteration, break stops this loop, and return would exit the function.
- **Line 389 (block through 406):** Evaluate `packet['protocol'] == 'ARP'` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 390–393:** Evaluate `f"{packet['arp_sender_ip']} -> {packet['arp_target_ip']} ARP Operation: {packet['arp_op']}"` and assign/unpack the result to `details`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 395 (block through 406):** Evaluate `packet['protocol'] == 'ICMP'` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 396–400:** Evaluate `f"{packet['source_ip']} -> {packet['destination_ip']} ICMP Type: {packet['icmp_type']} Code: {packet['icmp_code']}"` and assign/unpack the result to `details`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 403–406:** Evaluate `f"{packet['source_ip']} -> {packet['destination_ip']} {packet['protocol']} Port: {packet['destination_port']}"` and assign/unpack the result to `details`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 408:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 413 (block through 423):** Evaluate `args.json` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 414–420:** Create the dictionary assigned to `result`. Each key maps to the corresponding expression's value; mutable fields/objects are not automatically deep-copied. Field meanings are in the project deep dive.
- **Line 421:** Call `args.json.parent.mkdir`. Create the selected directory, including parents/allowing existing directory if those options are set.
- **Line 422:** Call `args.json.write_text`. Write text to the named local file using the declared encoding. Existing fixed filenames can be replaced, so output paths and format order matter.
- **Line 423:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 425:** Exit this function and return `0`. No later statement in this function executes on this path; callers may still continue their own processing.
- **Line 427:** Import the named module(s) and bind them in this module's namespace. Importing can execute a module's top-level code; it does not execute every function body.
- **Line 428:** Call `traceback.print_exc`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 429:** Exit this function and return `1`. No later statement in this function executes on this path; callers may still continue their own processing.
- **Line 432 (block through 433):** Evaluate `__name__ == '__main__'` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 433:** Raise `SystemExit(main())`, interrupting normal control flow until a matching handler catches it. This path is not equivalent to an empty clean result.

## parser.py

[Open pinned source](https://github.com/vineet-singh-saini/captrivex/blob/eb335506d5e120a6355d2083093ede8445552474/parser.py).

### Exact function and method signatures

- [read_packets](https://github.com/vineet-singh-saini/captrivex/blob/eb335506d5e120a6355d2083093ede8445552474/parser.py#L12): `read_packets(file_path)`.

### Import bindings

- Line 2: `datetime` is bound from `datetime.datetime`.
- Line 2: `timezone` is bound from `datetime.timezone`.
- Line 3: `Path` is bound from `pathlib.Path`.
- Line 4: `ARP` is bound from `scapy.layers.l2.ARP`.
- Line 5: `Scapy_Exception` is bound from `scapy.error.Scapy_Exception`.
- Line 6: `DNS` is bound from `scapy.layers.dns.DNS`.
- Line 7: `IP` is bound from `scapy.layers.inet.IP`.
- Line 7: `TCP` is bound from `scapy.layers.inet.TCP`.
- Line 7: `UDP` is bound from `scapy.layers.inet.UDP`.
- Line 7: `ICMP` is bound from `scapy.layers.inet.ICMP`.
- Line 8: `IPv6` is bound from `scapy.layers.inet6.IPv6`.
- Line 9: `PcapReader` is bound from `scapy.utils.PcapReader`.

### Source with original line numbers

```python
0001
0002  from datetime import datetime, timezone
0003  from pathlib import Path
0004  from scapy.layers.l2 import ARP
0005  from scapy.error import Scapy_Exception
0006  from scapy.layers.dns import DNS
0007  from scapy.layers.inet import IP, TCP, UDP, ICMP
0008  from scapy.layers.inet6 import IPv6
0009  from scapy.utils import PcapReader
0010
0011
0012  def read_packets(file_path):
0013
0014      file_path = Path(file_path)
0015
0016      if not file_path.is_file():
0017          raise FileNotFoundError(f"Capture not found: {file_path}")
0018
0019      records = []
0020
0021      try:
0022          with PcapReader(str(file_path)) as capture:
0023              for number, packet in enumerate(capture, start=1):
0024                  timestamp = float(packet.time)
0025
0026                  record = {
0027                      "number": number,
0028                      "timestamp": timestamp,
0029                      "time_utc": datetime.fromtimestamp(
0030                          timestamp, timezone.utc
0031                      ).isoformat(timespec="microseconds"),
0032                      "size": len(packet),
0033                      "source_ip": None,
0034                      "destination_ip": None,
0035                      "protocol": "OTHER",
0036                      "source_port": None,
0037                      "destination_port": None,
0038                      "tcp_flags": None,
0039                      "icmp_type": None,
0040                      "icmp_code": None,
0041
0042                      "arp_op": None,
0043                      "arp_sender_ip": None,
0044                      "arp_target_ip": None,
0045                      "arp_sender_mac": None,
0046                      "arp_target_mac": None,
0047                      "dns_type": None,
0048                      "dns_domain": None,
0049                      "dns_rcode": None,
0050                  }
0051
0052                  if packet.haslayer(IP):
0053                      record["source_ip"] = packet[IP].src
0054                      record["destination_ip"] = packet[IP].dst
0055                  elif packet.haslayer(IPv6):
0056                      record["source_ip"] = packet[IPv6].src
0057                      record["destination_ip"] = packet[IPv6].dst
0058
0059                  if packet.haslayer(TCP):
0060                      tcp = packet[TCP]
0061                      record["protocol"] = "TCP"
0062                      record["source_port"] = int(tcp.sport)
0063                      record["destination_port"] = int(tcp.dport)
0064                      record["tcp_flags"] = str(tcp.flags)
0065                  elif packet.haslayer(UDP):
0066                      udp = packet[UDP]
0067                      record["protocol"] = "UDP"
0068                      record["source_port"] = int(udp.sport)
0069                      record["destination_port"] = int(udp.dport)
0070
0071                  elif packet.haslayer(ICMP):
0072                      icmp = packet[ICMP]
0073
0074                      record["protocol"] = "ICMP"
0075                      record["icmp_type"] = int(icmp.type)
0076                      record["icmp_code"] = int(icmp.code)
0077
0078                  elif packet.haslayer(ARP):
0079                      arp = packet[ARP]
0080
0081                      record["protocol"] = "ARP"
0082                      record["arp_op"] = int(arp.op)
0083
0084                      record["arp_sender_ip"] = arp.psrc
0085                      record["arp_target_ip"] = arp.pdst
0086
0087                      record["arp_sender_mac"] = arp.hwsrc
0088                      record["arp_target_mac"] = arp.hwdst
0089
0090                  if packet.haslayer(DNS):
0091                      dns = packet[DNS]
0092                      if dns.qr == 1:
0093                          record["dns_type"] = "response"
0094                      else:
0095                          record["dns_type"] = "query"
0096
0097                      if dns.qr == 1:
0098                          record["dns_rcode"] = int(dns.rcode)
0099
0100                      if dns.qd:
0101
0102                          if isinstance(dns.qd, list):
0103                              question = dns.qd[0]
0104                          else:
0105                              question = dns.qd
0106                          name = question.qname
0107                          if isinstance(name, bytes):
0108                              name = name.decode("ascii", errors="replace")
0109                          record["dns_domain"] = str(name).rstrip(".").lower()
0110
0111                  records.append(record)
0112
0113      except (Scapy_Exception, OSError, EOFError, ValueError) as error:
0114          raise ValueError(f"Unable to read the capture: {error}") from error
0115
0116      return records
```

### Execution notes by statement

- **Line 2:** Import selected names from `datetime`. The library reference explains their purpose; this statement makes those names available to later code.
- **Line 3:** Import selected names from `pathlib`. The library reference explains their purpose; this statement makes those names available to later code.
- **Line 4:** Import selected names from `scapy.layers.l2`. The library reference explains their purpose; this statement makes those names available to later code.
- **Line 5:** Import selected names from `scapy.error`. The library reference explains their purpose; this statement makes those names available to later code.
- **Line 6:** Import selected names from `scapy.layers.dns`. The library reference explains their purpose; this statement makes those names available to later code.
- **Line 7:** Import selected names from `scapy.layers.inet`. The library reference explains their purpose; this statement makes those names available to later code.
- **Line 8:** Import selected names from `scapy.layers.inet6`. The library reference explains their purpose; this statement makes those names available to later code.
- **Line 9:** Import selected names from `scapy.utils`. The library reference explains their purpose; this statement makes those names available to later code.
- **Line 12 (block through 116):** Define `read_packets` with parameters `file_path`. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 14:** Evaluate `Path(file_path)` and assign/unpack the result to `file_path`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 16 (block through 17):** Evaluate `not file_path.is_file()` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 17:** Raise `FileNotFoundError(f'Capture not found: {file_path}')`, interrupting normal control flow until a matching handler catches it. This path is not equivalent to an empty clean result.
- **Line 19:** Create a list and bind/unpack it into `records`. Lists retain ordered references and can be changed later with append/extend.
- **Line 21 (block through 114):** Execute the protected block. Listed except clauses handle matching failures; other exceptions propagate. Any finally block runs as execution leaves this try, but does not cover operations before the try begins.
- **Line 22 (block through 111):** Enter context manager(s): `PcapReader(str(file_path))`. The context exit runs on leaving the block, allowing files/readers/sockets to release resources.
- **Line 23 (block through 111):** Iterate `enumerate(capture, start=1)` and bind/unpack each item into `(number, packet)`. The body repeats per item; continue skips an iteration, break stops this loop, and return would exit the function.
- **Line 24:** Evaluate `float(packet.time)` and assign/unpack the result to `timestamp`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 26–50:** Create the dictionary assigned to `record`. Each key maps to the corresponding expression's value; mutable fields/objects are not automatically deep-copied. Field meanings are in the project deep dive.
- **Line 52 (block through 57):** Evaluate `packet.haslayer(IP)` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 53:** Evaluate `packet[IP].src` and assign/unpack the result to `record['source_ip']`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 54:** Evaluate `packet[IP].dst` and assign/unpack the result to `record['destination_ip']`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 55 (block through 57):** Evaluate `packet.haslayer(IPv6)` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 56:** Evaluate `packet[IPv6].src` and assign/unpack the result to `record['source_ip']`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 57:** Evaluate `packet[IPv6].dst` and assign/unpack the result to `record['destination_ip']`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 59 (block through 88):** Evaluate `packet.haslayer(TCP)` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 60:** Evaluate `packet[TCP]` and assign/unpack the result to `tcp`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 61:** Evaluate `'TCP'` and assign/unpack the result to `record['protocol']`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 62:** Evaluate `int(tcp.sport)` and assign/unpack the result to `record['source_port']`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 63:** Evaluate `int(tcp.dport)` and assign/unpack the result to `record['destination_port']`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 64:** Evaluate `str(tcp.flags)` and assign/unpack the result to `record['tcp_flags']`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 65 (block through 88):** Evaluate `packet.haslayer(UDP)` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 66:** Evaluate `packet[UDP]` and assign/unpack the result to `udp`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 67:** Evaluate `'UDP'` and assign/unpack the result to `record['protocol']`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 68:** Evaluate `int(udp.sport)` and assign/unpack the result to `record['source_port']`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 69:** Evaluate `int(udp.dport)` and assign/unpack the result to `record['destination_port']`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 71 (block through 88):** Evaluate `packet.haslayer(ICMP)` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 72:** Evaluate `packet[ICMP]` and assign/unpack the result to `icmp`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 74:** Evaluate `'ICMP'` and assign/unpack the result to `record['protocol']`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 75:** Evaluate `int(icmp.type)` and assign/unpack the result to `record['icmp_type']`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 76:** Evaluate `int(icmp.code)` and assign/unpack the result to `record['icmp_code']`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 78 (block through 88):** Evaluate `packet.haslayer(ARP)` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 79:** Evaluate `packet[ARP]` and assign/unpack the result to `arp`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 81:** Evaluate `'ARP'` and assign/unpack the result to `record['protocol']`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 82:** Evaluate `int(arp.op)` and assign/unpack the result to `record['arp_op']`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 84:** Evaluate `arp.psrc` and assign/unpack the result to `record['arp_sender_ip']`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 85:** Evaluate `arp.pdst` and assign/unpack the result to `record['arp_target_ip']`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 87:** Evaluate `arp.hwsrc` and assign/unpack the result to `record['arp_sender_mac']`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 88:** Evaluate `arp.hwdst` and assign/unpack the result to `record['arp_target_mac']`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 90 (block through 109):** Evaluate `packet.haslayer(DNS)` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 91:** Evaluate `packet[DNS]` and assign/unpack the result to `dns`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 92 (block through 95):** Evaluate `dns.qr == 1` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 93:** Evaluate `'response'` and assign/unpack the result to `record['dns_type']`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 95:** Evaluate `'query'` and assign/unpack the result to `record['dns_type']`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 97 (block through 98):** Evaluate `dns.qr == 1` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 98:** Evaluate `int(dns.rcode)` and assign/unpack the result to `record['dns_rcode']`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 100 (block through 109):** Evaluate `dns.qd` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 102 (block through 105):** Evaluate `isinstance(dns.qd, list)` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 103:** Evaluate `dns.qd[0]` and assign/unpack the result to `question`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 105:** Evaluate `dns.qd` and assign/unpack the result to `question`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 106:** Evaluate `question.qname` and assign/unpack the result to `name`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 107 (block through 108):** Evaluate `isinstance(name, bytes)` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 108:** Evaluate `name.decode('ascii', errors='replace')` and assign/unpack the result to `name`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 109:** Evaluate `str(name).rstrip('.').lower()` and assign/unpack the result to `record['dns_domain']`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 111:** Call `records.append`. Append one object/reference to the list/deque. It does not flatten an input list or deep-copy the object.
- **Line 114:** Raise `ValueError(f'Unable to read the capture: {error}')`, interrupting normal control flow until a matching handler catches it. This path is not equivalent to an empty clean result.
- **Line 116:** Exit this function and return `records`. No later statement in this function executes on this path; callers may still continue their own processing.

## tests/test_regressions.py

[Open pinned source](https://github.com/vineet-singh-saini/captrivex/blob/eb335506d5e120a6355d2083093ede8445552474/tests/test_regressions.py).

### Exact function and method signatures

- [record](https://github.com/vineet-singh-saini/captrivex/blob/eb335506d5e120a6355d2083093ede8445552474/tests/test_regressions.py#L21): `record(number, timestamp, flags='S', destination='198.51.100.1', port=443)`.
- [test_filter_checks_all_packets_and_returns_empty_list](https://github.com/vineet-singh-saini/captrivex/blob/eb335506d5e120a6355d2083093ede8445552474/tests/test_regressions.py#L30): `test_filter_checks_all_packets_and_returns_empty_list()`.
- [test_exact_count_threshold_and_window](https://github.com/vineet-singh-saini/captrivex/blob/eb335506d5e120a6355d2083093ede8445552474/tests/test_regressions.py#L38): `test_exact_count_threshold_and_window(detector, flags)`.
- [test_rst_evidence_uses_each_groups_destination](https://github.com/vineet-singh-saini/captrivex/blob/eb335506d5e120a6355d2083093ede8445552474/tests/test_regressions.py#L46): `test_rst_evidence_uses_each_groups_destination()`.
- [test_port_scan_counts_distinct_ports_and_ignores_syn_ack](https://github.com/vineet-singh-saini/captrivex/blob/eb335506d5e120a6355d2083093ede8445552474/tests/test_regressions.py#L53): `test_port_scan_counts_distinct_ports_and_ignores_syn_ack()`.
- [test_host_sweep_requires_distinct_hosts](https://github.com/vineet-singh-saini/captrivex/blob/eb335506d5e120a6355d2083093ede8445552474/tests/test_regressions.py#L63): `test_host_sweep_requires_distinct_hosts()`.
- [test_empty_and_invalid_capture](https://github.com/vineet-singh-saini/captrivex/blob/eb335506d5e120a6355d2083093ede8445552474/tests/test_regressions.py#L71): `test_empty_and_invalid_capture(tmp_path)`.
- [test_synthetic_capture_exercises_all_five_detectors](https://github.com/vineet-singh-saini/captrivex/blob/eb335506d5e120a6355d2083093ede8445552474/tests/test_regressions.py#L82): `test_synthetic_capture_exercises_all_five_detectors()`.
- [test_cli_json_and_input_overwrite_guard](https://github.com/vineet-singh-saini/captrivex/blob/eb335506d5e120a6355d2083093ede8445552474/tests/test_regressions.py#L94): `test_cli_json_and_input_overwrite_guard(tmp_path)`.

### Import bindings

- Line 3: `json` is bound from `json`.
- Line 4: `subprocess` is bound from `subprocess`.
- Line 5: `sys` is bound from `sys`.
- Line 6: `Path` is bound from `pathlib.Path`.
- Line 8: `pytest` is bound from `pytest`.
- Line 10: `analyze_traffic` is bound from `analyzer.analyze_traffic`.
- Line 11: `detect_host_sweeps` is bound from `detections.detect_host_sweeps`.
- Line 11: `detect_nxdomain_bursts` is bound from `detections.detect_nxdomain_bursts`.
- Line 11: `detect_port_scans` is bound from `detections.detect_port_scans`.
- Line 11: `detect_repeated_syn` is bound from `detections.detect_repeated_syn`.
- Line 11: `detect_rst_bursts` is bound from `detections.detect_rst_bursts`.
- Line 15: `filter_packets` is bound from `main.filter_packets`.
- Line 16: `read_packets` is bound from `parser.read_packets`.

### Source with original line numbers

```python
0001  """Boundary and end-to-end checks for the packet analysis pipeline."""
0002
0003  import json
0004  import subprocess
0005  import sys
0006  from pathlib import Path
0007
0008  import pytest
0009
0010  from analyzer import analyze_traffic
0011  from detections import (
0012      detect_host_sweeps, detect_nxdomain_bursts, detect_port_scans,
0013      detect_repeated_syn, detect_rst_bursts,
0014  )
0015  from main import filter_packets
0016  from parser import read_packets
0017
0018  ROOT = Path(__file__).resolve().parents[1]
0019
0020
0021  def record(number, timestamp, flags="S", destination="198.51.100.1", port=443):
0022      return {
0023          "number": number, "timestamp": timestamp, "time_utc": str(timestamp),
0024          "tcp_flags": flags, "source_ip": "192.0.2.1",
0025          "destination_ip": destination, "destination_port": port,
0026          "dns_type": None, "dns_rcode": None,
0027      }
0028
0029
0030  def test_filter_checks_all_packets_and_returns_empty_list():
0031      packets = [{"protocol": "UDP"}, {"protocol": "TCP"}, {"protocol": "TCP"}]
0032      assert filter_packets(packets, "TCP") == packets[1:]
0033      assert filter_packets(packets) == packets
0034      assert filter_packets([], "TCP") == []
0035
0036
0037  @pytest.mark.parametrize("detector,flags", [(detect_rst_bursts, "RA"), (detect_repeated_syn, "S")])
0038  def test_exact_count_threshold_and_window(detector, flags):
0039      packets = [record(i + 1, i * 2.5, flags) for i in range(5)]
0040      assert detector(packets[:-1]) == []
0041      assert len(detector(packets)) == 1  # Exactly five events in exactly ten seconds.
0042      packets[-1]["timestamp"] = 10.001
0043      assert detector(packets) == []
0044
0045
0046  def test_rst_evidence_uses_each_groups_destination():
0047      packets = [record(i + 1, i, "R", destination=destination)
0048                 for destination in ("198.51.100.1", "198.51.100.2") for i in range(5)]
0049      findings = detect_rst_bursts(packets)
0050      assert {item["destination_ip"] for item in findings} == {"198.51.100.1", "198.51.100.2"}
0051
0052
0053  def test_port_scan_counts_distinct_ports_and_ignores_syn_ack():
0054      repeated = [record(i + 1, i, port=443) for i in range(5)]
0055      assert detect_port_scans(repeated) == []
0056      varied = [record(i + 1, i, port=80 + i) for i in range(5)]
0057      assert len(detect_port_scans(list(reversed(varied)))) == 1
0058      for item in varied:
0059          item["tcp_flags"] = "SA"
0060      assert detect_port_scans(varied) == []
0061
0062
0063  def test_host_sweep_requires_distinct_hosts():
0064      packets = [record(i + 1, i) for i in range(5)]
0065      assert detect_host_sweeps(packets) == []
0066      for i, item in enumerate(packets):
0067          item["destination_ip"] = "198.51.100." + str(i + 1)
0068      assert len(detect_host_sweeps(packets)) == 1
0069
0070
0071  def test_empty_and_invalid_capture(tmp_path):
0072      assert analyze_traffic([])["duration_seconds"] == 0
0073      assert analyze_traffic([])["total_packets"] == 0
0074      with pytest.raises(FileNotFoundError):
0075          read_packets(tmp_path / "missing.pcap")
0076      invalid = tmp_path / "invalid.pcap"
0077      invalid.write_text("not a capture", encoding="utf-8")
0078      with pytest.raises(ValueError):
0079          read_packets(invalid)
0080
0081
0082  def test_synthetic_capture_exercises_all_five_detectors():
0083      packets = read_packets(ROOT / "captures" / "sample_200.pcap")
0084      summary = analyze_traffic(packets)
0085      assert summary["total_packets"] == 200
0086      assert summary["protocols"] == {"TCP": 64, "UDP": 66, "ICMP": 40, "ARP": 30}
0087      assert summary["nxdomain_responses"] == 6
0088      assert any(item["source_ip"] == "2001:db8::10" for item in packets)
0089      for detector in (detect_port_scans, detect_nxdomain_bursts, detect_rst_bursts,
0090                       detect_repeated_syn, detect_host_sweeps):
0091          assert len(detector(packets)) == 1
0092
0093
0094  def test_cli_json_and_input_overwrite_guard(tmp_path):
0095      capture = ROOT / "captures" / "sample_200.pcap"
0096      output = tmp_path / "analysis.json"
0097      run = subprocess.run([sys.executable, "main.py", str(capture), "--json", str(output)],
0098                           cwd=ROOT, capture_output=True, text=True)
0099      assert run.returncode == 0, run.stderr
0100      result = json.loads(output.read_text(encoding="utf-8"))
0101      assert len(result["capture_sha256"]) == 64
0102      assert len(result["findings"]) == 5
0103      original = capture.read_bytes()
0104      blocked = subprocess.run([sys.executable, "main.py", str(capture), "--json", str(capture)],
0105                               cwd=ROOT, capture_output=True, text=True)
0106      assert blocked.returncode != 0
0107      assert capture.read_bytes() == original
```

### Execution notes by statement

- **Line 1:** String documentation/literal expression. A leading function/module/class string can be a docstring; text alone does not execute a scan or establish a security guarantee.
- **Line 3:** Import the named module(s) and bind them in this module's namespace. Importing can execute a module's top-level code; it does not execute every function body.
- **Line 4:** Import the named module(s) and bind them in this module's namespace. Importing can execute a module's top-level code; it does not execute every function body.
- **Line 5:** Import the named module(s) and bind them in this module's namespace. Importing can execute a module's top-level code; it does not execute every function body.
- **Line 6:** Import selected names from `pathlib`. The library reference explains their purpose; this statement makes those names available to later code.
- **Line 8:** Import the named module(s) and bind them in this module's namespace. Importing can execute a module's top-level code; it does not execute every function body.
- **Line 10:** Import selected names from `analyzer`. The library reference explains their purpose; this statement makes those names available to later code.
- **Line 11–14:** Import selected names from `detections`. The library reference explains their purpose; this statement makes those names available to later code.
- **Line 15:** Import selected names from `main`. The library reference explains their purpose; this statement makes those names available to later code.
- **Line 16:** Import selected names from `parser`. The library reference explains their purpose; this statement makes those names available to later code.
- **Line 18:** Evaluate `Path(__file__).resolve().parents[1]` and assign/unpack the result to `ROOT`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 21 (block through 27):** Define `record` with parameters `number, timestamp, flags='S', destination='198.51.100.1', port=443`. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 22–27:** Exit this function and return `{'number': number, 'timestamp': timestamp, 'time_utc': str(timestamp), 'tcp_flags': flags, 'source_ip': '192.0.2.1', 'destination_ip': destination, 'destination_port': port, 'dn...`. No later statement in this function executes on this path; callers may still continue their own processing.
- **Line 30 (block through 34):** Define `test_filter_checks_all_packets_and_returns_empty_list` with parameters ``. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 31:** Create a list and bind/unpack it into `packets`. Lists retain ordered references and can be changed later with append/extend.
- **Line 32:** Require `filter_packets(packets, 'TCP') == packets[1:]` during the test/fixture assertion. Failure raises AssertionError. This is an executable expectation, not proof that every other input behaves correctly.
- **Line 33:** Require `filter_packets(packets) == packets` during the test/fixture assertion. Failure raises AssertionError. This is an executable expectation, not proof that every other input behaves correctly.
- **Line 34:** Require `filter_packets([], 'TCP') == []` during the test/fixture assertion. Failure raises AssertionError. This is an executable expectation, not proof that every other input behaves correctly.
- **Line 38 (block through 43):** Define `test_exact_count_threshold_and_window` with parameters `detector, flags`. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 39:** Evaluate `[record(i + 1, i * 2.5, flags) for i in range(5)]` and assign/unpack the result to `packets`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 40:** Require `detector(packets[:-1]) == []` during the test/fixture assertion. Failure raises AssertionError. This is an executable expectation, not proof that every other input behaves correctly.
- **Line 41:** Require `len(detector(packets)) == 1` during the test/fixture assertion. Failure raises AssertionError. This is an executable expectation, not proof that every other input behaves correctly.
- **Line 42:** Evaluate `10.001` and assign/unpack the result to `packets[-1]['timestamp']`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 43:** Require `detector(packets) == []` during the test/fixture assertion. Failure raises AssertionError. This is an executable expectation, not proof that every other input behaves correctly.
- **Line 46 (block through 50):** Define `test_rst_evidence_uses_each_groups_destination` with parameters ``. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 47–48:** Evaluate `[record(i + 1, i, 'R', destination=destination) for destination in ('198.51.100.1', '198.51.100.2') for i in range(5)]` and assign/unpack the result to `packets`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 49:** Evaluate `detect_rst_bursts(packets)` and assign/unpack the result to `findings`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 50:** Require `{item['destination_ip'] for item in findings} == {'198.51.100.1', '198.51.100.2'}` during the test/fixture assertion. Failure raises AssertionError. This is an executable expectation, not proof that every other input behaves correctly.
- **Line 53 (block through 60):** Define `test_port_scan_counts_distinct_ports_and_ignores_syn_ack` with parameters ``. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 54:** Evaluate `[record(i + 1, i, port=443) for i in range(5)]` and assign/unpack the result to `repeated`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 55:** Require `detect_port_scans(repeated) == []` during the test/fixture assertion. Failure raises AssertionError. This is an executable expectation, not proof that every other input behaves correctly.
- **Line 56:** Evaluate `[record(i + 1, i, port=80 + i) for i in range(5)]` and assign/unpack the result to `varied`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 57:** Require `len(detect_port_scans(list(reversed(varied)))) == 1` during the test/fixture assertion. Failure raises AssertionError. This is an executable expectation, not proof that every other input behaves correctly.
- **Line 58 (block through 59):** Iterate `varied` and bind/unpack each item into `item`. The body repeats per item; continue skips an iteration, break stops this loop, and return would exit the function.
- **Line 59:** Evaluate `'SA'` and assign/unpack the result to `item['tcp_flags']`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 60:** Require `detect_port_scans(varied) == []` during the test/fixture assertion. Failure raises AssertionError. This is an executable expectation, not proof that every other input behaves correctly.
- **Line 63 (block through 68):** Define `test_host_sweep_requires_distinct_hosts` with parameters ``. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 64:** Evaluate `[record(i + 1, i) for i in range(5)]` and assign/unpack the result to `packets`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 65:** Require `detect_host_sweeps(packets) == []` during the test/fixture assertion. Failure raises AssertionError. This is an executable expectation, not proof that every other input behaves correctly.
- **Line 66 (block through 67):** Iterate `enumerate(packets)` and bind/unpack each item into `(i, item)`. The body repeats per item; continue skips an iteration, break stops this loop, and return would exit the function.
- **Line 67:** Evaluate `'198.51.100.' + str(i + 1)` and assign/unpack the result to `item['destination_ip']`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 68:** Require `len(detect_host_sweeps(packets)) == 1` during the test/fixture assertion. Failure raises AssertionError. This is an executable expectation, not proof that every other input behaves correctly.
- **Line 71 (block through 79):** Define `test_empty_and_invalid_capture` with parameters `tmp_path`. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 72:** Require `analyze_traffic([])['duration_seconds'] == 0` during the test/fixture assertion. Failure raises AssertionError. This is an executable expectation, not proof that every other input behaves correctly.
- **Line 73:** Require `analyze_traffic([])['total_packets'] == 0` during the test/fixture assertion. Failure raises AssertionError. This is an executable expectation, not proof that every other input behaves correctly.
- **Line 74 (block through 75):** Enter context manager(s): `pytest.raises(FileNotFoundError)`. The context exit runs on leaving the block, allowing files/readers/sockets to release resources.
- **Line 75:** Call `read_packets`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 76:** Evaluate `tmp_path / 'invalid.pcap'` and assign/unpack the result to `invalid`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 77:** Call `invalid.write_text`. Write text to the named local file using the declared encoding. Existing fixed filenames can be replaced, so output paths and format order matter.
- **Line 78 (block through 79):** Enter context manager(s): `pytest.raises(ValueError)`. The context exit runs on leaving the block, allowing files/readers/sockets to release resources.
- **Line 79:** Call `read_packets`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 82 (block through 91):** Define `test_synthetic_capture_exercises_all_five_detectors` with parameters ``. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 83:** Evaluate `read_packets(ROOT / 'captures' / 'sample_200.pcap')` and assign/unpack the result to `packets`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 84:** Evaluate `analyze_traffic(packets)` and assign/unpack the result to `summary`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 85:** Require `summary['total_packets'] == 200` during the test/fixture assertion. Failure raises AssertionError. This is an executable expectation, not proof that every other input behaves correctly.
- **Line 86:** Require `summary['protocols'] == {'TCP': 64, 'UDP': 66, 'ICMP': 40, 'ARP': 30}` during the test/fixture assertion. Failure raises AssertionError. This is an executable expectation, not proof that every other input behaves correctly.
- **Line 87:** Require `summary['nxdomain_responses'] == 6` during the test/fixture assertion. Failure raises AssertionError. This is an executable expectation, not proof that every other input behaves correctly.
- **Line 88:** Require `any((item['source_ip'] == '2001:db8::10' for item in packets))` during the test/fixture assertion. Failure raises AssertionError. This is an executable expectation, not proof that every other input behaves correctly.
- **Line 89 (block through 91):** Iterate `(detect_port_scans, detect_nxdomain_bursts, detect_rst_bursts, detect_repeated_syn, detect_host_sweeps)` and bind/unpack each item into `detector`. The body repeats per item; continue skips an iteration, break stops this loop, and return would exit the function.
- **Line 91:** Require `len(detector(packets)) == 1` during the test/fixture assertion. Failure raises AssertionError. This is an executable expectation, not proof that every other input behaves correctly.
- **Line 94 (block through 107):** Define `test_cli_json_and_input_overwrite_guard` with parameters `tmp_path`. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 95:** Evaluate `ROOT / 'captures' / 'sample_200.pcap'` and assign/unpack the result to `capture`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 96:** Evaluate `tmp_path / 'analysis.json'` and assign/unpack the result to `output`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 97–98:** Evaluate `subprocess.run([sys.executable, 'main.py', str(capture), '--json', str(output)], cwd=ROOT, capture_output=True, text=True)` and assign/unpack the result to `run`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 99:** Require `run.returncode == 0` during the test/fixture assertion. Failure raises AssertionError. This is an executable expectation, not proof that every other input behaves correctly.
- **Line 100:** Evaluate `json.loads(output.read_text(encoding='utf-8'))` and assign/unpack the result to `result`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 101:** Require `len(result['capture_sha256']) == 64` during the test/fixture assertion. Failure raises AssertionError. This is an executable expectation, not proof that every other input behaves correctly.
- **Line 102:** Require `len(result['findings']) == 5` during the test/fixture assertion. Failure raises AssertionError. This is an executable expectation, not proof that every other input behaves correctly.
- **Line 103:** Evaluate `capture.read_bytes()` and assign/unpack the result to `original`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 104–105:** Evaluate `subprocess.run([sys.executable, 'main.py', str(capture), '--json', str(capture)], cwd=ROOT, capture_output=True, text=True)` and assign/unpack the result to `blocked`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 106:** Require `blocked.returncode != 0` during the test/fixture assertion. Failure raises AssertionError. This is an executable expectation, not proof that every other input behaves correctly.
- **Line 107:** Require `capture.read_bytes() == original` during the test/fixture assertion. Failure raises AssertionError. This is an executable expectation, not proof that every other input behaves correctly.

## Configuration/artifact: requirements.txt

The project deep dive explains the role and fields. Original line positions are retained here; these files are configuration or template data, not Python functions.

```text
0001  scapy>=2.6,<3
```

## Configuration/artifact: requirements-dev.txt

The project deep dive explains the role and fields. Original line positions are retained here; these files are configuration or template data, not Python functions.

```text
0001  -r requirements.txt
0002  pytest>=8,<10
```

## Configuration/artifact: .gitignore

The project deep dive explains the role and fields. Original line positions are retained here; these files are configuration or template data, not Python functions.

```text
0001  .venv/
0002  __pycache__/
0003  .pytest_cache/
0004  *.pyc
0005  reports/
0006  .DS_Store
0007  .env
0008  .env.*
0009  venv/
0010  *.pcap
0011  *.pcapng
0012  !captures/sample_200.pcap
0013  *.log
0014  .coverage
0015  htmlcov/
```

## Configuration/artifact: .gitattributes

The project deep dive explains the role and fields. Original line positions are retained here; these files are configuration or template data, not Python functions.

```text
0001  * text=auto
0002  *.py text eol=lf
0003  *.md text eol=lf
0004  *.yml text eol=lf
0005  *.pcap binary
0006  *.png binary
```

## Configuration/artifact: .github/workflows/tests.yml

The project deep dive explains the role and fields. Original line positions are retained here; these files are configuration or template data, not Python functions.

```text
0001  name: Python tests
0002
0003  on:
0004    push:
0005      branches: [main]
0006    pull_request:
0007    workflow_dispatch:
0008
0009  permissions:
0010    contents: read
0011
0012  jobs:
0013    test:
0014      runs-on: ${{ matrix.os }}
0015      timeout-minutes: 10
0016      strategy:
0017        fail-fast: false
0018        matrix:
0019          os: [ubuntu-latest, windows-latest]
0020          python: ['3.11', '3.13']
0021      steps:
0022        - uses: actions/checkout@v6
0023          with:
0024            persist-credentials: false
0025        - uses: actions/setup-python@v5
0026          with:
0027            python-version: ${{ matrix.python }}
0028        - name: Install development dependencies
0029          run: python -m pip install -r requirements-dev.txt
0030        - name: Run tests
0031          run: python -m pytest -q
```

# WebSentry V1 source map

Reviewed revision: `11c887cbb39e4dd6c791a059efaa6252c21ddd30`.

## checks/__init__.py

[Open pinned source](https://github.com/vineet-singh-saini/websentry-v1/blob/11c887cbb39e4dd6c791a059efaa6252c21ddd30/checks/__init__.py).

### Source with original line numbers

```python
0001  """Individual security checks."""
```

### Execution notes by statement

- **Line 1:** String documentation/literal expression. A leading function/module/class string can be a docstring; text alone does not execute a scan or establish a security guarantee.

## checks/authentication.py

[Open pinned source](https://github.com/vineet-singh-saini/websentry-v1/blob/11c887cbb39e4dd6c791a059efaa6252c21ddd30/checks/authentication.py).

### Exact function and method signatures

- [json_value](https://github.com/vineet-singh-saini/websentry-v1/blob/11c887cbb39e4dd6c791a059efaa6252c21ddd30/checks/authentication.py#L8): `json_value(response, key)`.
- [check_authentication](https://github.com/vineet-singh-saini/websentry-v1/blob/11c887cbb39e4dd6c791a059efaa6252c21ddd30/checks/authentication.py#L18): `check_authentication(target, profile, sessions, state)`.

### Import bindings

- Line 3: `requests` is bound from `requests`.
- Line 4: `fetch` is bound from `core.client.fetch`.
- Line 5: `finding` is bound from `core.models.finding`.

### Source with original line numbers

```python
0001  """Compare designated protected endpoints with and without a test identity."""
0002
0003  import requests
0004  from core.client import fetch
0005  from core.models import finding
0006
0007
0008  def json_value(response, key):
0009      try:
0010          data = response.json()
0011      except ValueError:
0012          return None
0013      if isinstance(data, dict):
0014          return data.get(key)
0015      return None
0016
0017
0018  def check_authentication(target, profile, sessions, state):
0019      findings, errors = [], []
0020      for case in profile.get("authentication", []):
0021          try:
0022              guest = fetch(target, case["path"], profile, sessions, state)
0023              user = fetch(target, case["path"], profile, sessions, state,
0024                           identity=case["identity"])
0025              key = case["protected_field"]
0026              secret = json_value(user, key)
0027              guest_value = json_value(guest, key)
0028              if user.status_code == 200 and secret is not None and guest_value == secret:
0029                  findings.append(finding(
0030                      "Authentication", "Protected data accessible without logging in", "HIGH", "confirmed", guest.url,
0031                      "Anonymous response exposed a protected field matching the test user's data.",
0032                      "Anonymous users must not receive the configured protected field.",
0033                      "Enforce authentication on the server for this endpoint.",
0034                      "Anonymous status: " + str(guest.status_code) +
0035                      "; authenticated status: " + str(user.status_code) +
0036                      "; protected field: " + key + " (value hidden)"
0037                  ))
0038              elif user.status_code != 200 or secret is None:
0039                  errors.append("Authentication check inconclusive: test identity did not expose expected field")
0040          except (requests.RequestException, ValueError, KeyError) as error:
0041              errors.append("Authentication check failed (" + type(error).__name__ + ")")
0042      return findings, errors
```

### Execution notes by statement

- **Line 1:** String documentation/literal expression. A leading function/module/class string can be a docstring; text alone does not execute a scan or establish a security guarantee.
- **Line 3:** Import the named module(s) and bind them in this module's namespace. Importing can execute a module's top-level code; it does not execute every function body.
- **Line 4:** Import selected names from `core.client`. The library reference explains their purpose; this statement makes those names available to later code.
- **Line 5:** Import selected names from `core.models`. The library reference explains their purpose; this statement makes those names available to later code.
- **Line 8 (block through 15):** Define `json_value` with parameters `response, key`. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 9 (block through 12):** Execute the protected block. Listed except clauses handle matching failures; other exceptions propagate. Any finally block runs as execution leaves this try, but does not cover operations before the try begins.
- **Line 10:** Evaluate `response.json()` and assign/unpack the result to `data`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 12:** Exit this function and return `None`. No later statement in this function executes on this path; callers may still continue their own processing.
- **Line 13 (block through 14):** Evaluate `isinstance(data, dict)` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 14:** Exit this function and return `data.get(key)`. No later statement in this function executes on this path; callers may still continue their own processing.
- **Line 15:** Exit this function and return `None`. No later statement in this function executes on this path; callers may still continue their own processing.
- **Line 18 (block through 42):** Define `check_authentication` with parameters `target, profile, sessions, state`. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 19:** Evaluate `([], [])` and assign/unpack the result to `(findings, errors)`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 20 (block through 41):** Iterate `profile.get('authentication', [])` and bind/unpack each item into `case`. The body repeats per item; continue skips an iteration, break stops this loop, and return would exit the function.
- **Line 21 (block through 41):** Execute the protected block. Listed except clauses handle matching failures; other exceptions propagate. Any finally block runs as execution leaves this try, but does not cover operations before the try begins.
- **Line 22:** Evaluate `fetch(target, case['path'], profile, sessions, state)` and assign/unpack the result to `guest`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 23–24:** Evaluate `fetch(target, case['path'], profile, sessions, state, identity=case['identity'])` and assign/unpack the result to `user`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 25:** Evaluate `case['protected_field']` and assign/unpack the result to `key`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 26:** Evaluate `json_value(user, key)` and assign/unpack the result to `secret`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 27:** Evaluate `json_value(guest, key)` and assign/unpack the result to `guest_value`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 28 (block through 39):** Evaluate `user.status_code == 200 and secret is not None and (guest_value == secret)` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 29–37:** Call `findings.append`. Append one object/reference to the list/deque. It does not flatten an input list or deep-copy the object.
- **Line 38 (block through 39):** Evaluate `user.status_code != 200 or secret is None` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 39:** Call `errors.append`. Append one object/reference to the list/deque. It does not flatten an input list or deep-copy the object.
- **Line 41:** Call `errors.append`. Append one object/reference to the list/deque. It does not flatten an input list or deep-copy the object.
- **Line 42:** Exit this function and return `(findings, errors)`. No later statement in this function executes on this path; callers may still continue their own processing.

## checks/authorization.py

[Open pinned source](https://github.com/vineet-singh-saini/websentry-v1/blob/11c887cbb39e4dd6c791a059efaa6252c21ddd30/checks/authorization.py).

### Exact function and method signatures

- [read_json_dict](https://github.com/vineet-singh-saini/websentry-v1/blob/11c887cbb39e4dd6c791a059efaa6252c21ddd30/checks/authorization.py#L8): `read_json_dict(response)`.
- [check_authorization](https://github.com/vineet-singh-saini/websentry-v1/blob/11c887cbb39e4dd6c791a059efaa6252c21ddd30/checks/authorization.py#L16): `check_authorization(target, profile, sessions, state)`.

### Import bindings

- Line 3: `requests` is bound from `requests`.
- Line 4: `fetch` is bound from `core.client.fetch`.
- Line 5: `finding` is bound from `core.models.finding`.

### Source with original line numbers

```python
0001  """Compare READ-ONLY resource access between two specifically approved test users."""
0002
0003  import requests
0004  from core.client import fetch
0005  from core.models import finding
0006
0007
0008  def read_json_dict(response):
0009      try:
0010          data = response.json()
0011      except ValueError:
0012          return None
0013      return data if isinstance(data, dict) else None
0014
0015
0016  def check_authorization(target, profile, sessions, state):
0017      findings, errors = [], []
0018      for case in profile.get("authorization", []):
0019          try:
0020              allowed = fetch(target, case["path"], profile, sessions, state,
0021                              identity=case["allowed_identity"])
0022              denied = fetch(target, case["path"], profile, sessions, state,
0023                             identity=case["denied_identity"])
0024              allowed_data = read_json_dict(allowed)
0025              denied_data = read_json_dict(denied)
0026              key = case["protected_field"]
0027              expected = case["expected_value"]
0028
0029              # Verify our positive control before interpreting the negative control.
0030              if allowed.status_code != 200 or not allowed_data or allowed_data.get(key) != expected:
0031                  errors.append("Authorization case inconclusive: approved account could not verify the resource")
0032                  continue
0033              if denied.status_code in (401, 403, 404):
0034                  continue  # This is an expected denial, not a vulnerability.
0035              if denied.status_code == 200 and denied_data and denied_data.get(key) == expected:
0036                  findings.append(finding(
0037                      "Authorization", case.get("name", "Unauthorized resource access"),
0038                      "HIGH", "confirmed", denied.url,
0039                      "The prohibited test account received the protected resource identifier/value.",
0040                      "Only the configured permitted account should access this resource.",
0041                      "Enforce server-side resource ownership and role checks for every request.",
0042                      "Allowed account status: 200; denied account status: 200; " +
0043                      "verified protected JSON field: " + key + " (value hidden)"
0044                  ))
0045              else:
0046                  errors.append("Authorization case inconclusive: unexpected response to prohibited account")
0047          except (requests.RequestException, ValueError, KeyError) as error:
0048              errors.append("Authorization check failed (" + type(error).__name__ + ")")
0049      return findings, errors
```

### Execution notes by statement

- **Line 1:** String documentation/literal expression. A leading function/module/class string can be a docstring; text alone does not execute a scan or establish a security guarantee.
- **Line 3:** Import the named module(s) and bind them in this module's namespace. Importing can execute a module's top-level code; it does not execute every function body.
- **Line 4:** Import selected names from `core.client`. The library reference explains their purpose; this statement makes those names available to later code.
- **Line 5:** Import selected names from `core.models`. The library reference explains their purpose; this statement makes those names available to later code.
- **Line 8 (block through 13):** Define `read_json_dict` with parameters `response`. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 9 (block through 12):** Execute the protected block. Listed except clauses handle matching failures; other exceptions propagate. Any finally block runs as execution leaves this try, but does not cover operations before the try begins.
- **Line 10:** Evaluate `response.json()` and assign/unpack the result to `data`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 12:** Exit this function and return `None`. No later statement in this function executes on this path; callers may still continue their own processing.
- **Line 13:** Exit this function and return `data if isinstance(data, dict) else None`. No later statement in this function executes on this path; callers may still continue their own processing.
- **Line 16 (block through 49):** Define `check_authorization` with parameters `target, profile, sessions, state`. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 17:** Evaluate `([], [])` and assign/unpack the result to `(findings, errors)`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 18 (block through 48):** Iterate `profile.get('authorization', [])` and bind/unpack each item into `case`. The body repeats per item; continue skips an iteration, break stops this loop, and return would exit the function.
- **Line 19 (block through 48):** Execute the protected block. Listed except clauses handle matching failures; other exceptions propagate. Any finally block runs as execution leaves this try, but does not cover operations before the try begins.
- **Line 20–21:** Evaluate `fetch(target, case['path'], profile, sessions, state, identity=case['allowed_identity'])` and assign/unpack the result to `allowed`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 22–23:** Evaluate `fetch(target, case['path'], profile, sessions, state, identity=case['denied_identity'])` and assign/unpack the result to `denied`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 24:** Evaluate `read_json_dict(allowed)` and assign/unpack the result to `allowed_data`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 25:** Evaluate `read_json_dict(denied)` and assign/unpack the result to `denied_data`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 26:** Evaluate `case['protected_field']` and assign/unpack the result to `key`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 27:** Evaluate `case['expected_value']` and assign/unpack the result to `expected`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 30 (block through 32):** Evaluate `allowed.status_code != 200 or not allowed_data or allowed_data.get(key) != expected` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 31:** Call `errors.append`. Append one object/reference to the list/deque. It does not flatten an input list or deep-copy the object.
- **Line 32:** Skip the remainder of this nearest-loop iteration. Check which validation/denial/depth condition led here because evidence below it is not inspected on this path.
- **Line 33 (block through 34):** Evaluate `denied.status_code in (401, 403, 404)` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 34:** Skip the remainder of this nearest-loop iteration. Check which validation/denial/depth condition led here because evidence below it is not inspected on this path.
- **Line 35 (block through 46):** Evaluate `denied.status_code == 200 and denied_data and (denied_data.get(key) == expected)` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 36–44:** Call `findings.append`. Append one object/reference to the list/deque. It does not flatten an input list or deep-copy the object.
- **Line 46:** Call `errors.append`. Append one object/reference to the list/deque. It does not flatten an input list or deep-copy the object.
- **Line 48:** Call `errors.append`. Append one object/reference to the list/deque. It does not flatten an input list or deep-copy the object.
- **Line 49:** Exit this function and return `(findings, errors)`. No later statement in this function executes on this path; callers may still continue their own processing.

## checks/cookies.py

[Open pinned source](https://github.com/vineet-singh-saini/websentry-v1/blob/11c887cbb39e4dd6c791a059efaa6252c21ddd30/checks/cookies.py).

### Exact function and method signatures

- [cookie_header_lines](https://github.com/vineet-singh-saini/websentry-v1/blob/11c887cbb39e4dd6c791a059efaa6252c21ddd30/checks/cookies.py#L7): `cookie_header_lines(response)`.
- [check_cookies](https://github.com/vineet-singh-saini/websentry-v1/blob/11c887cbb39e4dd6c791a059efaa6252c21ddd30/checks/cookies.py#L16): `check_cookies(response)`.

### Import bindings

- Line 3: `SimpleCookie` is bound from `http.cookies.SimpleCookie`.
- Line 3: `CookieError` is bound from `http.cookies.CookieError`.
- Line 4: `finding` is bound from `core.models.finding`.

### Source with original line numbers

```python
0001  """Inspect session cookie attributes without printing cookie names or secrets."""
0002
0003  from http.cookies import SimpleCookie, CookieError
0004  from core.models import finding
0005
0006
0007  def cookie_header_lines(response):
0008      # Unlike a merged header dictionary, raw headers can preserve multiple Set-Cookie values.
0009      raw = getattr(getattr(response, "raw", None), "headers", None)
0010      if raw and hasattr(raw, "getlist"):
0011          return raw.getlist("Set-Cookie")
0012      header = response.headers.get("Set-Cookie")
0013      return [header] if header else []
0014
0015
0016  def check_cookies(response):
0017      results = []
0018      for line in cookie_header_lines(response):
0019          jar = SimpleCookie()
0020          try:
0021              jar.load(line)
0022          except (CookieError, ValueError):
0023              continue
0024          for name, cookie in jar.items():
0025              if not any(term in name.lower() for term in ("session", "auth", "token", "sid")):
0026                  continue  # V1 focuses on likely authentication/session cookies.
0027
0028              if not cookie["httponly"]:
0029                  results.append(finding(
0030                      "Cookies", "Session-like cookie lacks HttpOnly", "LOW", "potential", response.url,
0031                      "A cookie with a session-like name does not have the HttpOnly attribute.",
0032                      "Session cookies generally should be inaccessible to JavaScript.",
0033                      "Use the HttpOnly attribute for actual authentication/session cookies.",
0034                      "Set-Cookie has no HttpOnly attribute (cookie value hidden)"
0035                  ))
0036              if not cookie["samesite"]:
0037                  results.append(finding(
0038                      "Cookies", "Session-like cookie lacks explicit SameSite", "INFO", "informational", response.url,
0039                      "A cookie with a session-like name has no SameSite attribute.",
0040                      "Choose an explicit SameSite setting based on application needs.",
0041                      "Consider SameSite=Lax or Strict when compatible with the authentication flow.",
0042                      "Set-Cookie has no SameSite attribute (cookie value hidden)"
0043                  ))
0044              if response.url.lower().startswith("https://") and not cookie["secure"]:
0045                  results.append(finding(
0046                      "Cookies", "HTTPS session-like cookie lacks Secure", "LOW", "potential", response.url,
0047                      "A session-like cookie over HTTPS does not include Secure.",
0048                      "Session cookies served over HTTPS should normally be Secure.",
0049                      "Use the Secure attribute so the browser does not send the cookie over plain HTTP.",
0050                      "Set-Cookie has no Secure attribute (cookie value hidden)"
0051                  ))
0052      return results
```

### Execution notes by statement

- **Line 1:** String documentation/literal expression. A leading function/module/class string can be a docstring; text alone does not execute a scan or establish a security guarantee.
- **Line 3:** Import selected names from `http.cookies`. The library reference explains their purpose; this statement makes those names available to later code.
- **Line 4:** Import selected names from `core.models`. The library reference explains their purpose; this statement makes those names available to later code.
- **Line 7 (block through 13):** Define `cookie_header_lines` with parameters `response`. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 9:** Evaluate `getattr(getattr(response, 'raw', None), 'headers', None)` and assign/unpack the result to `raw`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 10 (block through 11):** Evaluate `raw and hasattr(raw, 'getlist')` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 11:** Exit this function and return `raw.getlist('Set-Cookie')`. No later statement in this function executes on this path; callers may still continue their own processing.
- **Line 12:** Evaluate `response.headers.get('Set-Cookie')` and assign/unpack the result to `header`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 13:** Exit this function and return `[header] if header else []`. No later statement in this function executes on this path; callers may still continue their own processing.
- **Line 16 (block through 52):** Define `check_cookies` with parameters `response`. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 17:** Create a list and bind/unpack it into `results`. Lists retain ordered references and can be changed later with append/extend.
- **Line 18 (block through 51):** Iterate `cookie_header_lines(response)` and bind/unpack each item into `line`. The body repeats per item; continue skips an iteration, break stops this loop, and return would exit the function.
- **Line 19:** Evaluate `SimpleCookie()` and assign/unpack the result to `jar`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 20 (block through 23):** Execute the protected block. Listed except clauses handle matching failures; other exceptions propagate. Any finally block runs as execution leaves this try, but does not cover operations before the try begins.
- **Line 21:** Call `jar.load`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 23:** Skip the remainder of this nearest-loop iteration. Check which validation/denial/depth condition led here because evidence below it is not inspected on this path.
- **Line 24 (block through 51):** Iterate `jar.items()` and bind/unpack each item into `(name, cookie)`. The body repeats per item; continue skips an iteration, break stops this loop, and return would exit the function.
- **Line 25 (block through 26):** Evaluate `not any((term in name.lower() for term in ('session', 'auth', 'token', 'sid')))` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 26:** Skip the remainder of this nearest-loop iteration. Check which validation/denial/depth condition led here because evidence below it is not inspected on this path.
- **Line 28 (block through 35):** Evaluate `not cookie['httponly']` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 29–35:** Call `results.append`. Append one object/reference to the list/deque. It does not flatten an input list or deep-copy the object.
- **Line 36 (block through 43):** Evaluate `not cookie['samesite']` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 37–43:** Call `results.append`. Append one object/reference to the list/deque. It does not flatten an input list or deep-copy the object.
- **Line 44 (block through 51):** Evaluate `response.url.lower().startswith('https://') and (not cookie['secure'])` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 45–51:** Call `results.append`. Append one object/reference to the list/deque. It does not flatten an input list or deep-copy the object.
- **Line 52:** Exit this function and return `results`. No later statement in this function executes on this path; callers may still continue their own processing.

## checks/cors.py

[Open pinned source](https://github.com/vineet-singh-saini/websentry-v1/blob/11c887cbb39e4dd6c791a059efaa6252c21ddd30/checks/cors.py).

### Exact function and method signatures

- [check_cors](https://github.com/vineet-singh-saini/websentry-v1/blob/11c887cbb39e4dd6c791a059efaa6252c21ddd30/checks/cors.py#L8): `check_cors(target, profile, sessions, state)`.

### Import bindings

- Line 3: `requests` is bound from `requests`.
- Line 4: `fetch` is bound from `core.client.fetch`.
- Line 5: `finding` is bound from `core.models.finding`.

### Source with original line numbers

```python
0001  """Use an explicitly chosen origin to inspect possible CORS exposure."""
0002
0003  import requests
0004  from core.client import fetch
0005  from core.models import finding
0006
0007
0008  def check_cors(target, profile, sessions, state):
0009      config = profile.get("cors", {})
0010      if not config.get("enabled", True):
0011          return [], []
0012      findings, errors = [], []
0013      origin = config.get("test_origin", "https://websentry-test.invalid")
0014      if not origin.startswith("https://") and not origin.startswith("http://"):
0015          return [], ["CORS test_origin must be http:// or https://"]
0016
0017      for entry in config.get("cases", []):
0018          path = entry["path"]
0019          identity = entry.get("identity", "anonymous")
0020          try:
0021              response = fetch(target, path, profile, sessions, state, identity=identity,
0022                               headers={"Origin": origin})
0023              allowed = response.headers.get("Access-Control-Allow-Origin", "")
0024              credentials = response.headers.get("Access-Control-Allow-Credentials", "").lower()
0025              # This observation is potential: browser behavior and data sensitivity matter.
0026              if allowed == origin and credentials == "true" and response.status_code == 200:
0027                  findings.append(finding(
0028                      "CORS", "Untrusted origin allowed with credentials", "MEDIUM", "potential", response.url,
0029                      "Server reflected the supplied test origin and enabled credentials on a successful response.",
0030                      "Untrusted origins should not receive credentialed cross-origin access to private content.",
0031                      "Use an explicit allowlist of trusted origins, and enable credentials only where necessary.",
0032                      "Access-Control-Allow-Origin: " + origin + "; Access-Control-Allow-Credentials: true"
0033                  ))
0034              # `*` with credentials true is rejected by browsers and is NOT the same exposure.
0035          except (requests.RequestException, ValueError) as error:
0036              errors.append("CORS test failed (" + type(error).__name__ + ")")
0037      return findings, errors
```

### Execution notes by statement

- **Line 1:** String documentation/literal expression. A leading function/module/class string can be a docstring; text alone does not execute a scan or establish a security guarantee.
- **Line 3:** Import the named module(s) and bind them in this module's namespace. Importing can execute a module's top-level code; it does not execute every function body.
- **Line 4:** Import selected names from `core.client`. The library reference explains their purpose; this statement makes those names available to later code.
- **Line 5:** Import selected names from `core.models`. The library reference explains their purpose; this statement makes those names available to later code.
- **Line 8 (block through 37):** Define `check_cors` with parameters `target, profile, sessions, state`. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 9:** Evaluate `profile.get('cors', {})` and assign/unpack the result to `config`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 10 (block through 11):** Evaluate `not config.get('enabled', True)` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 11:** Exit this function and return `([], [])`. No later statement in this function executes on this path; callers may still continue their own processing.
- **Line 12:** Evaluate `([], [])` and assign/unpack the result to `(findings, errors)`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 13:** Evaluate `config.get('test_origin', 'https://websentry-test.invalid')` and assign/unpack the result to `origin`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 14 (block through 15):** Evaluate `not origin.startswith('https://') and (not origin.startswith('http://'))` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 15:** Exit this function and return `([], ['CORS test_origin must be http:// or https://'])`. No later statement in this function executes on this path; callers may still continue their own processing.
- **Line 17 (block through 36):** Iterate `config.get('cases', [])` and bind/unpack each item into `entry`. The body repeats per item; continue skips an iteration, break stops this loop, and return would exit the function.
- **Line 18:** Evaluate `entry['path']` and assign/unpack the result to `path`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 19:** Evaluate `entry.get('identity', 'anonymous')` and assign/unpack the result to `identity`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 20 (block through 36):** Execute the protected block. Listed except clauses handle matching failures; other exceptions propagate. Any finally block runs as execution leaves this try, but does not cover operations before the try begins.
- **Line 21–22:** Evaluate `fetch(target, path, profile, sessions, state, identity=identity, headers={'Origin': origin})` and assign/unpack the result to `response`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 23:** Evaluate `response.headers.get('Access-Control-Allow-Origin', '')` and assign/unpack the result to `allowed`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 24:** Evaluate `response.headers.get('Access-Control-Allow-Credentials', '').lower()` and assign/unpack the result to `credentials`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 26 (block through 33):** Evaluate `allowed == origin and credentials == 'true' and (response.status_code == 200)` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 27–33:** Call `findings.append`. Append one object/reference to the list/deque. It does not flatten an input list or deep-copy the object.
- **Line 36:** Call `errors.append`. Append one object/reference to the list/deque. It does not flatten an input list or deep-copy the object.
- **Line 37:** Exit this function and return `(findings, errors)`. No later statement in this function executes on this path; callers may still continue their own processing.

## checks/headers.py

[Open pinned source](https://github.com/vineet-singh-saini/websentry-v1/blob/11c887cbb39e4dd6c791a059efaa6252c21ddd30/checks/headers.py).

### Exact function and method signatures

- [check_headers](https://github.com/vineet-singh-saini/websentry-v1/blob/11c887cbb39e4dd6c791a059efaa6252c21ddd30/checks/headers.py#L6): `check_headers(response)`.

### Import bindings

- Line 3: `finding` is bound from `core.models.finding`.

### Source with original line numbers

```python
0001  """Evaluate a few security headers without calling every absence a vulnerability."""
0002
0003  from core.models import finding
0004
0005
0006  def check_headers(response):
0007      url = response.url
0008      headers = response.headers
0009      results = []
0010      content_type = headers.get("Content-Type", "").lower()
0011
0012      mime = headers.get("X-Content-Type-Options", "").strip().lower()
0013      if mime != "nosniff":
0014          results.append(finding(
0015              "Headers", "X-Content-Type-Options missing or invalid", "LOW", "potential", url,
0016              "Observed: " + (mime or "header not set"), "Expected: nosniff",
0017              "Send X-Content-Type-Options: nosniff on applicable responses.",
0018              "Header value: " + (mime or "not set")
0019          ))
0020
0021      if "text/html" in content_type and not headers.get("Content-Security-Policy"):
0022          results.append(finding(
0023              "Headers", "No enforced Content Security Policy on HTML", "INFO", "informational", url,
0024              "HTML response has no enforced CSP header.",
0025              "Consider a CSP tailored to the application's resource needs.",
0026              "Develop and deploy a carefully tested Content-Security-Policy; CSP is defense in depth.",
0027              "Content-Type indicates HTML; CSP header not set"
0028          ))
0029
0030      if "text/html" in content_type and not headers.get("Referrer-Policy"):
0031          results.append(finding(
0032              "Headers", "Referrer-Policy not explicitly configured", "INFO", "informational", url,
0033              "No Referrer-Policy header found.",
0034              "Use a deliberate referrer policy suited to the application.",
0035              "Consider Referrer-Policy: strict-origin-when-cross-origin or stricter as needed.",
0036              "Referrer-Policy: not set"
0037          ))
0038
0039      if url.lower().startswith("https://"):
0040          hsts = headers.get("Strict-Transport-Security", "")
0041          if "max-age=" not in hsts.lower():
0042              results.append(finding(
0043                  "Headers", "HSTS not configured on HTTPS response", "LOW", "potential", url,
0044                  "No HSTS max-age directive found.", "HTTPS sites should evaluate an HSTS policy.",
0045                  "Consider a positive Strict-Transport-Security max-age, after validating HTTPS coverage.",
0046                  "Strict-Transport-Security: " + (hsts or "not set")
0047              ))
0048      return results
```

### Execution notes by statement

- **Line 1:** String documentation/literal expression. A leading function/module/class string can be a docstring; text alone does not execute a scan or establish a security guarantee.
- **Line 3:** Import selected names from `core.models`. The library reference explains their purpose; this statement makes those names available to later code.
- **Line 6 (block through 48):** Define `check_headers` with parameters `response`. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 7:** Evaluate `response.url` and assign/unpack the result to `url`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 8:** Evaluate `response.headers` and assign/unpack the result to `headers`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 9:** Create a list and bind/unpack it into `results`. Lists retain ordered references and can be changed later with append/extend.
- **Line 10:** Evaluate `headers.get('Content-Type', '').lower()` and assign/unpack the result to `content_type`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 12:** Evaluate `headers.get('X-Content-Type-Options', '').strip().lower()` and assign/unpack the result to `mime`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 13 (block through 19):** Evaluate `mime != 'nosniff'` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 14–19:** Call `results.append`. Append one object/reference to the list/deque. It does not flatten an input list or deep-copy the object.
- **Line 21 (block through 28):** Evaluate `'text/html' in content_type and (not headers.get('Content-Security-Policy'))` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 22–28:** Call `results.append`. Append one object/reference to the list/deque. It does not flatten an input list or deep-copy the object.
- **Line 30 (block through 37):** Evaluate `'text/html' in content_type and (not headers.get('Referrer-Policy'))` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 31–37:** Call `results.append`. Append one object/reference to the list/deque. It does not flatten an input list or deep-copy the object.
- **Line 39 (block through 47):** Evaluate `url.lower().startswith('https://')` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 40:** Evaluate `headers.get('Strict-Transport-Security', '')` and assign/unpack the result to `hsts`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 41 (block through 47):** Evaluate `'max-age=' not in hsts.lower()` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 42–47:** Call `results.append`. Append one object/reference to the list/deque. It does not flatten an input list or deep-copy the object.
- **Line 48:** Exit this function and return `results`. No later statement in this function executes on this path; callers may still continue their own processing.

## core/__init__.py

[Open pinned source](https://github.com/vineet-singh-saini/websentry-v1/blob/11c887cbb39e4dd6c791a059efaa6252c21ddd30/core/__init__.py).

### Source with original line numbers

```python
0001  """Shared WebSentry helpers."""
```

### Execution notes by statement

- **Line 1:** String documentation/literal expression. A leading function/module/class string can be a docstring; text alone does not execute a scan or establish a security guarantee.

## core/client.py

[Open pinned source](https://github.com/vineet-singh-saini/websentry-v1/blob/11c887cbb39e4dd6c791a059efaa6252c21ddd30/core/client.py).

### Exact function and method signatures

- [create_sessions](https://github.com/vineet-singh-saini/websentry-v1/blob/11c887cbb39e4dd6c791a059efaa6252c21ddd30/core/client.py#L11): `create_sessions(profile)`.
- [fetch](https://github.com/vineet-singh-saini/websentry-v1/blob/11c887cbb39e4dd6c791a059efaa6252c21ddd30/core/client.py#L31): `fetch(target, path, profile, sessions, state, identity='anonymous', method='GET', headers=None)`.
- [close_sessions](https://github.com/vineet-singh-saini/websentry-v1/blob/11c887cbb39e4dd6c791a059efaa6252c21ddd30/core/client.py#L59): `close_sessions(sessions)`.

### Import bindings

- Line 3: `os` is bound from `os`.
- Line 4: `time` is bound from `time`.
- Line 5: `requests` is bound from `requests`.
- Line 6: `resolve` is bound from `core.scope.resolve`.

### Source with original line numbers

```python
0001  """A small reusable HTTP client shared by every check."""
0002
0003  import os
0004  import time
0005  import requests
0006  from core.scope import resolve
0007
0008  USER_AGENT = "WebSentry/1.0 (authorized security assessment)"
0009
0010
0011  def create_sessions(profile):
0012      """Make independent cookie jars for anonymous and named test identities."""
0013      sessions = {"anonymous": requests.Session()}
0014      for name, settings in profile.get("identities", {}).items():
0015          if name == "anonymous":
0016              raise ValueError("'anonymous' is a reserved identity name")
0017          session = requests.Session()
0018          for cookie_name, cookie_value in settings.get("cookies", {}).items():
0019              session.cookies.set(cookie_name, str(cookie_value))
0020          if settings.get("cookie_env"):
0021              token = os.getenv(settings["cookie_env"])
0022              if not token:
0023                  raise ValueError("Required environment variable is missing: " + settings["cookie_env"])
0024              session.cookies.set(settings["cookie_name"], token)
0025          for header, value in settings.get("headers", {}).items():
0026              session.headers[header] = str(value)
0027          sessions[name] = session
0028      return sessions
0029
0030
0031  def fetch(target, path, profile, sessions, state, identity="anonymous", method="GET", headers=None):
0032      """Send one scoped, rate-limited, non-destructive request."""
0033      if method not in ("GET", "HEAD", "OPTIONS"):
0034          raise ValueError("Only GET, HEAD and OPTIONS are allowed in V1")
0035      if identity not in sessions:
0036          raise ValueError("Test identity not found in profile: " + identity)
0037
0038      scope = profile.get("scope", {})
0039      url = resolve(target, path, scope.get("allowed_paths", ["/"]))
0040      maximum = int(scope.get("max_requests", 50))
0041      if state["requests"] >= maximum:
0042          raise ValueError("Maximum request limit reached")
0043
0044      delay = max(0.0, float(scope.get("delay_seconds", 0.1)))
0045      if state["requests"]:
0046          time.sleep(delay)
0047      state["requests"] += 1
0048
0049      request_headers = {"User-Agent": USER_AGENT}
0050      if headers:
0051          request_headers.update(headers)
0052      # Crucial: following redirects could send our request outside approved scope.
0053      return sessions[identity].request(
0054          method, url, headers=request_headers,
0055          timeout=(3, 7), allow_redirects=False
0056      )
0057
0058
0059  def close_sessions(sessions):
0060      for session in sessions.values():
0061          session.close()
```

### Execution notes by statement

- **Line 1:** String documentation/literal expression. A leading function/module/class string can be a docstring; text alone does not execute a scan or establish a security guarantee.
- **Line 3:** Import the named module(s) and bind them in this module's namespace. Importing can execute a module's top-level code; it does not execute every function body.
- **Line 4:** Import the named module(s) and bind them in this module's namespace. Importing can execute a module's top-level code; it does not execute every function body.
- **Line 5:** Import the named module(s) and bind them in this module's namespace. Importing can execute a module's top-level code; it does not execute every function body.
- **Line 6:** Import selected names from `core.scope`. The library reference explains their purpose; this statement makes those names available to later code.
- **Line 8:** Evaluate `'WebSentry/1.0 (authorized security assessment)'` and assign/unpack the result to `USER_AGENT`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 11 (block through 28):** Define `create_sessions` with parameters `profile`. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 12:** String documentation/literal expression. A leading function/module/class string can be a docstring; text alone does not execute a scan or establish a security guarantee.
- **Line 13:** Create the dictionary assigned to `sessions`. Each key maps to the corresponding expression's value; mutable fields/objects are not automatically deep-copied. Field meanings are in the project deep dive.
- **Line 14 (block through 27):** Iterate `profile.get('identities', {}).items()` and bind/unpack each item into `(name, settings)`. The body repeats per item; continue skips an iteration, break stops this loop, and return would exit the function.
- **Line 15 (block through 16):** Evaluate `name == 'anonymous'` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 16:** Raise `ValueError("'anonymous' is a reserved identity name")`, interrupting normal control flow until a matching handler catches it. This path is not equivalent to an empty clean result.
- **Line 17:** Evaluate `requests.Session()` and assign/unpack the result to `session`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 18 (block through 19):** Iterate `settings.get('cookies', {}).items()` and bind/unpack each item into `(cookie_name, cookie_value)`. The body repeats per item; continue skips an iteration, break stops this loop, and return would exit the function.
- **Line 19:** Call `session.cookies.set`. Set the configured cookie value in this session's cookie jar. This does not prove the server recognizes the intended identity.
- **Line 20 (block through 24):** Evaluate `settings.get('cookie_env')` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 21:** Evaluate `os.getenv(settings['cookie_env'])` and assign/unpack the result to `token`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 22 (block through 23):** Evaluate `not token` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 23:** Raise `ValueError('Required environment variable is missing: ' + settings['cookie_env'])`, interrupting normal control flow until a matching handler catches it. This path is not equivalent to an empty clean result.
- **Line 24:** Call `session.cookies.set`. Set the configured cookie value in this session's cookie jar. This does not prove the server recognizes the intended identity.
- **Line 25 (block through 26):** Iterate `settings.get('headers', {}).items()` and bind/unpack each item into `(header, value)`. The body repeats per item; continue skips an iteration, break stops this loop, and return would exit the function.
- **Line 26:** Evaluate `str(value)` and assign/unpack the result to `session.headers[header]`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 27:** Evaluate `session` and assign/unpack the result to `sessions[name]`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 28:** Exit this function and return `sessions`. No later statement in this function executes on this path; callers may still continue their own processing.
- **Line 31 (block through 56):** Define `fetch` with parameters `target, path, profile, sessions, state, identity='anonymous', method='GET', headers=None`. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 32:** String documentation/literal expression. A leading function/module/class string can be a docstring; text alone does not execute a scan or establish a security guarantee.
- **Line 33 (block through 34):** Evaluate `method not in ('GET', 'HEAD', 'OPTIONS')` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 34:** Raise `ValueError('Only GET, HEAD and OPTIONS are allowed in V1')`, interrupting normal control flow until a matching handler catches it. This path is not equivalent to an empty clean result.
- **Line 35 (block through 36):** Evaluate `identity not in sessions` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 36:** Raise `ValueError('Test identity not found in profile: ' + identity)`, interrupting normal control flow until a matching handler catches it. This path is not equivalent to an empty clean result.
- **Line 38:** Evaluate `profile.get('scope', {})` and assign/unpack the result to `scope`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 39:** Evaluate `resolve(target, path, scope.get('allowed_paths', ['/']))` and assign/unpack the result to `url`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 40:** Evaluate `int(scope.get('max_requests', 50))` and assign/unpack the result to `maximum`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 41 (block through 42):** Evaluate `state['requests'] >= maximum` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 42:** Raise `ValueError('Maximum request limit reached')`, interrupting normal control flow until a matching handler catches it. This path is not equivalent to an empty clean result.
- **Line 44:** Evaluate `max(0.0, float(scope.get('delay_seconds', 0.1)))` and assign/unpack the result to `delay`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 45 (block through 46):** Evaluate `state['requests']` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 46:** Call `time.sleep`. Pause this process for spacing/readiness waiting. It is not a global concurrent rate limiter or an event timestamp assignment.
- **Line 47:** Update `state['requests']`: add `1`. For a Counter/subscript this changes the stored count, including shared dictionaries passed by the caller.
- **Line 49:** Create the dictionary assigned to `request_headers`. Each key maps to the corresponding expression's value; mutable fields/objects are not automatically deep-copied. Field meanings are in the project deep dive.
- **Line 50 (block through 51):** Evaluate `headers` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 51:** Call `request_headers.update`. Update the receiver with the supplied data: a digest incorporates bytes, while a mapping incorporates key/value entries. The receiver's type determines the operation.
- **Line 53–56:** Exit this function and return `sessions[identity].request(method, url, headers=request_headers, timeout=(3, 7), allow_redirects=False)`. No later statement in this function executes on this path; callers may still continue their own processing.
- **Line 59 (block through 61):** Define `close_sessions` with parameters `sessions`. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 60 (block through 61):** Iterate `sessions.values()` and bind/unpack each item into `session`. The body repeats per item; continue skips an iteration, break stops this loop, and return would exit the function.
- **Line 61:** Call `session.close`. Release resources held by this file/session/socket-like object. Closing is distinct from deleting stored data or invalidating a server-side session.

## core/crawler.py

[Open pinned source](https://github.com/vineet-singh-saini/websentry-v1/blob/11c887cbb39e4dd6c791a059efaa6252c21ddd30/core/crawler.py).

### Exact function and method signatures

- [crawl](https://github.com/vineet-singh-saini/websentry-v1/blob/11c887cbb39e4dd6c791a059efaa6252c21ddd30/core/crawler.py#L11): `crawl(target, profile, sessions, state)`.

### Import bindings

- Line 3: `deque` is bound from `collections.deque`.
- Line 4: `urlsplit` is bound from `urllib.parse.urlsplit`.
- Line 4: `parse_qs` is bound from `urllib.parse.parse_qs`.
- Line 5: `requests` is bound from `requests`.
- Line 6: `BeautifulSoup` is bound from `bs4.BeautifulSoup`.
- Line 7: `fetch` is bound from `core.client.fetch`.
- Line 8: `resolve` is bound from `core.scope.resolve`.
- Line 8: `safe_display_url` is bound from `core.scope.safe_display_url`.

### Source with original line numbers

```python
0001  """Small same-origin crawler: reads links/forms; never submits forms."""
0002
0003  from collections import deque
0004  from urllib.parse import urlsplit, parse_qs
0005  import requests
0006  from bs4 import BeautifulSoup
0007  from core.client import fetch
0008  from core.scope import resolve, safe_display_url
0009
0010
0011  def crawl(target, profile, sessions, state):
0012      options = profile.get("discovery", {})
0013      if not options.get("enabled", True):
0014          return {"endpoints": [], "forms": [], "errors": []}
0015
0016      depth_limit = max(0, int(options.get("max_depth", 2)))
0017      page_limit = max(1, int(options.get("max_pages", 10)))
0018      queue = deque((path, 0) for path in options.get("start_paths", ["/"]))
0019      visited = set()
0020      endpoints, forms, errors = [], [], []
0021
0022      while queue and len(visited) < page_limit:
0023          path, depth = queue.popleft()
0024          try:
0025              absolute = resolve(target, path, profile.get("scope", {}).get("allowed_paths", ["/"]))
0026              if absolute in visited:
0027                  continue
0028              visited.add(absolute)
0029              response = fetch(target, absolute, profile, sessions, state)
0030          except (requests.RequestException, ValueError) as error:
0031              errors.append("Crawler could not fetch an approved page (" + type(error).__name__ + ")")
0032              continue
0033
0034          endpoint = {
0035              "url": safe_display_url(absolute),
0036              "status": response.status_code,
0037              "depth": depth,
0038              "parameters": list(parse_qs(urlsplit(absolute).query).keys()),
0039          }
0040          endpoints.append(endpoint)
0041
0042          if depth >= depth_limit or "text/html" not in response.headers.get("Content-Type", "").lower():
0043              continue
0044          soup = BeautifulSoup(response.text, "html.parser")
0045          for form in soup.find_all("form"):
0046              action = form.get("action") or absolute
0047              try:
0048                  allowed_action = resolve(absolute, action, profile.get("scope", {}).get("allowed_paths", ["/"]))
0049              except ValueError:
0050                  continue
0051              forms.append({
0052                  "action": safe_display_url(allowed_action),
0053                  "method": form.get("method", "GET").upper(),
0054                  "fields": [field.get("name") for field in form.find_all(["input", "select", "textarea"]) if field.get("name")],
0055              })
0056
0057          for anchor in soup.find_all("a", href=True):
0058              try:
0059                  absolute_link = resolve(absolute, anchor["href"], profile.get("scope", {}).get("allowed_paths", ["/"]))
0060              except ValueError:
0061                  continue
0062              if absolute_link not in visited and all(x[0] != absolute_link for x in queue):
0063                  queue.append((absolute_link, depth + 1))
0064      return {"endpoints": endpoints, "forms": forms, "errors": errors}
```

### Execution notes by statement

- **Line 1:** String documentation/literal expression. A leading function/module/class string can be a docstring; text alone does not execute a scan or establish a security guarantee.
- **Line 3:** Import selected names from `collections`. The library reference explains their purpose; this statement makes those names available to later code.
- **Line 4:** Import selected names from `urllib.parse`. The library reference explains their purpose; this statement makes those names available to later code.
- **Line 5:** Import the named module(s) and bind them in this module's namespace. Importing can execute a module's top-level code; it does not execute every function body.
- **Line 6:** Import selected names from `bs4`. The library reference explains their purpose; this statement makes those names available to later code.
- **Line 7:** Import selected names from `core.client`. The library reference explains their purpose; this statement makes those names available to later code.
- **Line 8:** Import selected names from `core.scope`. The library reference explains their purpose; this statement makes those names available to later code.
- **Line 11 (block through 64):** Define `crawl` with parameters `target, profile, sessions, state`. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 12:** Evaluate `profile.get('discovery', {})` and assign/unpack the result to `options`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 13 (block through 14):** Evaluate `not options.get('enabled', True)` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 14:** Exit this function and return `{'endpoints': [], 'forms': [], 'errors': []}`. No later statement in this function executes on this path; callers may still continue their own processing.
- **Line 16:** Evaluate `max(0, int(options.get('max_depth', 2)))` and assign/unpack the result to `depth_limit`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 17:** Evaluate `max(1, int(options.get('max_pages', 10)))` and assign/unpack the result to `page_limit`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 18:** Evaluate `deque(((path, 0) for path in options.get('start_paths', ['/'])))` and assign/unpack the result to `queue`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 19:** Evaluate `set()` and assign/unpack the result to `visited`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 20:** Evaluate `([], [], [])` and assign/unpack the result to `(endpoints, forms, errors)`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 22 (block through 63):** Repeat while `queue and len(visited) < page_limit` remains true. Re-evaluate after each body run; the detector's expiry loop may remove several old events before a threshold is checked.
- **Line 23:** Evaluate `queue.popleft()` and assign/unpack the result to `(path, depth)`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 24 (block through 32):** Execute the protected block. Listed except clauses handle matching failures; other exceptions propagate. Any finally block runs as execution leaves this try, but does not cover operations before the try begins.
- **Line 25:** Evaluate `resolve(target, path, profile.get('scope', {}).get('allowed_paths', ['/']))` and assign/unpack the result to `absolute`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 26 (block through 27):** Evaluate `absolute in visited` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 27:** Skip the remainder of this nearest-loop iteration. Check which validation/denial/depth condition led here because evidence below it is not inspected on this path.
- **Line 28:** Call `visited.add`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 29:** Evaluate `fetch(target, absolute, profile, sessions, state)` and assign/unpack the result to `response`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 31:** Call `errors.append`. Append one object/reference to the list/deque. It does not flatten an input list or deep-copy the object.
- **Line 32:** Skip the remainder of this nearest-loop iteration. Check which validation/denial/depth condition led here because evidence below it is not inspected on this path.
- **Line 34–39:** Create the dictionary assigned to `endpoint`. Each key maps to the corresponding expression's value; mutable fields/objects are not automatically deep-copied. Field meanings are in the project deep dive.
- **Line 40:** Call `endpoints.append`. Append one object/reference to the list/deque. It does not flatten an input list or deep-copy the object.
- **Line 42 (block through 43):** Evaluate `depth >= depth_limit or 'text/html' not in response.headers.get('Content-Type', '').lower()` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 43:** Skip the remainder of this nearest-loop iteration. Check which validation/denial/depth condition led here because evidence below it is not inspected on this path.
- **Line 44:** Evaluate `BeautifulSoup(response.text, 'html.parser')` and assign/unpack the result to `soup`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 45 (block through 55):** Iterate `soup.find_all('form')` and bind/unpack each item into `form`. The body repeats per item; continue skips an iteration, break stops this loop, and return would exit the function.
- **Line 46:** Evaluate `form.get('action') or absolute` and assign/unpack the result to `action`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 47 (block through 50):** Execute the protected block. Listed except clauses handle matching failures; other exceptions propagate. Any finally block runs as execution leaves this try, but does not cover operations before the try begins.
- **Line 48:** Evaluate `resolve(absolute, action, profile.get('scope', {}).get('allowed_paths', ['/']))` and assign/unpack the result to `allowed_action`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 50:** Skip the remainder of this nearest-loop iteration. Check which validation/denial/depth condition led here because evidence below it is not inspected on this path.
- **Line 51–55:** Call `forms.append`. Append one object/reference to the list/deque. It does not flatten an input list or deep-copy the object.
- **Line 57 (block through 63):** Iterate `soup.find_all('a', href=True)` and bind/unpack each item into `anchor`. The body repeats per item; continue skips an iteration, break stops this loop, and return would exit the function.
- **Line 58 (block through 61):** Execute the protected block. Listed except clauses handle matching failures; other exceptions propagate. Any finally block runs as execution leaves this try, but does not cover operations before the try begins.
- **Line 59:** Evaluate `resolve(absolute, anchor['href'], profile.get('scope', {}).get('allowed_paths', ['/']))` and assign/unpack the result to `absolute_link`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 61:** Skip the remainder of this nearest-loop iteration. Check which validation/denial/depth condition led here because evidence below it is not inspected on this path.
- **Line 62 (block through 63):** Evaluate `absolute_link not in visited and all((x[0] != absolute_link for x in queue))` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 63:** Call `queue.append`. Append one object/reference to the list/deque. It does not flatten an input list or deep-copy the object.
- **Line 64:** Exit this function and return `{'endpoints': endpoints, 'forms': forms, 'errors': errors}`. No later statement in this function executes on this path; callers may still continue their own processing.

## core/models.py

[Open pinned source](https://github.com/vineet-singh-saini/websentry-v1/blob/11c887cbb39e4dd6c791a059efaa6252c21ddd30/core/models.py).

### Exact function and method signatures

- [finding](https://github.com/vineet-singh-saini/websentry-v1/blob/11c887cbb39e4dd6c791a059efaa6252c21ddd30/core/models.py#L6): `finding(category, title, severity, status, endpoint, observed, expected, fix, evidence='')`.

### Import bindings

- Line 3: `safe_display_url` is bound from `core.scope.safe_display_url`.

### Source with original line numbers

```python
0001  """A simple shared shape for report findings (plain Python dictionaries)."""
0002
0003  from core.scope import safe_display_url
0004
0005
0006  def finding(category, title, severity, status, endpoint, observed, expected, fix, evidence=""):
0007      return {
0008          "id": "",  # Filled in once all checks are complete.
0009          "category": category,
0010          "title": title,
0011          "severity": severity,
0012          "status": status,
0013          "endpoint": safe_display_url(endpoint),
0014          "observed": observed,
0015          "expected": expected,
0016          "remediation": fix,
0017          "evidence": evidence,
0018      }
```

### Execution notes by statement

- **Line 1:** String documentation/literal expression. A leading function/module/class string can be a docstring; text alone does not execute a scan or establish a security guarantee.
- **Line 3:** Import selected names from `core.scope`. The library reference explains their purpose; this statement makes those names available to later code.
- **Line 6 (block through 18):** Define `finding` with parameters `category, title, severity, status, endpoint, observed, expected, fix, evidence=''`. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 7–18:** Exit this function and return `{'id': '', 'category': category, 'title': title, 'severity': severity, 'status': status, 'endpoint': safe_display_url(endpoint), 'observed': observed, 'expected': expected, 'rem...`. No later statement in this function executes on this path; callers may still continue their own processing.

## core/scope.py

[Open pinned source](https://github.com/vineet-singh-saini/websentry-v1/blob/11c887cbb39e4dd6c791a059efaa6252c21ddd30/core/scope.py).

### Exact function and method signatures

- [origin](https://github.com/vineet-singh-saini/websentry-v1/blob/11c887cbb39e4dd6c791a059efaa6252c21ddd30/core/scope.py#L6): `origin(url)`.
- [safe_display_url](https://github.com/vineet-singh-saini/websentry-v1/blob/11c887cbb39e4dd6c791a059efaa6252c21ddd30/core/scope.py#L19): `safe_display_url(url)`.
- [resolve](https://github.com/vineet-singh-saini/websentry-v1/blob/11c887cbb39e4dd6c791a059efaa6252c21ddd30/core/scope.py#L25): `resolve(target, path, allowed_paths=None)`.

### Import bindings

- Line 3: `urljoin` is bound from `urllib.parse.urljoin`.
- Line 3: `urlsplit` is bound from `urllib.parse.urlsplit`.
- Line 3: `urlunsplit` is bound from `urllib.parse.urlunsplit`.
- Line 3: `unquote` is bound from `urllib.parse.unquote`.

### Source with original line numbers

```python
0001  """Keep WebSentry requests inside the explicitly selected target origin."""
0002
0003  from urllib.parse import urljoin, urlsplit, urlunsplit, unquote
0004
0005
0006  def origin(url):
0007      parts = urlsplit(url)
0008      if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
0009          raise ValueError("The target must be an http:// or https:// URL with a hostname")
0010      if parts.username or parts.password:
0011          raise ValueError("Usernames and passwords are not allowed inside target URLs")
0012      try:
0013          port = parts.port if parts.port is not None else (443 if parts.scheme.lower() == "https" else 80)
0014      except ValueError:
0015          raise ValueError("Invalid port in URL") from None
0016      return (parts.scheme.lower(), parts.hostname.lower().rstrip("."), port)
0017
0018
0019  def safe_display_url(url):
0020      """Avoid showing sensitive query parameters or fragments in reports."""
0021      parts = urlsplit(url)
0022      return urlunsplit((parts.scheme, parts.netloc, parts.path, "[query hidden]" if parts.query else "", ""))
0023
0024
0025  def resolve(target, path, allowed_paths=None):
0026      """Resolve a URL, then verify scheme, hostname, port and allowed path."""
0027      result = urljoin(target, path)
0028      if origin(result) != origin(target):
0029          raise ValueError("Request blocked: destination is outside the target origin")
0030      parts = urlsplit(result)
0031      decoded_path = unquote(parts.path or "/")
0032      # Reject ambiguous paths before requests or the server can normalize them.
0033      # Residual percent escapes could be decoded again by an upstream server.
0034      if ("\\" in decoded_path or "%" in decoded_path
0035              or any(ord(character) < 32 or ord(character) == 127 for character in decoded_path)
0036              or any(segment in (".", "..") for segment in decoded_path.split("/"))):
0037          raise ValueError("Request blocked: ambiguous or unsafe path encoding")
0038      if not decoded_path.startswith("/"):
0039          raise ValueError("Request blocked: invalid path")
0040      if allowed_paths:
0041          valid = any(
0042              prefix == "/" or decoded_path == prefix.rstrip("/")
0043              or decoded_path.startswith(prefix.rstrip("/") + "/")
0044              for prefix in allowed_paths
0045          )
0046          if not valid:
0047              raise ValueError("Request blocked: path outside approved scope")
0048      return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", parts.query, ""))
```

### Execution notes by statement

- **Line 1:** String documentation/literal expression. A leading function/module/class string can be a docstring; text alone does not execute a scan or establish a security guarantee.
- **Line 3:** Import selected names from `urllib.parse`. The library reference explains their purpose; this statement makes those names available to later code.
- **Line 6 (block through 16):** Define `origin` with parameters `url`. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 7:** Evaluate `urlsplit(url)` and assign/unpack the result to `parts`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 8 (block through 9):** Evaluate `parts.scheme.lower() not in ('http', 'https') or not parts.hostname` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 9:** Raise `ValueError('The target must be an http:// or https:// URL with a hostname')`, interrupting normal control flow until a matching handler catches it. This path is not equivalent to an empty clean result.
- **Line 10 (block through 11):** Evaluate `parts.username or parts.password` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 11:** Raise `ValueError('Usernames and passwords are not allowed inside target URLs')`, interrupting normal control flow until a matching handler catches it. This path is not equivalent to an empty clean result.
- **Line 12 (block through 15):** Execute the protected block. Listed except clauses handle matching failures; other exceptions propagate. Any finally block runs as execution leaves this try, but does not cover operations before the try begins.
- **Line 13:** Evaluate `parts.port if parts.port is not None else 443 if parts.scheme.lower() == 'https' else 80` and assign/unpack the result to `port`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 15:** Raise `ValueError('Invalid port in URL')`, interrupting normal control flow until a matching handler catches it. This path is not equivalent to an empty clean result.
- **Line 16:** Exit this function and return `(parts.scheme.lower(), parts.hostname.lower().rstrip('.'), port)`. No later statement in this function executes on this path; callers may still continue their own processing.
- **Line 19 (block through 22):** Define `safe_display_url` with parameters `url`. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 20:** String documentation/literal expression. A leading function/module/class string can be a docstring; text alone does not execute a scan or establish a security guarantee.
- **Line 21:** Evaluate `urlsplit(url)` and assign/unpack the result to `parts`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 22:** Exit this function and return `urlunsplit((parts.scheme, parts.netloc, parts.path, '[query hidden]' if parts.query else '', ''))`. No later statement in this function executes on this path; callers may still continue their own processing.
- **Line 25 (block through 48):** Define `resolve` with parameters `target, path, allowed_paths=None`. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 26:** String documentation/literal expression. A leading function/module/class string can be a docstring; text alone does not execute a scan or establish a security guarantee.
- **Line 27:** Evaluate `urljoin(target, path)` and assign/unpack the result to `result`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 28 (block through 29):** Evaluate `origin(result) != origin(target)` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 29:** Raise `ValueError('Request blocked: destination is outside the target origin')`, interrupting normal control flow until a matching handler catches it. This path is not equivalent to an empty clean result.
- **Line 30:** Evaluate `urlsplit(result)` and assign/unpack the result to `parts`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 31:** Evaluate `unquote(parts.path or '/')` and assign/unpack the result to `decoded_path`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 34 (block through 37):** Evaluate `'\\' in decoded_path or '%' in decoded_path or any((ord(character) < 32 or ord(character) == 127 for character in decoded_path)) or any((segment in ('.', '..') for segment in de...` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 37:** Raise `ValueError('Request blocked: ambiguous or unsafe path encoding')`, interrupting normal control flow until a matching handler catches it. This path is not equivalent to an empty clean result.
- **Line 38 (block through 39):** Evaluate `not decoded_path.startswith('/')` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 39:** Raise `ValueError('Request blocked: invalid path')`, interrupting normal control flow until a matching handler catches it. This path is not equivalent to an empty clean result.
- **Line 40 (block through 47):** Evaluate `allowed_paths` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 41–45:** Evaluate `any((prefix == '/' or decoded_path == prefix.rstrip('/') or decoded_path.startswith(prefix.rstrip('/') + '/') for prefix in allowed_paths))` and assign/unpack the result to `valid`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 46 (block through 47):** Evaluate `not valid` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 47:** Raise `ValueError('Request blocked: path outside approved scope')`, interrupting normal control flow until a matching handler catches it. This path is not equivalent to an empty clean result.
- **Line 48:** Exit this function and return `urlunsplit((parts.scheme, parts.netloc, parts.path or '/', parts.query, ''))`. No later statement in this function executes on this path; callers may still continue their own processing.

## lab/demo_app.py

[Open pinned source](https://github.com/vineet-singh-saini/websentry-v1/blob/11c887cbb39e4dd6c791a059efaa6252c21ddd30/lab/demo_app.py).

### Exact function and method signatures

- [DemoHandler.session_user](https://github.com/vineet-singh-saini/websentry-v1/blob/11c887cbb39e4dd6c791a059efaa6252c21ddd30/lab/demo_app.py#L27): `session_user(self)`.
- [DemoHandler.reply](https://github.com/vineet-singh-saini/websentry-v1/blob/11c887cbb39e4dd6c791a059efaa6252c21ddd30/lab/demo_app.py#L36): `reply(self, status, content, content_type='application/json', cookie=False, cors=False)`.
- [DemoHandler.json_reply](https://github.com/vineet-singh-saini/websentry-v1/blob/11c887cbb39e4dd6c791a059efaa6252c21ddd30/lab/demo_app.py#L57): `json_reply(self, status, data, cors=False)`.
- [DemoHandler.do_GET](https://github.com/vineet-singh-saini/websentry-v1/blob/11c887cbb39e4dd6c791a059efaa6252c21ddd30/lab/demo_app.py#L60): `do_GET(self)`.
- [DemoHandler.do_HEAD](https://github.com/vineet-singh-saini/websentry-v1/blob/11c887cbb39e4dd6c791a059efaa6252c21ddd30/lab/demo_app.py#L91): `do_HEAD(self)`.
- [DemoHandler.do_OPTIONS](https://github.com/vineet-singh-saini/websentry-v1/blob/11c887cbb39e4dd6c791a059efaa6252c21ddd30/lab/demo_app.py#L94): `do_OPTIONS(self)`.
- [main](https://github.com/vineet-singh-saini/websentry-v1/blob/11c887cbb39e4dd6c791a059efaa6252c21ddd30/lab/demo_app.py#L100): `main()`.

### Import bindings

- Line 3: `argparse` is bound from `argparse`.
- Line 4: `json` is bound from `json`.
- Line 5: `BaseHTTPRequestHandler` is bound from `http.server.BaseHTTPRequestHandler`.
- Line 5: `ThreadingHTTPServer` is bound from `http.server.ThreadingHTTPServer`.
- Line 6: `urlsplit` is bound from `urllib.parse.urlsplit`.

### Source with original line numbers

```python
0001  """Intentionally vulnerable, localhost-only practice server. NEVER expose publicly."""
0002
0003  import argparse
0004  import json
0005  from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
0006  from urllib.parse import urlsplit
0007
0008  TOKENS = {
0009      "alice-demo-token": "alice",
0010      "bob-demo-token": "bob",
0011      "admin-demo-token": "admin",
0012  }
0013
0014  HOME = """<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>WebSentry Lab</title></head>
0015  <body><h1>WebSentry Security Lab</h1><p>Local-only fictional demo application.</p>
0016  <a href="/help?topic=security">Help</a>
0017  <a href="/api/profile">Private profile API</a>
0018  <a href="/api/invoices/1042">Invoice endpoint</a>
0019  <a href="https://example.org/external">Outside scope (must NOT crawl)</a>
0020  <form action="/search" method="GET"><label>Search <input name="q"></label><button>Search</button></form>
0021  </body></html>"""
0022
0023
0024  class DemoHandler(BaseHTTPRequestHandler):
0025      secure_mode = False
0026
0027      def session_user(self):
0028          cookie_header = self.headers.get("Cookie", "")
0029          for piece in cookie_header.split(";"):
0030              if "=" in piece:
0031                  name, value = piece.strip().split("=", 1)
0032                  if name == "lab_session":
0033                      return TOKENS.get(value)
0034          return None
0035
0036      def reply(self, status, content, content_type="application/json", cookie=False, cors=False):
0037          body = content.encode("utf-8")
0038          self.send_response(status)
0039          self.send_header("Content-Type", content_type)
0040          self.send_header("Content-Length", str(len(body)))
0041          if self.secure_mode:
0042              self.send_header("X-Content-Type-Options", "nosniff")
0043              self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
0044              if "text/html" in content_type:
0045                  self.send_header("Content-Security-Policy", "default-src 'self'")
0046          if cookie:
0047              # This deliberately differs by mode for the cookie attribute check.
0048              attributes = "; HttpOnly; SameSite=Lax" if self.secure_mode else ""
0049              self.send_header("Set-Cookie", "sessionid=fictional-visitor; Path=/" + attributes)
0050          if cors and not self.secure_mode and self.headers.get("Origin"):
0051              self.send_header("Access-Control-Allow-Origin", self.headers["Origin"])
0052              self.send_header("Access-Control-Allow-Credentials", "true")
0053          self.end_headers()
0054          if self.command != "HEAD":
0055              self.wfile.write(body)
0056
0057      def json_reply(self, status, data, cors=False):
0058          self.reply(status, json.dumps(data), cors=cors)
0059
0060      def do_GET(self):
0061          path = urlsplit(self.path).path
0062          user = self.session_user()
0063          if path == "/":
0064              self.reply(200, HOME, "text/html; charset=utf-8", cookie=True)
0065          elif path == "/help":
0066              self.reply(200, "<html><body><h1>Help</h1><a href='/'>Home</a></body></html>", "text/html")
0067          elif path == "/search":
0068              self.json_reply(200, {"results": []})
0069          elif path == "/api/profile":
0070              if not user:
0071                  self.json_reply(401, {"error": "login required"})
0072              else:
0073                  self.json_reply(200, {"username": user, "email": user + "@example.invalid"}, cors=True)
0074          elif path == "/api/invoices/1042":
0075              if not user:
0076                  self.json_reply(401, {"error": "login required"})
0077              elif self.secure_mode and user != "alice":
0078                  self.json_reply(403, {"error": "access denied"})
0079              else:
0080                  self.json_reply(200, {"invoice_id": 1042, "owner": "alice", "amount": 5000})
0081          elif path == "/api/admin/settings":
0082              if not user:
0083                  self.json_reply(401, {"error": "login required"})
0084              elif self.secure_mode and user != "admin":
0085                  self.json_reply(403, {"error": "admin only"})
0086              else:
0087                  self.json_reply(200, {"access_level": "admin", "audit_enabled": True})
0088          else:
0089              self.json_reply(404, {"error": "not found"})
0090
0091      def do_HEAD(self):
0092          self.do_GET()
0093
0094      def do_OPTIONS(self):
0095          self.send_response(204)
0096          self.send_header("Allow", "GET, HEAD, OPTIONS")
0097          self.end_headers()
0098
0099
0100  def main():
0101      parser = argparse.ArgumentParser(description="Local-only WebSentry demo application")
0102      parser.add_argument("--port", type=int, default=8765)
0103      parser.add_argument("--secure", action="store_true", help="enable the secured behavior")
0104      args = parser.parse_args()
0105      DemoHandler.secure_mode = args.secure
0106      server = ThreadingHTTPServer(("127.0.0.1", args.port), DemoHandler)
0107      mode = "SECURED" if args.secure else "INTENTIONALLY VULNERABLE"
0108      print("WebSentry local demo (" + mode + ") on http://127.0.0.1:" + str(args.port), flush=True)
0109      print("Ctrl+C to stop. Never expose this training server to other hosts.", flush=True)
0110      try:
0111          server.serve_forever()
0112      except KeyboardInterrupt:
0113          pass
0114      finally:
0115          server.server_close()
0116
0117
0118  if __name__ == "__main__":
0119      main()
```

### Execution notes by statement

- **Line 1:** String documentation/literal expression. A leading function/module/class string can be a docstring; text alone does not execute a scan or establish a security guarantee.
- **Line 3:** Import the named module(s) and bind them in this module's namespace. Importing can execute a module's top-level code; it does not execute every function body.
- **Line 4:** Import the named module(s) and bind them in this module's namespace. Importing can execute a module's top-level code; it does not execute every function body.
- **Line 5:** Import selected names from `http.server`. The library reference explains their purpose; this statement makes those names available to later code.
- **Line 6:** Import selected names from `urllib.parse`. The library reference explains their purpose; this statement makes those names available to later code.
- **Line 8–12:** Create the dictionary assigned to `TOKENS`. Each key maps to the corresponding expression's value; mutable fields/objects are not automatically deep-copied. Field meanings are in the project deep dive.
- **Line 14–21:** Evaluate `'<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>WebSentry Lab</title></head>\n<body><h1>WebSentry Security Lab</h1><p>Local-only fictional demo application.</...` and assign/unpack the result to `HOME`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 24 (block through 97):** Define class `DemoHandler` and execute its class body to establish attributes/methods. Instance methods use `self`; base-class behavior is reused where inherited.
- **Line 25:** Evaluate `False` and assign/unpack the result to `secure_mode`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 27 (block through 34):** Define `session_user` with parameters `self`. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 28:** Evaluate `self.headers.get('Cookie', '')` and assign/unpack the result to `cookie_header`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 29 (block through 33):** Iterate `cookie_header.split(';')` and bind/unpack each item into `piece`. The body repeats per item; continue skips an iteration, break stops this loop, and return would exit the function.
- **Line 30 (block through 33):** Evaluate `'=' in piece` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 31:** Evaluate `piece.strip().split('=', 1)` and assign/unpack the result to `(name, value)`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 32 (block through 33):** Evaluate `name == 'lab_session'` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 33:** Exit this function and return `TOKENS.get(value)`. No later statement in this function executes on this path; callers may still continue their own processing.
- **Line 34:** Exit this function and return `None`. No later statement in this function executes on this path; callers may still continue their own processing.
- **Line 36 (block through 55):** Define `reply` with parameters `self, status, content, content_type='application/json', cookie=False, cors=False`. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 37:** Evaluate `content.encode('utf-8')` and assign/unpack the result to `body`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 38:** Call `self.send_response`. Begin an HTTP response with this status. A status alone does not ensure the later body contains no protected data.
- **Line 39:** Call `self.send_header`. Add one HTTP response header. Content-Length refers to encoded bytes; CORS/Allow and security headers have distinct meanings.
- **Line 40:** Call `self.send_header`. Add one HTTP response header. Content-Length refers to encoded bytes; CORS/Allow and security headers have distinct meanings.
- **Line 41 (block through 45):** Evaluate `self.secure_mode` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 42:** Call `self.send_header`. Add one HTTP response header. Content-Length refers to encoded bytes; CORS/Allow and security headers have distinct meanings.
- **Line 43:** Call `self.send_header`. Add one HTTP response header. Content-Length refers to encoded bytes; CORS/Allow and security headers have distinct meanings.
- **Line 44 (block through 45):** Evaluate `'text/html' in content_type` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 45:** Call `self.send_header`. Add one HTTP response header. Content-Length refers to encoded bytes; CORS/Allow and security headers have distinct meanings.
- **Line 46 (block through 49):** Evaluate `cookie` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 48:** Evaluate `'; HttpOnly; SameSite=Lax' if self.secure_mode else ''` and assign/unpack the result to `attributes`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 49:** Call `self.send_header`. Add one HTTP response header. Content-Length refers to encoded bytes; CORS/Allow and security headers have distinct meanings.
- **Line 50 (block through 52):** Evaluate `cors and (not self.secure_mode) and self.headers.get('Origin')` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 51:** Call `self.send_header`. Add one HTTP response header. Content-Length refers to encoded bytes; CORS/Allow and security headers have distinct meanings.
- **Line 52:** Call `self.send_header`. Add one HTTP response header. Content-Length refers to encoded bytes; CORS/Allow and security headers have distinct meanings.
- **Line 53:** Call `self.end_headers`. Finish the HTTP header block before writing body bytes.
- **Line 54 (block through 55):** Evaluate `self.command != 'HEAD'` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 55:** Call `self.wfile.write`. Write bytes/text to the selected output stream. The lab uses wfile for response bytes after headers.
- **Line 57 (block through 58):** Define `json_reply` with parameters `self, status, data, cors=False`. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 58:** Call `self.reply`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 60 (block through 89):** Define `do_GET` with parameters `self`. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 61:** Evaluate `urlsplit(self.path).path` and assign/unpack the result to `path`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 62:** Evaluate `self.session_user()` and assign/unpack the result to `user`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 63 (block through 89):** Evaluate `path == '/'` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 64:** Call `self.reply`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 65 (block through 89):** Evaluate `path == '/help'` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 66:** Call `self.reply`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 67 (block through 89):** Evaluate `path == '/search'` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 68:** Call `self.json_reply`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 69 (block through 89):** Evaluate `path == '/api/profile'` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 70 (block through 73):** Evaluate `not user` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 71:** Call `self.json_reply`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 73:** Call `self.json_reply`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 74 (block through 89):** Evaluate `path == '/api/invoices/1042'` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 75 (block through 80):** Evaluate `not user` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 76:** Call `self.json_reply`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 77 (block through 80):** Evaluate `self.secure_mode and user != 'alice'` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 78:** Call `self.json_reply`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 80:** Call `self.json_reply`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 81 (block through 89):** Evaluate `path == '/api/admin/settings'` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 82 (block through 87):** Evaluate `not user` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 83:** Call `self.json_reply`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 84 (block through 87):** Evaluate `self.secure_mode and user != 'admin'` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 85:** Call `self.json_reply`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 87:** Call `self.json_reply`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 89:** Call `self.json_reply`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 91 (block through 92):** Define `do_HEAD` with parameters `self`. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 92:** Call `self.do_GET`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 94 (block through 97):** Define `do_OPTIONS` with parameters `self`. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 95:** Call `self.send_response`. Begin an HTTP response with this status. A status alone does not ensure the later body contains no protected data.
- **Line 96:** Call `self.send_header`. Add one HTTP response header. Content-Length refers to encoded bytes; CORS/Allow and security headers have distinct meanings.
- **Line 97:** Call `self.end_headers`. Finish the HTTP header block before writing body bytes.
- **Line 100 (block through 115):** Define `main` with parameters ``. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 101:** Evaluate `argparse.ArgumentParser(description='Local-only WebSentry demo application')` and assign/unpack the result to `parser`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 102:** Call `parser.add_argument`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 103:** Call `parser.add_argument`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 104:** Evaluate `parser.parse_args()` and assign/unpack the result to `args`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 105:** Evaluate `args.secure` and assign/unpack the result to `DemoHandler.secure_mode`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 106:** Evaluate `ThreadingHTTPServer(('127.0.0.1', args.port), DemoHandler)` and assign/unpack the result to `server`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 107:** Evaluate `'SECURED' if args.secure else 'INTENTIONALLY VULNERABLE'` and assign/unpack the result to `mode`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 108:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 109:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 110 (block through 115):** Execute the protected block. Listed except clauses handle matching failures; other exceptions propagate. Any finally block runs as execution leaves this try, but does not cover operations before the try begins.
- **Line 111:** Call `server.serve_forever`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 113:** Perform no action in this block. In a caught KeyboardInterrupt handler, cleanup still occurs through the surrounding finally.
- **Line 115:** Call `server.server_close`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 118 (block through 119):** Evaluate `__name__ == '__main__'` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 119:** Call `main`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.

## main.py

[Open pinned source](https://github.com/vineet-singh-saini/websentry-v1/blob/11c887cbb39e4dd6c791a059efaa6252c21ddd30/main.py).

### Exact function and method signatures

- [load_profile](https://github.com/vineet-singh-saini/websentry-v1/blob/11c887cbb39e4dd6c791a059efaa6252c21ddd30/main.py#L22): `load_profile(filename)`.
- [run_scan](https://github.com/vineet-singh-saini/websentry-v1/blob/11c887cbb39e4dd6c791a059efaa6252c21ddd30/main.py#L33): `run_scan(url, profile, report_format, output_folder)`.
- [main](https://github.com/vineet-singh-saini/websentry-v1/blob/11c887cbb39e4dd6c791a059efaa6252c21ddd30/main.py#L126): `main()`.

### Import bindings

- Line 3: `argparse` is bound from `argparse`.
- Line 4: `json` is bound from `json`.
- Line 5: `datetime` is bound from `datetime.datetime`.
- Line 5: `timezone` is bound from `datetime.timezone`.
- Line 7: `requests` is bound from `requests`.
- Line 8: `yaml` is bound from `yaml`.
- Line 10: `create_sessions` is bound from `core.client.create_sessions`.
- Line 10: `close_sessions` is bound from `core.client.close_sessions`.
- Line 10: `fetch` is bound from `core.client.fetch`.
- Line 11: `origin` is bound from `core.scope.origin`.
- Line 11: `safe_display_url` is bound from `core.scope.safe_display_url`.
- Line 12: `urlsplit` is bound from `urllib.parse.urlsplit`.
- Line 13: `crawl` is bound from `core.crawler.crawl`.
- Line 14: `check_headers` is bound from `checks.headers.check_headers`.
- Line 15: `check_cookies` is bound from `checks.cookies.check_cookies`.
- Line 16: `check_cors` is bound from `checks.cors.check_cors`.
- Line 17: `check_authentication` is bound from `checks.authentication.check_authentication`.
- Line 18: `check_authorization` is bound from `checks.authorization.check_authorization`.
- Line 19: `save_reports` is bound from `reporting.generator.save_reports`.

### Source with original line numbers

```python
0001  """WebSentry V1 - controlled web application security assessment."""
0002
0003  import argparse
0004  import json
0005  from datetime import datetime, timezone
0006
0007  import requests
0008  import yaml
0009
0010  from core.client import create_sessions, close_sessions, fetch
0011  from core.scope import origin, safe_display_url
0012  from urllib.parse import urlsplit
0013  from core.crawler import crawl
0014  from checks.headers import check_headers
0015  from checks.cookies import check_cookies
0016  from checks.cors import check_cors
0017  from checks.authentication import check_authentication
0018  from checks.authorization import check_authorization
0019  from reporting.generator import save_reports
0020
0021
0022  def load_profile(filename):
0023      with open(filename, "r", encoding="utf-8") as file:
0024          if filename.lower().endswith(".json"):
0025              profile = json.load(file)
0026          else:
0027              profile = yaml.safe_load(file)
0028      if not isinstance(profile, dict):
0029          raise ValueError("Profile must contain a YAML/JSON object")
0030      return profile
0031
0032
0033  def run_scan(url, profile, report_format, output_folder):
0034      origin(url)  # Validate URL before creating network sessions.
0035      allowed_hosts = profile.get("scope", {}).get("allowed_hosts", [])
0036      host = urlsplit(url).hostname.lower().rstrip(".")
0037      if not allowed_hosts or host not in [str(item).lower().rstrip(".") for item in allowed_hosts]:
0038          raise ValueError("Target host is not explicitly approved in profile scope.allowed_hosts")
0039      if profile.get("authorization_acknowledged") is not True:
0040          raise ValueError("Profile must explicitly set authorization_acknowledged: true")
0041
0042      sessions = create_sessions(profile)
0043      state = {"requests": 0}
0044      findings, errors = [], []
0045      inventory = {"endpoints": [], "forms": [], "errors": []}
0046      checks = 0
0047
0048      print("\n========= WEBSENTRY V1 =========")
0049      print("Authorized target:", safe_display_url(url))
0050      print("[1/5] Checking HTTP headers and cookies...")
0051      try:
0052          try:
0053              response = fetch(url, "/", profile, sessions, state)
0054              print("      HTTP status:", response.status_code)
0055              findings.extend(check_headers(response))
0056              findings.extend(check_cookies(response))
0057              checks += 2
0058          except (requests.RequestException, ValueError) as error:
0059              errors.append("Initial HTTP check failed (" + type(error).__name__ + ")")
0060
0061          print("[2/5] Checking configured CORS endpoints...")
0062          new, failures = check_cors(url, profile, sessions, state)
0063          findings.extend(new)
0064          errors.extend(failures)
0065          checks += len(profile.get("cors", {}).get("cases", [])) if profile.get("cors", {}).get("enabled", True) else 0
0066
0067          print("[3/5] Discovering approved endpoints...")
0068          inventory = crawl(url, profile, sessions, state)
0069          errors.extend(inventory["errors"])
0070          checks += len(inventory["endpoints"])
0071
0072          print("[4/5] Checking authentication...")
0073          new, failures = check_authentication(url, profile, sessions, state)
0074          findings.extend(new)
0075          errors.extend(failures)
0076          checks += len(profile.get("authentication", []))
0077
0078          print("[5/5] Comparing authorization across test identities...")
0079          new, failures = check_authorization(url, profile, sessions, state)
0080          findings.extend(new)
0081          errors.extend(failures)
0082          checks += len(profile.get("authorization", []))
0083      finally:
0084          close_sessions(sessions)
0085
0086      for number, item in enumerate(findings, start=1):
0087          item["id"] = "WS-" + str(number).zfill(3)
0088
0089      report = {
0090          "tool": "WebSentry V1",
0091          "target": safe_display_url(url),
0092          "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
0093          "scope": profile.get("scope", {}),
0094          "methodology": "Low-rate authorized GET/HEAD/OPTIONS checks, same-origin crawling, and configured read-only identity comparisons.",
0095          "findings": findings,
0096          "inventory": inventory,
0097          "errors": errors,
0098          "statistics": {
0099              "requests_sent": state["requests"],
0100              "checks_executed": checks,
0101              "endpoints_found": len(inventory["endpoints"]),
0102              "findings": len(findings),
0103              "errors_or_inconclusive": len(errors),
0104          },
0105          "limitations": [
0106              "This automated check is not a complete penetration test.",
0107              "Missing headers do not automatically mean an exploitable vulnerability.",
0108              "Authorization findings rely on explicitly configured ownership/role expectations.",
0109              "CORS findings are potential until browser and data-exposure conditions are verified.",
0110              "Only read-only HTTP methods are used. No brute force, exploits or form submissions.",
0111          ],
0112      }
0113      paths = save_reports(report, report_format, output_folder)
0114      print("\n-------- SCAN SUMMARY --------")
0115      print("Requests sent:       ", state["requests"])
0116      print("Endpoints found:     ", len(inventory["endpoints"]))
0117      print("Findings/observations:", len(findings))
0118      print("Errors/inconclusive: ", len(errors))
0119      for item in findings:
0120          print("[" + item["severity"] + "]", item["title"], "(" + item["status"] + ")")
0121      for path in paths:
0122          print("Report:", path)
0123      return report
0124
0125
0126  def main():
0127      parser = argparse.ArgumentParser(description="WebSentry: authorized web security assessment tool")
0128      commands = parser.add_subparsers(dest="command", required=True)
0129      scan = commands.add_parser("scan", help="run an approved assessment")
0130      scan.add_argument("--url", required=True, help="approved target base URL")
0131      scan.add_argument("--profile", required=True, help="YAML/JSON scan profile")
0132      scan.add_argument("--report", choices=["html", "json", "both"], default="both")
0133      scan.add_argument("--output", default="reports", help="directory for reports")
0134      args = parser.parse_args()
0135
0136      try:
0137          if args.command == "scan":
0138              profile = load_profile(args.profile)
0139              run_scan(args.url, profile, args.report, args.output)
0140          return 0
0141      except (OSError, ValueError, yaml.YAMLError) as error:
0142          print("[ERROR]", error)
0143          return 1
0144
0145
0146  if __name__ == "__main__":
0147      raise SystemExit(main())
```

### Execution notes by statement

- **Line 1:** String documentation/literal expression. A leading function/module/class string can be a docstring; text alone does not execute a scan or establish a security guarantee.
- **Line 3:** Import the named module(s) and bind them in this module's namespace. Importing can execute a module's top-level code; it does not execute every function body.
- **Line 4:** Import the named module(s) and bind them in this module's namespace. Importing can execute a module's top-level code; it does not execute every function body.
- **Line 5:** Import selected names from `datetime`. The library reference explains their purpose; this statement makes those names available to later code.
- **Line 7:** Import the named module(s) and bind them in this module's namespace. Importing can execute a module's top-level code; it does not execute every function body.
- **Line 8:** Import the named module(s) and bind them in this module's namespace. Importing can execute a module's top-level code; it does not execute every function body.
- **Line 10:** Import selected names from `core.client`. The library reference explains their purpose; this statement makes those names available to later code.
- **Line 11:** Import selected names from `core.scope`. The library reference explains their purpose; this statement makes those names available to later code.
- **Line 12:** Import selected names from `urllib.parse`. The library reference explains their purpose; this statement makes those names available to later code.
- **Line 13:** Import selected names from `core.crawler`. The library reference explains their purpose; this statement makes those names available to later code.
- **Line 14:** Import selected names from `checks.headers`. The library reference explains their purpose; this statement makes those names available to later code.
- **Line 15:** Import selected names from `checks.cookies`. The library reference explains their purpose; this statement makes those names available to later code.
- **Line 16:** Import selected names from `checks.cors`. The library reference explains their purpose; this statement makes those names available to later code.
- **Line 17:** Import selected names from `checks.authentication`. The library reference explains their purpose; this statement makes those names available to later code.
- **Line 18:** Import selected names from `checks.authorization`. The library reference explains their purpose; this statement makes those names available to later code.
- **Line 19:** Import selected names from `reporting.generator`. The library reference explains their purpose; this statement makes those names available to later code.
- **Line 22 (block through 30):** Define `load_profile` with parameters `filename`. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 23 (block through 27):** Enter context manager(s): `open(filename, 'r', encoding='utf-8')`. The context exit runs on leaving the block, allowing files/readers/sockets to release resources.
- **Line 24 (block through 27):** Evaluate `filename.lower().endswith('.json')` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 25:** Evaluate `json.load(file)` and assign/unpack the result to `profile`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 27:** Evaluate `yaml.safe_load(file)` and assign/unpack the result to `profile`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 28 (block through 29):** Evaluate `not isinstance(profile, dict)` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 29:** Raise `ValueError('Profile must contain a YAML/JSON object')`, interrupting normal control flow until a matching handler catches it. This path is not equivalent to an empty clean result.
- **Line 30:** Exit this function and return `profile`. No later statement in this function executes on this path; callers may still continue their own processing.
- **Line 33 (block through 123):** Define `run_scan` with parameters `url, profile, report_format, output_folder`. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 34:** Call `origin`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 35:** Evaluate `profile.get('scope', {}).get('allowed_hosts', [])` and assign/unpack the result to `allowed_hosts`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 36:** Evaluate `urlsplit(url).hostname.lower().rstrip('.')` and assign/unpack the result to `host`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 37 (block through 38):** Evaluate `not allowed_hosts or host not in [str(item).lower().rstrip('.') for item in allowed_hosts]` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 38:** Raise `ValueError('Target host is not explicitly approved in profile scope.allowed_hosts')`, interrupting normal control flow until a matching handler catches it. This path is not equivalent to an empty clean result.
- **Line 39 (block through 40):** Evaluate `profile.get('authorization_acknowledged') is not True` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 40:** Raise `ValueError('Profile must explicitly set authorization_acknowledged: true')`, interrupting normal control flow until a matching handler catches it. This path is not equivalent to an empty clean result.
- **Line 42:** Evaluate `create_sessions(profile)` and assign/unpack the result to `sessions`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 43:** Create the dictionary assigned to `state`. Each key maps to the corresponding expression's value; mutable fields/objects are not automatically deep-copied. Field meanings are in the project deep dive.
- **Line 44:** Evaluate `([], [])` and assign/unpack the result to `(findings, errors)`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 45:** Create the dictionary assigned to `inventory`. Each key maps to the corresponding expression's value; mutable fields/objects are not automatically deep-copied. Field meanings are in the project deep dive.
- **Line 46:** Evaluate `0` and assign/unpack the result to `checks`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 48:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 49:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 50:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 51 (block through 84):** Execute the protected block. Listed except clauses handle matching failures; other exceptions propagate. Any finally block runs as execution leaves this try, but does not cover operations before the try begins.
- **Line 52 (block through 59):** Execute the protected block. Listed except clauses handle matching failures; other exceptions propagate. Any finally block runs as execution leaves this try, but does not cover operations before the try begins.
- **Line 53:** Evaluate `fetch(url, '/', profile, sessions, state)` and assign/unpack the result to `response`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 54:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 55:** Call `findings.extend`. Add each element of the supplied iterable to the result list. This keeps finding dictionaries as individual elements rather than nesting a returned list.
- **Line 56:** Call `findings.extend`. Add each element of the supplied iterable to the result list. This keeps finding dictionaries as individual elements rather than nesting a returned list.
- **Line 57:** Update `checks`: add `2`. For a Counter/subscript this changes the stored count, including shared dictionaries passed by the caller.
- **Line 59:** Call `errors.append`. Append one object/reference to the list/deque. It does not flatten an input list or deep-copy the object.
- **Line 61:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 62:** Evaluate `check_cors(url, profile, sessions, state)` and assign/unpack the result to `(new, failures)`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 63:** Call `findings.extend`. Add each element of the supplied iterable to the result list. This keeps finding dictionaries as individual elements rather than nesting a returned list.
- **Line 64:** Call `errors.extend`. Add each element of the supplied iterable to the result list. This keeps finding dictionaries as individual elements rather than nesting a returned list.
- **Line 65:** Update `checks`: add `len(profile.get('cors', {}).get('cases', [])) if profile.get('cors', {}).get('enabled', True) else 0`. For a Counter/subscript this changes the stored count, including shared dictionaries passed by the caller.
- **Line 67:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 68:** Evaluate `crawl(url, profile, sessions, state)` and assign/unpack the result to `inventory`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 69:** Call `errors.extend`. Add each element of the supplied iterable to the result list. This keeps finding dictionaries as individual elements rather than nesting a returned list.
- **Line 70:** Update `checks`: add `len(inventory['endpoints'])`. For a Counter/subscript this changes the stored count, including shared dictionaries passed by the caller.
- **Line 72:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 73:** Evaluate `check_authentication(url, profile, sessions, state)` and assign/unpack the result to `(new, failures)`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 74:** Call `findings.extend`. Add each element of the supplied iterable to the result list. This keeps finding dictionaries as individual elements rather than nesting a returned list.
- **Line 75:** Call `errors.extend`. Add each element of the supplied iterable to the result list. This keeps finding dictionaries as individual elements rather than nesting a returned list.
- **Line 76:** Update `checks`: add `len(profile.get('authentication', []))`. For a Counter/subscript this changes the stored count, including shared dictionaries passed by the caller.
- **Line 78:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 79:** Evaluate `check_authorization(url, profile, sessions, state)` and assign/unpack the result to `(new, failures)`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 80:** Call `findings.extend`. Add each element of the supplied iterable to the result list. This keeps finding dictionaries as individual elements rather than nesting a returned list.
- **Line 81:** Call `errors.extend`. Add each element of the supplied iterable to the result list. This keeps finding dictionaries as individual elements rather than nesting a returned list.
- **Line 82:** Update `checks`: add `len(profile.get('authorization', []))`. For a Counter/subscript this changes the stored count, including shared dictionaries passed by the caller.
- **Line 84:** Call `close_sessions`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 86 (block through 87):** Iterate `enumerate(findings, start=1)` and bind/unpack each item into `(number, item)`. The body repeats per item; continue skips an iteration, break stops this loop, and return would exit the function.
- **Line 87:** Evaluate `'WS-' + str(number).zfill(3)` and assign/unpack the result to `item['id']`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 89–112:** Create the dictionary assigned to `report`. Each key maps to the corresponding expression's value; mutable fields/objects are not automatically deep-copied. Field meanings are in the project deep dive.
- **Line 113:** Evaluate `save_reports(report, report_format, output_folder)` and assign/unpack the result to `paths`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 114:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 115:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 116:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 117:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 118:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 119 (block through 120):** Iterate `findings` and bind/unpack each item into `item`. The body repeats per item; continue skips an iteration, break stops this loop, and return would exit the function.
- **Line 120:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 121 (block through 122):** Iterate `paths` and bind/unpack each item into `path`. The body repeats per item; continue skips an iteration, break stops this loop, and return would exit the function.
- **Line 122:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 123:** Exit this function and return `report`. No later statement in this function executes on this path; callers may still continue their own processing.
- **Line 126 (block through 143):** Define `main` with parameters ``. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 127:** Evaluate `argparse.ArgumentParser(description='WebSentry: authorized web security assessment tool')` and assign/unpack the result to `parser`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 128:** Evaluate `parser.add_subparsers(dest='command', required=True)` and assign/unpack the result to `commands`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 129:** Evaluate `commands.add_parser('scan', help='run an approved assessment')` and assign/unpack the result to `scan`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 130:** Call `scan.add_argument`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 131:** Call `scan.add_argument`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 132:** Call `scan.add_argument`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 133:** Call `scan.add_argument`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 134:** Evaluate `parser.parse_args()` and assign/unpack the result to `args`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 136 (block through 143):** Execute the protected block. Listed except clauses handle matching failures; other exceptions propagate. Any finally block runs as execution leaves this try, but does not cover operations before the try begins.
- **Line 137 (block through 139):** Evaluate `args.command == 'scan'` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 138:** Evaluate `load_profile(args.profile)` and assign/unpack the result to `profile`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 139:** Call `run_scan`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 140:** Exit this function and return `0`. No later statement in this function executes on this path; callers may still continue their own processing.
- **Line 142:** Call `print`. Write formatted terminal output. This changes presentation, not packet fields, request policy or detection confidence.
- **Line 143:** Exit this function and return `1`. No later statement in this function executes on this path; callers may still continue their own processing.
- **Line 146 (block through 147):** Evaluate `__name__ == '__main__'` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 147:** Raise `SystemExit(main())`, interrupting normal control flow until a matching handler catches it. This path is not equivalent to an empty clean result.

## reporting/__init__.py

[Open pinned source](https://github.com/vineet-singh-saini/websentry-v1/blob/11c887cbb39e4dd6c791a059efaa6252c21ddd30/reporting/__init__.py).

### Source with original line numbers

```python
0001  """Report generators."""
```

### Execution notes by statement

- **Line 1:** String documentation/literal expression. A leading function/module/class string can be a docstring; text alone does not execute a scan or establish a security guarantee.

## reporting/generator.py

[Open pinned source](https://github.com/vineet-singh-saini/websentry-v1/blob/11c887cbb39e4dd6c791a059efaa6252c21ddd30/reporting/generator.py).

### Exact function and method signatures

- [save_reports](https://github.com/vineet-singh-saini/websentry-v1/blob/11c887cbb39e4dd6c791a059efaa6252c21ddd30/reporting/generator.py#L8): `save_reports(report, format_name, folder)`.

### Import bindings

- Line 3: `json` is bound from `json`.
- Line 4: `Path` is bound from `pathlib.Path`.
- Line 5: `Environment` is bound from `jinja2.Environment`.
- Line 5: `FileSystemLoader` is bound from `jinja2.FileSystemLoader`.
- Line 5: `select_autoescape` is bound from `jinja2.select_autoescape`.

### Source with original line numbers

```python
0001  """Save a redacted JSON report and/or self-contained Jinja2 HTML report."""
0002
0003  import json
0004  from pathlib import Path
0005  from jinja2 import Environment, FileSystemLoader, select_autoescape
0006
0007
0008  def save_reports(report, format_name, folder):
0009      destination = Path(folder)
0010      destination.mkdir(parents=True, exist_ok=True)
0011      created = []
0012      if format_name in ("json", "both"):
0013          path = destination / "websentry-results.json"
0014          path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
0015          created.append(path)
0016      if format_name in ("html", "both"):
0017          template_folder = Path(__file__).parent / "templates"
0018          environment = Environment(
0019              loader=FileSystemLoader(str(template_folder)),
0020              autoescape=select_autoescape(["html", "xml"])
0021          )
0022          template = environment.get_template("report.html")
0023          path = destination / "websentry-report.html"
0024          path.write_text(template.render(report=report), encoding="utf-8")
0025          created.append(path)
0026      return created
```

### Execution notes by statement

- **Line 1:** String documentation/literal expression. A leading function/module/class string can be a docstring; text alone does not execute a scan or establish a security guarantee.
- **Line 3:** Import the named module(s) and bind them in this module's namespace. Importing can execute a module's top-level code; it does not execute every function body.
- **Line 4:** Import selected names from `pathlib`. The library reference explains their purpose; this statement makes those names available to later code.
- **Line 5:** Import selected names from `jinja2`. The library reference explains their purpose; this statement makes those names available to later code.
- **Line 8 (block through 26):** Define `save_reports` with parameters `report, format_name, folder`. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 9:** Evaluate `Path(folder)` and assign/unpack the result to `destination`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 10:** Call `destination.mkdir`. Create the selected directory, including parents/allowing existing directory if those options are set.
- **Line 11:** Create a list and bind/unpack it into `created`. Lists retain ordered references and can be changed later with append/extend.
- **Line 12 (block through 15):** Evaluate `format_name in ('json', 'both')` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 13:** Evaluate `destination / 'websentry-results.json'` and assign/unpack the result to `path`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 14:** Call `path.write_text`. Write text to the named local file using the declared encoding. Existing fixed filenames can be replaced, so output paths and format order matter.
- **Line 15:** Call `created.append`. Append one object/reference to the list/deque. It does not flatten an input list or deep-copy the object.
- **Line 16 (block through 25):** Evaluate `format_name in ('html', 'both')` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 17:** Evaluate `Path(__file__).parent / 'templates'` and assign/unpack the result to `template_folder`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 18–21:** Evaluate `Environment(loader=FileSystemLoader(str(template_folder)), autoescape=select_autoescape(['html', 'xml']))` and assign/unpack the result to `environment`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 22:** Evaluate `environment.get_template('report.html')` and assign/unpack the result to `template`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 23:** Evaluate `destination / 'websentry-report.html'` and assign/unpack the result to `path`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 24:** Call `path.write_text`. Write text to the named local file using the declared encoding. Existing fixed filenames can be replaced, so output paths and format order matter.
- **Line 25:** Call `created.append`. Append one object/reference to the list/deque. It does not flatten an input list or deep-copy the object.
- **Line 26:** Exit this function and return `created`. No later statement in this function executes on this path; callers may still continue their own processing.

## tests/test_checks.py

[Open pinned source](https://github.com/vineet-singh-saini/websentry-v1/blob/11c887cbb39e4dd6c791a059efaa6252c21ddd30/tests/test_checks.py).

### Exact function and method signatures

- [DummyRaw.Headers.__init__](https://github.com/vineet-singh-saini/websentry-v1/blob/11c887cbb39e4dd6c791a059efaa6252c21ddd30/tests/test_checks.py#L9): `__init__(self, lines)`.
- [DummyRaw.Headers.getlist](https://github.com/vineet-singh-saini/websentry-v1/blob/11c887cbb39e4dd6c791a059efaa6252c21ddd30/tests/test_checks.py#L11): `getlist(self, name)`.
- [DummyRaw.__init__](https://github.com/vineet-singh-saini/websentry-v1/blob/11c887cbb39e4dd6c791a059efaa6252c21ddd30/tests/test_checks.py#L13): `__init__(self, lines)`.
- [make_response](https://github.com/vineet-singh-saini/websentry-v1/blob/11c887cbb39e4dd6c791a059efaa6252c21ddd30/tests/test_checks.py#L17): `make_response(headers=None, url='http://127.0.0.1:8765/')`.
- [test_missing_header_finding](https://github.com/vineet-singh-saini/websentry-v1/blob/11c887cbb39e4dd6c791a059efaa6252c21ddd30/tests/test_checks.py#L26): `test_missing_header_finding()`.
- [test_good_security_headers_no_findings](https://github.com/vineet-singh-saini/websentry-v1/blob/11c887cbb39e4dd6c791a059efaa6252c21ddd30/tests/test_checks.py#L31): `test_good_security_headers_no_findings()`.
- [test_hsts_relevant_only_for_https](https://github.com/vineet-singh-saini/websentry-v1/blob/11c887cbb39e4dd6c791a059efaa6252c21ddd30/tests/test_checks.py#L41): `test_hsts_relevant_only_for_https()`.
- [test_missing_session_cookie_flags](https://github.com/vineet-singh-saini/websentry-v1/blob/11c887cbb39e4dd6c791a059efaa6252c21ddd30/tests/test_checks.py#L46): `test_missing_session_cookie_flags()`.
- [test_good_cookie_flags](https://github.com/vineet-singh-saini/websentry-v1/blob/11c887cbb39e4dd6c791a059efaa6252c21ddd30/tests/test_checks.py#L54): `test_good_cookie_flags()`.
- [test_invalid_json_is_not_access_evidence](https://github.com/vineet-singh-saini/websentry-v1/blob/11c887cbb39e4dd6c791a059efaa6252c21ddd30/tests/test_checks.py#L60): `test_invalid_json_is_not_access_evidence()`.

### Import bindings

- Line 1: `Response` is bound from `requests.Response`.
- Line 2: `check_headers` is bound from `checks.headers.check_headers`.
- Line 3: `check_cookies` is bound from `checks.cookies.check_cookies`.
- Line 4: `read_json_dict` is bound from `checks.authorization.read_json_dict`.

### Source with original line numbers

```python
0001  from requests import Response
0002  from checks.headers import check_headers
0003  from checks.cookies import check_cookies
0004  from checks.authorization import read_json_dict
0005
0006
0007  class DummyRaw:
0008      class Headers:
0009          def __init__(self, lines):
0010              self.lines = lines
0011          def getlist(self, name):
0012              return self.lines if name.lower() == "set-cookie" else []
0013      def __init__(self, lines):
0014          self.headers = self.Headers(lines)
0015
0016
0017  def make_response(headers=None, url="http://127.0.0.1:8765/"):
0018      response = Response()
0019      response.status_code = 200
0020      response.url = url
0021      response.headers = headers or {}
0022      response._content = b'{}'
0023      return response
0024
0025
0026  def test_missing_header_finding():
0027      issues = check_headers(make_response({"Content-Type": "text/html"}))
0028      assert any(item["title"].startswith("X-Content-Type") for item in issues)
0029
0030
0031  def test_good_security_headers_no_findings():
0032      response = make_response({
0033          "Content-Type": "text/html",
0034          "X-Content-Type-Options": "nosniff",
0035          "Content-Security-Policy": "default-src 'self'",
0036          "Referrer-Policy": "no-referrer",
0037      })
0038      assert check_headers(response) == []
0039
0040
0041  def test_hsts_relevant_only_for_https():
0042      assert not any("HSTS" in x["title"] for x in check_headers(make_response()))
0043      assert any("HSTS" in x["title"] for x in check_headers(make_response(url="https://example.invalid/")))
0044
0045
0046  def test_missing_session_cookie_flags():
0047      response = make_response()
0048      response.raw = DummyRaw(["sessionid=fictional; Path=/"])
0049      findings = check_cookies(response)
0050      assert len(findings) == 2
0051      assert all("fictional" not in str(x) for x in findings)
0052
0053
0054  def test_good_cookie_flags():
0055      response = make_response(url="https://example.invalid/")
0056      response.raw = DummyRaw(["sessionid=fictional; Secure; HttpOnly; SameSite=Lax"])
0057      assert check_cookies(response) == []
0058
0059
0060  def test_invalid_json_is_not_access_evidence():
0061      response = make_response()
0062      response._content = b'not-json'
0063      assert read_json_dict(response) is None
```

### Execution notes by statement

- **Line 1:** Import selected names from `requests`. The library reference explains their purpose; this statement makes those names available to later code.
- **Line 2:** Import selected names from `checks.headers`. The library reference explains their purpose; this statement makes those names available to later code.
- **Line 3:** Import selected names from `checks.cookies`. The library reference explains their purpose; this statement makes those names available to later code.
- **Line 4:** Import selected names from `checks.authorization`. The library reference explains their purpose; this statement makes those names available to later code.
- **Line 7 (block through 14):** Define class `DummyRaw` and execute its class body to establish attributes/methods. Instance methods use `self`; base-class behavior is reused where inherited.
- **Line 8 (block through 12):** Define class `Headers` and execute its class body to establish attributes/methods. Instance methods use `self`; base-class behavior is reused where inherited.
- **Line 9 (block through 10):** Define `__init__` with parameters `self, lines`. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 10:** Evaluate `lines` and assign/unpack the result to `self.lines`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 11 (block through 12):** Define `getlist` with parameters `self, name`. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 12:** Exit this function and return `self.lines if name.lower() == 'set-cookie' else []`. No later statement in this function executes on this path; callers may still continue their own processing.
- **Line 13 (block through 14):** Define `__init__` with parameters `self, lines`. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 14:** Evaluate `self.Headers(lines)` and assign/unpack the result to `self.headers`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 17 (block through 23):** Define `make_response` with parameters `headers=None, url='http://127.0.0.1:8765/'`. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 18:** Evaluate `Response()` and assign/unpack the result to `response`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 19:** Evaluate `200` and assign/unpack the result to `response.status_code`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 20:** Evaluate `url` and assign/unpack the result to `response.url`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 21:** Evaluate `headers or {}` and assign/unpack the result to `response.headers`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 22:** Evaluate `b'{}'` and assign/unpack the result to `response._content`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 23:** Exit this function and return `response`. No later statement in this function executes on this path; callers may still continue their own processing.
- **Line 26 (block through 28):** Define `test_missing_header_finding` with parameters ``. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 27:** Evaluate `check_headers(make_response({'Content-Type': 'text/html'}))` and assign/unpack the result to `issues`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 28:** Require `any((item['title'].startswith('X-Content-Type') for item in issues))` during the test/fixture assertion. Failure raises AssertionError. This is an executable expectation, not proof that every other input behaves correctly.
- **Line 31 (block through 38):** Define `test_good_security_headers_no_findings` with parameters ``. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 32–37:** Evaluate `make_response({'Content-Type': 'text/html', 'X-Content-Type-Options': 'nosniff', 'Content-Security-Policy': "default-src 'self'", 'Referrer-Policy': 'no-referrer'})` and assign/unpack the result to `response`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 38:** Require `check_headers(response) == []` during the test/fixture assertion. Failure raises AssertionError. This is an executable expectation, not proof that every other input behaves correctly.
- **Line 41 (block through 43):** Define `test_hsts_relevant_only_for_https` with parameters ``. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 42:** Require `not any(('HSTS' in x['title'] for x in check_headers(make_response())))` during the test/fixture assertion. Failure raises AssertionError. This is an executable expectation, not proof that every other input behaves correctly.
- **Line 43:** Require `any(('HSTS' in x['title'] for x in check_headers(make_response(url='https://example.invalid/'))))` during the test/fixture assertion. Failure raises AssertionError. This is an executable expectation, not proof that every other input behaves correctly.
- **Line 46 (block through 51):** Define `test_missing_session_cookie_flags` with parameters ``. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 47:** Evaluate `make_response()` and assign/unpack the result to `response`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 48:** Evaluate `DummyRaw(['sessionid=fictional; Path=/'])` and assign/unpack the result to `response.raw`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 49:** Evaluate `check_cookies(response)` and assign/unpack the result to `findings`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 50:** Require `len(findings) == 2` during the test/fixture assertion. Failure raises AssertionError. This is an executable expectation, not proof that every other input behaves correctly.
- **Line 51:** Require `all(('fictional' not in str(x) for x in findings))` during the test/fixture assertion. Failure raises AssertionError. This is an executable expectation, not proof that every other input behaves correctly.
- **Line 54 (block through 57):** Define `test_good_cookie_flags` with parameters ``. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 55:** Evaluate `make_response(url='https://example.invalid/')` and assign/unpack the result to `response`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 56:** Evaluate `DummyRaw(['sessionid=fictional; Secure; HttpOnly; SameSite=Lax'])` and assign/unpack the result to `response.raw`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 57:** Require `check_cookies(response) == []` during the test/fixture assertion. Failure raises AssertionError. This is an executable expectation, not proof that every other input behaves correctly.
- **Line 60 (block through 63):** Define `test_invalid_json_is_not_access_evidence` with parameters ``. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 61:** Evaluate `make_response()` and assign/unpack the result to `response`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 62:** Evaluate `b'not-json'` and assign/unpack the result to `response._content`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 63:** Require `read_json_dict(response) is None` during the test/fixture assertion. Failure raises AssertionError. This is an executable expectation, not proof that every other input behaves correctly.

## tests/test_client_and_evidence.py

[Open pinned source](https://github.com/vineet-singh-saini/websentry-v1/blob/11c887cbb39e4dd6c791a059efaa6252c21ddd30/tests/test_client_and_evidence.py).

### Exact function and method signatures

- [response](https://github.com/vineet-singh-saini/websentry-v1/blob/11c887cbb39e4dd6c791a059efaa6252c21ddd30/tests/test_client_and_evidence.py#L13): `response(data=None, status=200, headers=None)`.
- [test_disallowed_method_and_request_cap_do_not_send](https://github.com/vineet-singh-saini/websentry-v1/blob/11c887cbb39e4dd6c791a059efaa6252c21ddd30/tests/test_client_and_evidence.py#L22): `test_disallowed_method_and_request_cap_do_not_send()`.
- [test_client_disables_redirects_and_sets_timeout](https://github.com/vineet-singh-saini/websentry-v1/blob/11c887cbb39e4dd6c791a059efaa6252c21ddd30/tests/test_client_and_evidence.py#L30): `test_client_disables_redirects_and_sets_timeout()`.
- [test_client_disables_redirects_and_sets_timeout.Session.request](https://github.com/vineet-singh-saini/websentry-v1/blob/11c887cbb39e4dd6c791a059efaa6252c21ddd30/tests/test_client_and_evidence.py#L32): `request(self, method, url, **kwargs)`.
- [test_cors_distinguishes_wildcard_from_credentialed_reflection](https://github.com/vineet-singh-saini/websentry-v1/blob/11c887cbb39e4dd6c791a059efaa6252c21ddd30/tests/test_client_and_evidence.py#L43): `test_cors_distinguishes_wildcard_from_credentialed_reflection(monkeypatch, allowed, count)`.
- [test_authorization_requires_working_positive_control](https://github.com/vineet-singh-saini/websentry-v1/blob/11c887cbb39e4dd6c791a059efaa6252c21ddd30/tests/test_client_and_evidence.py#L52): `test_authorization_requires_working_positive_control(monkeypatch)`.
- [test_html_report_escapes_untrusted_text](https://github.com/vineet-singh-saini/websentry-v1/blob/11c887cbb39e4dd6c791a059efaa6252c21ddd30/tests/test_client_and_evidence.py#L61): `test_html_report_escapes_untrusted_text(tmp_path)`.

### Import bindings

- Line 3: `json` is bound from `json`.
- Line 4: `Response` is bound from `requests.Response`.
- Line 5: `pytest` is bound from `pytest`.
- Line 7: `fetch` is bound from `core.client.fetch`.
- Line 8: `check_cors` is bound from `checks.cors.check_cors`.
- Line 9: `check_authorization` is bound from `checks.authorization.check_authorization`.
- Line 10: `save_reports` is bound from `reporting.generator.save_reports`.

### Source with original line numbers

```python
0001  """Check request safeguards and the conditions used to claim findings."""
0002
0003  import json
0004  from requests import Response
0005  import pytest
0006
0007  from core.client import fetch
0008  from checks.cors import check_cors
0009  from checks.authorization import check_authorization
0010  from reporting.generator import save_reports
0011
0012
0013  def response(data=None, status=200, headers=None):
0014      result = Response()
0015      result.url = "http://127.0.0.1/api/test?secret=hidden"
0016      result.status_code = status
0017      result.headers.update(headers or {})
0018      result._content = json.dumps(data or {}).encode()
0019      return result
0020
0021
0022  def test_disallowed_method_and_request_cap_do_not_send():
0023      with pytest.raises(ValueError, match="Only GET"):
0024          fetch("http://127.0.0.1", "/", {}, {"anonymous": object()}, {"requests": 0}, method="POST")
0025      with pytest.raises(ValueError, match="Maximum request"):
0026          fetch("http://127.0.0.1", "/", {"scope": {"max_requests": 1}},
0027                {"anonymous": object()}, {"requests": 1})
0028
0029
0030  def test_client_disables_redirects_and_sets_timeout():
0031      class Session:
0032          def request(self, method, url, **kwargs):
0033              assert kwargs["allow_redirects"] is False
0034              assert kwargs["timeout"] == (3, 7)
0035              return response()
0036
0037      state = {"requests": 0}
0038      fetch("http://127.0.0.1", "/", {}, {"anonymous": Session()}, state)
0039      assert state["requests"] == 1
0040
0041
0042  @pytest.mark.parametrize("allowed,count", [("*", 0), ("https://websentry-test.invalid", 1)])
0043  def test_cors_distinguishes_wildcard_from_credentialed_reflection(monkeypatch, allowed, count):
0044      monkeypatch.setattr("checks.cors.fetch", lambda *args, **kwargs: response(headers={
0045          "Access-Control-Allow-Origin": allowed, "Access-Control-Allow-Credentials": "true",
0046      }))
0047      findings, errors = check_cors("http://127.0.0.1", {"cors": {"cases": [{"path": "/"}]}}, {}, {})
0048      assert len(findings) == count
0049      assert errors == []
0050
0051
0052  def test_authorization_requires_working_positive_control(monkeypatch):
0053      monkeypatch.setattr("checks.authorization.fetch", lambda *args, **kwargs: response({"owner": "wrong"}))
0054      case = {"path": "/", "allowed_identity": "alice", "denied_identity": "bob",
0055              "protected_field": "owner", "expected_value": "alice"}
0056      findings, errors = check_authorization("http://127.0.0.1", {"authorization": [case]}, {}, {})
0057      assert findings == []
0058      assert len(errors) == 1
0059
0060
0061  def test_html_report_escapes_untrusted_text(tmp_path):
0062      payload = "<script>alert('example')</script>"
0063      report = {"target": payload, "created_at": "test", "scope": {}, "methodology": "test",
0064                "statistics": {"requests_sent": 0, "endpoints_found": 0, "findings": 0,
0065                               "errors_or_inconclusive": 0},
0066                "findings": [], "inventory": {"endpoints": [], "forms": []},
0067                "errors": [], "limitations": []}
0068      save_reports(report, "html", tmp_path)
0069      content = (tmp_path / "websentry-report.html").read_text(encoding="utf-8")
0070      assert payload not in content
0071      assert "&lt;script&gt;" in content
```

### Execution notes by statement

- **Line 1:** String documentation/literal expression. A leading function/module/class string can be a docstring; text alone does not execute a scan or establish a security guarantee.
- **Line 3:** Import the named module(s) and bind them in this module's namespace. Importing can execute a module's top-level code; it does not execute every function body.
- **Line 4:** Import selected names from `requests`. The library reference explains their purpose; this statement makes those names available to later code.
- **Line 5:** Import the named module(s) and bind them in this module's namespace. Importing can execute a module's top-level code; it does not execute every function body.
- **Line 7:** Import selected names from `core.client`. The library reference explains their purpose; this statement makes those names available to later code.
- **Line 8:** Import selected names from `checks.cors`. The library reference explains their purpose; this statement makes those names available to later code.
- **Line 9:** Import selected names from `checks.authorization`. The library reference explains their purpose; this statement makes those names available to later code.
- **Line 10:** Import selected names from `reporting.generator`. The library reference explains their purpose; this statement makes those names available to later code.
- **Line 13 (block through 19):** Define `response` with parameters `data=None, status=200, headers=None`. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 14:** Evaluate `Response()` and assign/unpack the result to `result`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 15:** Evaluate `'http://127.0.0.1/api/test?secret=hidden'` and assign/unpack the result to `result.url`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 16:** Evaluate `status` and assign/unpack the result to `result.status_code`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 17:** Call `result.headers.update`. Update the receiver with the supplied data: a digest incorporates bytes, while a mapping incorporates key/value entries. The receiver's type determines the operation.
- **Line 18:** Evaluate `json.dumps(data or {}).encode()` and assign/unpack the result to `result._content`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 19:** Exit this function and return `result`. No later statement in this function executes on this path; callers may still continue their own processing.
- **Line 22 (block through 27):** Define `test_disallowed_method_and_request_cap_do_not_send` with parameters ``. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 23 (block through 24):** Enter context manager(s): `pytest.raises(ValueError, match='Only GET')`. The context exit runs on leaving the block, allowing files/readers/sockets to release resources.
- **Line 24:** Call `fetch`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 25 (block through 27):** Enter context manager(s): `pytest.raises(ValueError, match='Maximum request')`. The context exit runs on leaving the block, allowing files/readers/sockets to release resources.
- **Line 26–27:** Call `fetch`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 30 (block through 39):** Define `test_client_disables_redirects_and_sets_timeout` with parameters ``. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 31 (block through 35):** Define class `Session` and execute its class body to establish attributes/methods. Instance methods use `self`; base-class behavior is reused where inherited.
- **Line 32 (block through 35):** Define `request` with parameters `self, method, url, **kwargs`. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 33:** Require `kwargs['allow_redirects'] is False` during the test/fixture assertion. Failure raises AssertionError. This is an executable expectation, not proof that every other input behaves correctly.
- **Line 34:** Require `kwargs['timeout'] == (3, 7)` during the test/fixture assertion. Failure raises AssertionError. This is an executable expectation, not proof that every other input behaves correctly.
- **Line 35:** Exit this function and return `response()`. No later statement in this function executes on this path; callers may still continue their own processing.
- **Line 37:** Create the dictionary assigned to `state`. Each key maps to the corresponding expression's value; mutable fields/objects are not automatically deep-copied. Field meanings are in the project deep dive.
- **Line 38:** Call `fetch`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 39:** Require `state['requests'] == 1` during the test/fixture assertion. Failure raises AssertionError. This is an executable expectation, not proof that every other input behaves correctly.
- **Line 43 (block through 49):** Define `test_cors_distinguishes_wildcard_from_credentialed_reflection` with parameters `monkeypatch, allowed, count`. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 44–46:** Call `monkeypatch.setattr`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 47:** Evaluate `check_cors('http://127.0.0.1', {'cors': {'cases': [{'path': '/'}]}}, {}, {})` and assign/unpack the result to `(findings, errors)`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 48:** Require `len(findings) == count` during the test/fixture assertion. Failure raises AssertionError. This is an executable expectation, not proof that every other input behaves correctly.
- **Line 49:** Require `errors == []` during the test/fixture assertion. Failure raises AssertionError. This is an executable expectation, not proof that every other input behaves correctly.
- **Line 52 (block through 58):** Define `test_authorization_requires_working_positive_control` with parameters `monkeypatch`. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 53:** Call `monkeypatch.setattr`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 54–55:** Create the dictionary assigned to `case`. Each key maps to the corresponding expression's value; mutable fields/objects are not automatically deep-copied. Field meanings are in the project deep dive.
- **Line 56:** Evaluate `check_authorization('http://127.0.0.1', {'authorization': [case]}, {}, {})` and assign/unpack the result to `(findings, errors)`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 57:** Require `findings == []` during the test/fixture assertion. Failure raises AssertionError. This is an executable expectation, not proof that every other input behaves correctly.
- **Line 58:** Require `len(errors) == 1` during the test/fixture assertion. Failure raises AssertionError. This is an executable expectation, not proof that every other input behaves correctly.
- **Line 61 (block through 71):** Define `test_html_report_escapes_untrusted_text` with parameters `tmp_path`. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 62:** Evaluate `"<script>alert('example')</script>"` and assign/unpack the result to `payload`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 63–67:** Create the dictionary assigned to `report`. Each key maps to the corresponding expression's value; mutable fields/objects are not automatically deep-copied. Field meanings are in the project deep dive.
- **Line 68:** Call `save_reports`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 69:** Evaluate `(tmp_path / 'websentry-report.html').read_text(encoding='utf-8')` and assign/unpack the result to `content`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 70:** Require `payload not in content` during the test/fixture assertion. Failure raises AssertionError. This is an executable expectation, not proof that every other input behaves correctly.
- **Line 71:** Require `'&lt;script&gt;' in content` during the test/fixture assertion. Failure raises AssertionError. This is an executable expectation, not proof that every other input behaves correctly.

## tests/test_integration.py

[Open pinned source](https://github.com/vineet-singh-saini/websentry-v1/blob/11c887cbb39e4dd6c791a059efaa6252c21ddd30/tests/test_integration.py).

### Exact function and method signatures

- [free_port](https://github.com/vineet-singh-saini/websentry-v1/blob/11c887cbb39e4dd6c791a059efaa6252c21ddd30/tests/test_integration.py#L17): `free_port()`.
- [wait_for_server](https://github.com/vineet-singh-saini/websentry-v1/blob/11c887cbb39e4dd6c791a059efaa6252c21ddd30/tests/test_integration.py#L23): `wait_for_server(port)`.
- [test_live_lab_authorization](https://github.com/vineet-singh-saini/websentry-v1/blob/11c887cbb39e4dd6c791a059efaa6252c21ddd30/tests/test_integration.py#L34): `test_live_lab_authorization(secure, tmp_path)`.

### Import bindings

- Line 3: `copy` is bound from `copy`.
- Line 4: `socket` is bound from `socket`.
- Line 5: `subprocess` is bound from `subprocess`.
- Line 6: `sys` is bound from `sys`.
- Line 7: `time` is bound from `time`.
- Line 8: `Path` is bound from `pathlib.Path`.
- Line 10: `pytest` is bound from `pytest`.
- Line 11: `load_profile` is bound from `main.load_profile`.
- Line 11: `run_scan` is bound from `main.run_scan`.

### Source with original line numbers

```python
0001  """Start the REAL practice server and verify both vulnerable and secured results."""
0002
0003  import copy
0004  import socket
0005  import subprocess
0006  import sys
0007  import time
0008  from pathlib import Path
0009
0010  import pytest
0011  from main import load_profile, run_scan
0012
0013  ROOT = Path(__file__).resolve().parents[1]
0014  PROFILE = ROOT / "profiles" / "demo.example.yml"
0015
0016
0017  def free_port():
0018      with socket.socket() as sock:
0019          sock.bind(("127.0.0.1", 0))
0020          return sock.getsockname()[1]
0021
0022
0023  def wait_for_server(port):
0024      for _ in range(100):
0025          try:
0026              with socket.create_connection(("127.0.0.1", port), timeout=0.1):
0027                  return
0028          except OSError:
0029              time.sleep(0.05)
0030      raise RuntimeError("Demo server did not start")
0031
0032
0033  @pytest.mark.parametrize("secure", [False, True])
0034  def test_live_lab_authorization(secure, tmp_path):
0035      port = free_port()
0036      command = [sys.executable, str(ROOT / "lab" / "demo_app.py"), "--port", str(port)]
0037      if secure:
0038          command.append("--secure")
0039      process = subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
0040      try:
0041          wait_for_server(port)
0042          profile = copy.deepcopy(load_profile(str(PROFILE)))
0043          report = run_scan("http://127.0.0.1:" + str(port), profile, "both", str(tmp_path))
0044          auth = [f for f in report["findings"] if f["category"] == "Authorization"]
0045          cors = [f for f in report["findings"] if f["category"] == "CORS"]
0046          if secure:
0047              assert auth == []
0048              assert cors == []
0049          else:
0050              assert len(auth) == 2
0051              assert len(cors) == 1
0052          assert report["statistics"]["errors_or_inconclusive"] == 0
0053          assert (tmp_path / "websentry-report.html").exists()
0054          assert (tmp_path / "websentry-results.json").exists()
0055          contents = (tmp_path / "websentry-results.json").read_text(encoding="utf-8")
0056          assert "alice-demo-token" not in contents
0057          assert "bob-demo-token" not in contents
0058          assert "alice@example.invalid" not in contents
0059      finally:
0060          process.terminate()
0061          process.wait(timeout=5)
```

### Execution notes by statement

- **Line 1:** String documentation/literal expression. A leading function/module/class string can be a docstring; text alone does not execute a scan or establish a security guarantee.
- **Line 3:** Import the named module(s) and bind them in this module's namespace. Importing can execute a module's top-level code; it does not execute every function body.
- **Line 4:** Import the named module(s) and bind them in this module's namespace. Importing can execute a module's top-level code; it does not execute every function body.
- **Line 5:** Import the named module(s) and bind them in this module's namespace. Importing can execute a module's top-level code; it does not execute every function body.
- **Line 6:** Import the named module(s) and bind them in this module's namespace. Importing can execute a module's top-level code; it does not execute every function body.
- **Line 7:** Import the named module(s) and bind them in this module's namespace. Importing can execute a module's top-level code; it does not execute every function body.
- **Line 8:** Import selected names from `pathlib`. The library reference explains their purpose; this statement makes those names available to later code.
- **Line 10:** Import the named module(s) and bind them in this module's namespace. Importing can execute a module's top-level code; it does not execute every function body.
- **Line 11:** Import selected names from `main`. The library reference explains their purpose; this statement makes those names available to later code.
- **Line 13:** Evaluate `Path(__file__).resolve().parents[1]` and assign/unpack the result to `ROOT`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 14:** Evaluate `ROOT / 'profiles' / 'demo.example.yml'` and assign/unpack the result to `PROFILE`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 17 (block through 20):** Define `free_port` with parameters ``. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 18 (block through 20):** Enter context manager(s): `socket.socket()`. The context exit runs on leaving the block, allowing files/readers/sockets to release resources.
- **Line 19:** Call `sock.bind`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 20:** Exit this function and return `sock.getsockname()[1]`. No later statement in this function executes on this path; callers may still continue their own processing.
- **Line 23 (block through 30):** Define `wait_for_server` with parameters `port`. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 24 (block through 29):** Iterate `range(100)` and bind/unpack each item into `_`. The body repeats per item; continue skips an iteration, break stops this loop, and return would exit the function.
- **Line 25 (block through 29):** Execute the protected block. Listed except clauses handle matching failures; other exceptions propagate. Any finally block runs as execution leaves this try, but does not cover operations before the try begins.
- **Line 26 (block through 27):** Enter context manager(s): `socket.create_connection(('127.0.0.1', port), timeout=0.1)`. The context exit runs on leaving the block, allowing files/readers/sockets to release resources.
- **Line 27:** Exit this function and return `None`. No later statement in this function executes on this path; callers may still continue their own processing.
- **Line 29:** Call `time.sleep`. Pause this process for spacing/readiness waiting. It is not a global concurrent rate limiter or an event timestamp assignment.
- **Line 30:** Raise `RuntimeError('Demo server did not start')`, interrupting normal control flow until a matching handler catches it. This path is not equivalent to an empty clean result.
- **Line 34 (block through 61):** Define `test_live_lab_authorization` with parameters `secure, tmp_path`. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 35:** Evaluate `free_port()` and assign/unpack the result to `port`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 36:** Create a list and bind/unpack it into `command`. Lists retain ordered references and can be changed later with append/extend.
- **Line 37 (block through 38):** Evaluate `secure` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 38:** Call `command.append`. Append one object/reference to the list/deque. It does not flatten an input list or deep-copy the object.
- **Line 39:** Evaluate `subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)` and assign/unpack the result to `process`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 40 (block through 61):** Execute the protected block. Listed except clauses handle matching failures; other exceptions propagate. Any finally block runs as execution leaves this try, but does not cover operations before the try begins.
- **Line 41:** Call `wait_for_server`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 42:** Evaluate `copy.deepcopy(load_profile(str(PROFILE)))` and assign/unpack the result to `profile`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 43:** Evaluate `run_scan('http://127.0.0.1:' + str(port), profile, 'both', str(tmp_path))` and assign/unpack the result to `report`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 44:** Evaluate `[f for f in report['findings'] if f['category'] == 'Authorization']` and assign/unpack the result to `auth`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 45:** Evaluate `[f for f in report['findings'] if f['category'] == 'CORS']` and assign/unpack the result to `cors`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 46 (block through 51):** Evaluate `secure` using Python truthiness/short-circuit rules. If true, execute the indented body; otherwise take its elif/else path if one exists. This statement's order determines which later evidence is inspected.
- **Line 47:** Require `auth == []` during the test/fixture assertion. Failure raises AssertionError. This is an executable expectation, not proof that every other input behaves correctly.
- **Line 48:** Require `cors == []` during the test/fixture assertion. Failure raises AssertionError. This is an executable expectation, not proof that every other input behaves correctly.
- **Line 50:** Require `len(auth) == 2` during the test/fixture assertion. Failure raises AssertionError. This is an executable expectation, not proof that every other input behaves correctly.
- **Line 51:** Require `len(cors) == 1` during the test/fixture assertion. Failure raises AssertionError. This is an executable expectation, not proof that every other input behaves correctly.
- **Line 52:** Require `report['statistics']['errors_or_inconclusive'] == 0` during the test/fixture assertion. Failure raises AssertionError. This is an executable expectation, not proof that every other input behaves correctly.
- **Line 53:** Require `(tmp_path / 'websentry-report.html').exists()` during the test/fixture assertion. Failure raises AssertionError. This is an executable expectation, not proof that every other input behaves correctly.
- **Line 54:** Require `(tmp_path / 'websentry-results.json').exists()` during the test/fixture assertion. Failure raises AssertionError. This is an executable expectation, not proof that every other input behaves correctly.
- **Line 55:** Evaluate `(tmp_path / 'websentry-results.json').read_text(encoding='utf-8')` and assign/unpack the result to `contents`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 56:** Require `'alice-demo-token' not in contents` during the test/fixture assertion. Failure raises AssertionError. This is an executable expectation, not proof that every other input behaves correctly.
- **Line 57:** Require `'bob-demo-token' not in contents` during the test/fixture assertion. Failure raises AssertionError. This is an executable expectation, not proof that every other input behaves correctly.
- **Line 58:** Require `'alice@example.invalid' not in contents` during the test/fixture assertion. Failure raises AssertionError. This is an executable expectation, not proof that every other input behaves correctly.
- **Line 60:** Call `process.terminate`. Ask the test's child process to terminate; the following wait is still needed to collect/confirm shutdown.
- **Line 61:** Call `process.wait`. Wait for the child process within the supplied timeout. Test cleanup belongs in finally so failed assertions do not leave the server running.

## tests/test_regressions.py

[Open pinned source](https://github.com/vineet-singh-saini/websentry-v1/blob/11c887cbb39e4dd6c791a059efaa6252c21ddd30/tests/test_regressions.py).

### Exact function and method signatures

- [test_authorization_requires_actual_boolean_true](https://github.com/vineet-singh-saini/websentry-v1/blob/11c887cbb39e4dd6c791a059efaa6252c21ddd30/tests/test_regressions.py#L12): `test_authorization_requires_actual_boolean_true(acknowledgement, tmp_path)`.
- [test_ambiguous_encoded_paths_are_blocked](https://github.com/vineet-singh-saini/websentry-v1/blob/11c887cbb39e4dd6c791a059efaa6252c21ddd30/tests/test_regressions.py#L23): `test_ambiguous_encoded_paths_are_blocked(path)`.
- [test_origin_does_not_confuse_zero_with_default_port](https://github.com/vineet-singh-saini/websentry-v1/blob/11c887cbb39e4dd6c791a059efaa6252c21ddd30/tests/test_regressions.py#L28): `test_origin_does_not_confuse_zero_with_default_port()`.
- [test_crawler_resolves_links_and_forms_from_current_document](https://github.com/vineet-singh-saini/websentry-v1/blob/11c887cbb39e4dd6c791a059efaa6252c21ddd30/tests/test_regressions.py#L32): `test_crawler_resolves_links_and_forms_from_current_document(monkeypatch)`.
- [test_crawler_resolves_links_and_forms_from_current_document.fake_fetch](https://github.com/vineet-singh-saini/websentry-v1/blob/11c887cbb39e4dd6c791a059efaa6252c21ddd30/tests/test_regressions.py#L35): `fake_fetch(target, path, profile, sessions, state)`.

### Import bindings

- Line 3: `pytest` is bound from `pytest`.
- Line 4: `Response` is bound from `requests.Response`.
- Line 6: `origin` is bound from `core.scope.origin`.
- Line 6: `resolve` is bound from `core.scope.resolve`.
- Line 7: `crawl` is bound from `core.crawler.crawl`.
- Line 8: `run_scan` is bound from `main.run_scan`.

### Source with original line numbers

```python
0001  """Regression checks for authorization acknowledgement, scope and discovery."""
0002
0003  import pytest
0004  from requests import Response
0005
0006  from core.scope import origin, resolve
0007  from core.crawler import crawl
0008  from main import run_scan
0009
0010
0011  @pytest.mark.parametrize("acknowledgement", [False, "false", "true", 1, None])
0012  def test_authorization_requires_actual_boolean_true(acknowledgement, tmp_path):
0013      profile = {"scope": {"allowed_hosts": ["127.0.0.1"]},
0014                 "authorization_acknowledged": acknowledgement}
0015      with pytest.raises(ValueError, match="authorization_acknowledged"):
0016          run_scan("http://127.0.0.1", profile, "json", str(tmp_path))
0017
0018
0019  @pytest.mark.parametrize("path", [
0020      "/api/%2e%2e/admin", "/api/%252e%252e/admin", "/api/x%2f..%2fadmin",
0021      "/api/x%5c..%5cadmin", "/api/%00hidden",
0022  ])
0023  def test_ambiguous_encoded_paths_are_blocked(path):
0024      with pytest.raises(ValueError):
0025          resolve("http://127.0.0.1", path, ["/api"])
0026
0027
0028  def test_origin_does_not_confuse_zero_with_default_port():
0029      assert origin("http://127.0.0.1:0") != origin("http://127.0.0.1")
0030
0031
0032  def test_crawler_resolves_links_and_forms_from_current_document(monkeypatch):
0033      seen = []
0034
0035      def fake_fetch(target, path, profile, sessions, state):
0036          seen.append(path)
0037          response = Response()
0038          response.status_code = 200
0039          response.url = path
0040          response.headers["Content-Type"] = "text/html"
0041          response._content = (
0042              b'<a href="details">Details</a><form action="search"><input name="q"></form>'
0043              if path.endswith("/docs/index.html") else b"<p>Done</p>"
0044          )
0045          return response
0046
0047      monkeypatch.setattr("core.crawler.fetch", fake_fetch)
0048      profile = {"discovery": {"start_paths": ["/docs/index.html"], "max_depth": 1}}
0049      result = crawl("http://127.0.0.1", profile, {}, {"requests": 0})
0050      assert seen == ["http://127.0.0.1/docs/index.html", "http://127.0.0.1/docs/details"]
0051      assert result["forms"][0]["action"] == "http://127.0.0.1/docs/search"
```

### Execution notes by statement

- **Line 1:** String documentation/literal expression. A leading function/module/class string can be a docstring; text alone does not execute a scan or establish a security guarantee.
- **Line 3:** Import the named module(s) and bind them in this module's namespace. Importing can execute a module's top-level code; it does not execute every function body.
- **Line 4:** Import selected names from `requests`. The library reference explains their purpose; this statement makes those names available to later code.
- **Line 6:** Import selected names from `core.scope`. The library reference explains their purpose; this statement makes those names available to later code.
- **Line 7:** Import selected names from `core.crawler`. The library reference explains their purpose; this statement makes those names available to later code.
- **Line 8:** Import selected names from `main`. The library reference explains their purpose; this statement makes those names available to later code.
- **Line 12 (block through 16):** Define `test_authorization_requires_actual_boolean_true` with parameters `acknowledgement, tmp_path`. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 13–14:** Create the dictionary assigned to `profile`. Each key maps to the corresponding expression's value; mutable fields/objects are not automatically deep-copied. Field meanings are in the project deep dive.
- **Line 15 (block through 16):** Enter context manager(s): `pytest.raises(ValueError, match='authorization_acknowledged')`. The context exit runs on leaving the block, allowing files/readers/sockets to release resources.
- **Line 16:** Call `run_scan`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 23 (block through 25):** Define `test_ambiguous_encoded_paths_are_blocked` with parameters `path`. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 24 (block through 25):** Enter context manager(s): `pytest.raises(ValueError)`. The context exit runs on leaving the block, allowing files/readers/sockets to release resources.
- **Line 25:** Call `resolve`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 28 (block through 29):** Define `test_origin_does_not_confuse_zero_with_default_port` with parameters ``. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 29:** Require `origin('http://127.0.0.1:0') != origin('http://127.0.0.1')` during the test/fixture assertion. Failure raises AssertionError. This is an executable expectation, not proof that every other input behaves correctly.
- **Line 32 (block through 51):** Define `test_crawler_resolves_links_and_forms_from_current_document` with parameters `monkeypatch`. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 33:** Create a list and bind/unpack it into `seen`. Lists retain ordered references and can be changed later with append/extend.
- **Line 35 (block through 45):** Define `fake_fetch` with parameters `target, path, profile, sessions, state`. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 36:** Call `seen.append`. Append one object/reference to the list/deque. It does not flatten an input list or deep-copy the object.
- **Line 37:** Evaluate `Response()` and assign/unpack the result to `response`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 38:** Evaluate `200` and assign/unpack the result to `response.status_code`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 39:** Evaluate `path` and assign/unpack the result to `response.url`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 40:** Evaluate `'text/html'` and assign/unpack the result to `response.headers['Content-Type']`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 41–44:** Evaluate `b'<a href="details">Details</a><form action="search"><input name="q"></form>' if path.endswith('/docs/index.html') else b'<p>Done</p>'` and assign/unpack the result to `response._content`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 45:** Exit this function and return `response`. No later statement in this function executes on this path; callers may still continue their own processing.
- **Line 47:** Call `monkeypatch.setattr`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 48:** Create the dictionary assigned to `profile`. Each key maps to the corresponding expression's value; mutable fields/objects are not automatically deep-copied. Field meanings are in the project deep dive.
- **Line 49:** Evaluate `crawl('http://127.0.0.1', profile, {}, {'requests': 0})` and assign/unpack the result to `result`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 50:** Require `seen == ['http://127.0.0.1/docs/index.html', 'http://127.0.0.1/docs/details']` during the test/fixture assertion. Failure raises AssertionError. This is an executable expectation, not proof that every other input behaves correctly.
- **Line 51:** Require `result['forms'][0]['action'] == 'http://127.0.0.1/docs/search'` during the test/fixture assertion. Failure raises AssertionError. This is an executable expectation, not proof that every other input behaves correctly.

## tests/test_scope.py

[Open pinned source](https://github.com/vineet-singh-saini/websentry-v1/blob/11c887cbb39e4dd6c791a059efaa6252c21ddd30/tests/test_scope.py).

### Exact function and method signatures

- [test_exact_origin](https://github.com/vineet-singh-saini/websentry-v1/blob/11c887cbb39e4dd6c791a059efaa6252c21ddd30/tests/test_scope.py#L5): `test_exact_origin()`.
- [test_same_origin](https://github.com/vineet-singh-saini/websentry-v1/blob/11c887cbb39e4dd6c791a059efaa6252c21ddd30/tests/test_scope.py#L9): `test_same_origin()`.
- [test_external_targets_blocked](https://github.com/vineet-singh-saini/websentry-v1/blob/11c887cbb39e4dd6c791a059efaa6252c21ddd30/tests/test_scope.py#L14): `test_external_targets_blocked(path)`.
- [test_approved_path_prefix](https://github.com/vineet-singh-saini/websentry-v1/blob/11c887cbb39e4dd6c791a059efaa6252c21ddd30/tests/test_scope.py#L19): `test_approved_path_prefix()`.
- [test_query_redacted](https://github.com/vineet-singh-saini/websentry-v1/blob/11c887cbb39e4dd6c791a059efaa6252c21ddd30/tests/test_scope.py#L25): `test_query_redacted()`.
- [test_invalid_scheme](https://github.com/vineet-singh-saini/websentry-v1/blob/11c887cbb39e4dd6c791a059efaa6252c21ddd30/tests/test_scope.py#L31): `test_invalid_scheme()`.

### Import bindings

- Line 1: `pytest` is bound from `pytest`.
- Line 2: `origin` is bound from `core.scope.origin`.
- Line 2: `resolve` is bound from `core.scope.resolve`.
- Line 2: `safe_display_url` is bound from `core.scope.safe_display_url`.

### Source with original line numbers

```python
0001  import pytest
0002  from core.scope import origin, resolve, safe_display_url
0003
0004
0005  def test_exact_origin():
0006      assert origin("http://127.0.0.1:8765") == ("http", "127.0.0.1", 8765)
0007
0008
0009  def test_same_origin():
0010      assert resolve("http://127.0.0.1:8765", "/help") == "http://127.0.0.1:8765/help"
0011
0012
0013  @pytest.mark.parametrize("path", ["https://example.org/", "//example.org/", "http://127.0.0.1:9999/"])
0014  def test_external_targets_blocked(path):
0015      with pytest.raises(ValueError):
0016          resolve("http://127.0.0.1:8765", path)
0017
0018
0019  def test_approved_path_prefix():
0020      with pytest.raises(ValueError):
0021          resolve("http://127.0.0.1:8765", "/private/data", ["/api"])
0022      assert resolve("http://127.0.0.1:8765", "/api/profile", ["/api"]).endswith("/api/profile")
0023
0024
0025  def test_query_redacted():
0026      displayed = safe_display_url("http://127.0.0.1/a?token=secret-value")
0027      assert "secret-value" not in displayed
0028      assert "query hidden" in displayed
0029
0030
0031  def test_invalid_scheme():
0032      with pytest.raises(ValueError):
0033          origin("file:///etc/passwd")
```

### Execution notes by statement

- **Line 1:** Import the named module(s) and bind them in this module's namespace. Importing can execute a module's top-level code; it does not execute every function body.
- **Line 2:** Import selected names from `core.scope`. The library reference explains their purpose; this statement makes those names available to later code.
- **Line 5 (block through 6):** Define `test_exact_origin` with parameters ``. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 6:** Require `origin('http://127.0.0.1:8765') == ('http', '127.0.0.1', 8765)` during the test/fixture assertion. Failure raises AssertionError. This is an executable expectation, not proof that every other input behaves correctly.
- **Line 9 (block through 10):** Define `test_same_origin` with parameters ``. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 10:** Require `resolve('http://127.0.0.1:8765', '/help') == 'http://127.0.0.1:8765/help'` during the test/fixture assertion. Failure raises AssertionError. This is an executable expectation, not proof that every other input behaves correctly.
- **Line 14 (block through 16):** Define `test_external_targets_blocked` with parameters `path`. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 15 (block through 16):** Enter context manager(s): `pytest.raises(ValueError)`. The context exit runs on leaving the block, allowing files/readers/sockets to release resources.
- **Line 16:** Call `resolve`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 19 (block through 22):** Define `test_approved_path_prefix` with parameters ``. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 20 (block through 21):** Enter context manager(s): `pytest.raises(ValueError)`. The context exit runs on leaving the block, allowing files/readers/sockets to release resources.
- **Line 21:** Call `resolve`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.
- **Line 22:** Require `resolve('http://127.0.0.1:8765', '/api/profile', ['/api']).endswith('/api/profile')` during the test/fixture assertion. Failure raises AssertionError. This is an executable expectation, not proof that every other input behaves correctly.
- **Line 25 (block through 28):** Define `test_query_redacted` with parameters ``. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 26:** Evaluate `safe_display_url('http://127.0.0.1/a?token=secret-value')` and assign/unpack the result to `displayed`. A target such as a dictionary subscript changes that container; a plain name binds a reference.
- **Line 27:** Require `'secret-value' not in displayed` during the test/fixture assertion. Failure raises AssertionError. This is an executable expectation, not proof that every other input behaves correctly.
- **Line 28:** Require `'query hidden' in displayed` during the test/fixture assertion. Failure raises AssertionError. This is an executable expectation, not proof that every other input behaves correctly.
- **Line 31 (block through 33):** Define `test_invalid_scheme` with parameters ``. The body runs when called, not merely when this definition is encountered. Decorators, when present, are applied at definition time.
- **Line 32 (block through 33):** Enter context manager(s): `pytest.raises(ValueError)`. The context exit runs on leaving the block, allowing files/readers/sockets to release resources.
- **Line 33:** Call `origin`. Evaluate the supplied arguments and execute this operation. Its library/helper behavior is described in the reference and project sections; any file/network/shared-state effect occurs here.

## Configuration/artifact: requirements.txt

The project deep dive explains the role and fields. Original line positions are retained here; these files are configuration or template data, not Python functions.

```text
0001  requests>=2.31,<3
0002  beautifulsoup4>=4.12,<5
0003  PyYAML>=6,<7
0004  Jinja2>=3.1,<4
```

## Configuration/artifact: requirements-dev.txt

The project deep dive explains the role and fields. Original line positions are retained here; these files are configuration or template data, not Python functions.

```text
0001  -r requirements.txt
0002  pytest>=8,<10
```

## Configuration/artifact: .gitignore

The project deep dive explains the role and fields. Original line positions are retained here; these files are configuration or template data, not Python functions.

```text
0001  __pycache__/
0002  .pytest_cache/
0003  *.py[cod]
0004  .venv/
0005  venv/
0006  .env
0007  .env.*
0008  !*.example
0009  reports/*
0010  !reports/.gitkeep
0011  *.log
0012  profiles/*
0013  !profiles/demo.example.yml
0014  *.pcap
0015  *.pcapng
0016  .coverage
0017  htmlcov/
```

## Configuration/artifact: .gitattributes

The project deep dive explains the role and fields. Original line positions are retained here; these files are configuration or template data, not Python functions.

```text
0001  * text=auto
0002  *.py text eol=lf
0003  *.md text eol=lf
0004  *.yml text eol=lf
0005  *.pcap binary
0006  *.png binary
```

## Configuration/artifact: .github/workflows/tests.yml

The project deep dive explains the role and fields. Original line positions are retained here; these files are configuration or template data, not Python functions.

```text
0001  name: Python tests
0002
0003  on:
0004    push:
0005      branches: [main]
0006    pull_request:
0007    workflow_dispatch:
0008
0009  permissions:
0010    contents: read
0011
0012  jobs:
0013    test:
0014      runs-on: ${{ matrix.os }}
0015      timeout-minutes: 10
0016      strategy:
0017        fail-fast: false
0018        matrix:
0019          os: [ubuntu-latest, windows-latest]
0020          python: ['3.11', '3.13']
0021      steps:
0022        - uses: actions/checkout@v6
0023          with:
0024            persist-credentials: false
0025        - uses: actions/setup-python@v5
0026          with:
0027            python-version: ${{ matrix.python }}
0028        - name: Install development dependencies
0029          run: python -m pip install -r requirements-dev.txt
0030        - name: Run tests
0031          run: python -m pytest -q
```

## Configuration/artifact: profiles/demo.example.yml

The project deep dive explains the role and fields. Original line positions are retained here; these files are configuration or template data, not Python functions.

```text
0001  # WebSentry V1 DEMO ONLY: the tokens below are fictional tokens used by lab/demo_app.py.
0002  # Never commit real session tokens or passwords. For real work use cookie_env.
0003  authorization_acknowledged: true
0004
0005  scope:
0006    allowed_hosts:
0007      - 127.0.0.1
0008    allowed_paths:
0009      - /
0010    max_requests: 45
0011    delay_seconds: 0.05
0012
0013  discovery:
0014    enabled: true
0015    start_paths:
0016      - /
0017    max_depth: 2
0018    max_pages: 12
0019
0020  identities:
0021    alice:
0022      cookies:
0023        lab_session: alice-demo-token
0024    bob:
0025      cookies:
0026        lab_session: bob-demo-token
0027    admin:
0028      cookies:
0029        lab_session: admin-demo-token
0030
0031  cors:
0032    enabled: true
0033    test_origin: https://websentry-test.invalid
0034    cases:
0035      - path: /api/profile
0036        identity: alice
0037
0038  authentication:
0039    - path: /api/profile
0040      identity: alice
0041      protected_field: email
0042
0043  authorization:
0044    - name: "Horizontal authorization: another user can read Alice's invoice"
0045      path: /api/invoices/1042
0046      allowed_identity: alice
0047      denied_identity: bob
0048      protected_field: owner
0049      expected_value: alice
0050    - name: "Vertical authorization: normal user can read admin-only settings"
0051      path: /api/admin/settings
0052      allowed_identity: admin
0053      denied_identity: alice
0054      protected_field: access_level
0055      expected_value: admin
```

## Configuration/artifact: reporting/templates/report.html

The project deep dive explains the role and fields. Original line positions are retained here; these files are configuration or template data, not Python functions.

```text
0001  <!DOCTYPE html>
0002  <html lang="en">
0003  <head>
0004  <meta charset="utf-8">
0005  <meta name="viewport" content="width=device-width, initial-scale=1">
0006  <title>WebSentry | Security Assessment</title>
0007  <style>
0008  :root{color-scheme:dark}*{box-sizing:border-box}body{margin:0;background:#0b1320;color:#dce5ee;font:15px/1.65 system-ui,
0008  Segoe UI,sans-serif}.wrap{max-width:1050px;margin:0 auto;padding:38px 24px}h1,h2,h3{line-height:1.3}h1{font-size:34px;ma
0008  rgin:4px 0}h2{font-size:21px;margin:36px 0 16px;border-bottom:1px solid #2a394b;padding-bottom:10px}h3{font-size:17px;ma
0008  rgin:0 0 8px}p{margin:6px 0 12px}.eyebrow{color:#60d5c0;letter-spacing:.2em;font-weight:750;font-size:12px}.muted{color:
0008  #aab8c8}.tag{display:inline-block;border:1px solid #34465d;border-radius:18px;padding:2px 10px;font-size:12px}.stats{dis
0008  play:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin-top:25px}.stat{background:#142235;bor
0008  der:1px solid #273e55;padding:18px;border-radius:12px}.number{font-size:29px;font-weight:800;color:#6fe1ca}.card{backgro
0008  und:#101c2c;border:1px solid #2b3c4e;border-radius:12px;padding:20px;margin:14px 0}.status{font-size:12px;font-weight:70
0008  0;border-radius:4px;padding:3px 8px;background:#23364b}.high{color:#ff8d88}.medium{color:#ffbb6e}.low{color:#f7d675}.inf
0008  o{color:#74c7e8}.grid{display:grid;grid-template-columns:1fr 1fr;gap:14px}.field{border-top:1px solid #29394c;padding-to
0008  p:12px;overflow-wrap:anywhere}.field strong{display:block;color:#77d9ca;font-size:12px;letter-spacing:.04em;text-transfo
0008  rm:uppercase;margin-bottom:5px}code{font-family:Consolas,monospace;color:#b7e2f6;overflow-wrap:anywhere}table{width:100%
0008  ;border-collapse:collapse;font-size:13px}th,td{text-align:left;padding:9px;border-bottom:1px solid #2b3c4e}th{color:#87d
0008  8c9}ul{padding-left:20px}@media(max-width:650px){.grid{grid-template-columns:1fr}.wrap{padding:22px 14px}}@media print{:
0008  root{color-scheme:light}body{background:white;color:#162234}.card,.stat{background:#f5f7fa;color:#162234}.eyebrow,.numbe
0008  r,.field strong{color:#116d65}}
0009  </style>
0010  </head>
0011  <body><main class="wrap">
0012  <div class="eyebrow">WEBSENTRY / V1</div>
0013  <h1>Web Application Security Assessment</h1>
0014  <p class="muted">Evidence-based, scoped, read-only automated checks.</p>
0015  <p><strong>Target:</strong> <code>{{ report.target }}</code> &nbsp; <span class="tag">{{ report.created_at }}</span></p>
0016  <div class="stats">
0017  <div class="stat"><div class="number">{{ report.statistics.requests_sent }}</div>HTTP requests</div>
0018  <div class="stat"><div class="number">{{ report.statistics.endpoints_found }}</div>Endpoints discovered</div>
0019  <div class="stat"><div class="number">{{ report.statistics.findings }}</div>Findings / observations</div>
0020  <div class="stat"><div class="number">{{ report.statistics.errors_or_inconclusive }}</div>Errors / inconclusive</div>
0021  </div>
0022  <h2>Executive Summary</h2>
0023  <p>This report summarizes automated security observations for the specified target. It includes configuration inspection
0023  , endpoint inventory, and configured authentication and authorization comparisons. Individual entries state whether they
0023   are confirmed relative to the supplied test policy, potential issues, or informational observations.</p>
0024  <h2>Scope &amp; Methodology</h2>
0025  <p>{{ report.methodology }}</p>
0026  <p><strong>Allowed paths:</strong> {{ report.scope.get('allowed_paths', ['/']) | join(', ') }}</p>
0027  <p><strong>Request cap:</strong> {{ report.scope.get('max_requests', 50) }}</p>
0028  <h2>Findings</h2>
0029  {% if not report.findings %}<p>No findings were produced by the configured checks. This does not prove the target is secure.</p>{% endif %}
0030  {% for item in report.findings %}
0031  <section class="card">
0032  <div class="eyebrow">{{ item.id }} / {{ item.category }}</div>
0033  <h3>{{ item.title }}</h3>
0034  <p><strong class="{{ item.severity | lower }}">{{ item.severity }}</strong> &nbsp; <span class="status">{{ item.status }}</span></p>
0035  <p class="muted">Endpoint: <code>{{ item.endpoint }}</code></p>
0036  <div class="grid">
0037  <div class="field"><strong>Observed</strong>{{ item.observed }}</div>
0038  <div class="field"><strong>Expected</strong>{{ item.expected }}</div>
0039  <div class="field"><strong>Remediation</strong>{{ item.remediation }}</div>
0040  <div class="field"><strong>Evidence (redacted)</strong>{{ item.evidence }}</div>
0041  </div>
0042  </section>
0043  {% endfor %}
0044  <h2>Discovered Endpoints</h2>
0045  <table><thead><tr><th>URL</th><th>Status</th><th>Depth</th><th>Parameter names</th></tr></thead><tbody>
0046  {% for item in report.inventory.endpoints %}<tr><td><code>{{ item.url }}</code></td><td>{{ item.status }}</td><td>{{ ite
0046  m.depth }}</td><td>{{ item.parameters | join(', ') }}</td></tr>{% endfor %}
0047  </tbody></table>
0048  <h2>Observed Forms (not submitted)</h2>
0049  {% if report.inventory.forms %}<table><thead><tr><th>Action</th><th>Method</th><th>Fields</th></tr></thead><tbody>{% for
0049   form in report.inventory.forms %}<tr><td><code>{{ form.action }}</code></td><td>{{ form.method }}</td><td>{{ form.field
0049  s | join(', ') }}</td></tr>{% endfor %}</tbody></table>{% else %}<p>No forms were recorded in crawled HTML.</p>{% endif
0049  %}
0050  <h2>Errors &amp; Inconclusive Checks</h2>
0051  {% if report.errors %}<ul>{% for error in report.errors %}<li>{{ error }}</li>{% endfor %}</ul>{% else %}<p>None observed.</p>{% endif %}
0052  <h2>Limitations &amp; Conclusion</h2>
0053  <ul>{% for note in report.limitations %}<li>{{ note }}</li>{% endfor %}</ul>
0054  <p class="muted">Generated by WebSentry V1. Never publish real tokens, session cookies or sensitive assessment output.</p>
0055  </main></body></html>
```
