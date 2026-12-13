# CAPTRIVEX project summary

## The problem and the result

A packet capture is a recording of network packets. Looking at hundreds of packets individually makes it hard to see patterns. CAPTRIVEX reads an existing capture, converts packets into ordinary Python dictionaries, summarizes the traffic, and flags five specific patterns for an analyst to investigate.

Think of it as turning a large pile of delivery slips into a summary of who sent what, where it went, and which delivery patterns deserve attention. It does not establish that a person is an attacker.

## A 30-second explanation

“CAPTRIVEX is an offline network forensics CLI written in Python with Scapy. It reads PCAP files, extracts packet metadata, summarizes protocols and host activity, and applies five time-window rules for patterns such as port scanning and repeated connection attempts. Findings include packet numbers and timestamps so I can trace an alert back to evidence. I validated the pipeline with a synthetic 200-packet capture and regression tests.”

## A two-minute explanation

“The input is a PCAP file, not a live network interface. `main.py` handles the command line and calls `parser.py`. The parser uses Scapy to recognize packet layers and creates a consistent dictionary for each packet. That keeps the rest of the application independent of Scapy packet objects.

“`analyzer.py` makes counts, such as protocol totals and the most contacted ports. `detections.py` applies five rules: port scans, DNS NXDOMAIN bursts, reset bursts, repeated SYNs, and host sweeps. The rules group related events, sort them by time, and keep a moving window using a deque. For unique ports and hosts, a Counter remembers how many matching events remain in the window.

“The output is a terminal report or JSON. The JSON includes a SHA-256 fingerprint of the input and the supporting packet metadata. During review, the packet filter was found to return after its first packet; reset and repeated-SYN rules also missed their exact threshold. These were corrected and covered with regression tests.

“The limits are important: it loads all normalized packet records into memory, does not reconstruct TCP streams, and uses heuristic thresholds. A synthetic demonstration proves the implemented examples work; it does not establish real-world detection accuracy.”

## What is implemented

| Feature | Where it is implemented | What it really means |
| --- | --- | --- |
| Offline packet reading | `parser.py:read_packets` | Reads a file with Scapy's `PcapReader` |
| IPv4 and IPv6 addresses | `read_packets` | Extracts IP address metadata when those layers exist |
| TCP, UDP, ICMPv4, ARP | `read_packets` | Classifies these supported packet layers; other traffic remains `OTHER` |
| DNS details | `read_packets` | Adds DNS query/response metadata; DNS over UDP is still classified as `UDP` |
| Traffic summary | `analyzer.py:analyze_traffic` | Counts bytes, protocols, hosts, ports, DNS events and selected flags |
| Five anomaly rules | `detections.py` | Finds threshold matches within sorted time windows |
| Packet inspection/filtering | `main.py` | Displays selected packets; does not change the analysis input |
| JSON evidence | `main.py:main` | Exports summary, findings, packet records and capture hash |
| Local sample creation | `create_sample.py` | Writes 200 constructed packets to disk without sending them |

## Architecture and data flow

```mermaid
flowchart LR
    A[PCAP file] --> B[parser.py: read_packets]
    B --> C[List of packet dictionaries]
    C --> D[analyzer.py: traffic counts]
    C --> E[detections.py: five rules]
    C --> F[main.py: packet display]
    D --> G[Terminal output or JSON]
    E --> G
    A --> H[SHA-256 fingerprint]
    H --> G
```

There is no web frontend, database, login system, live capture service, or machine-learning model. The terminal printing functions are the user interface.

## Verified sample facts

The supplied capture contains 200 packets: 64 TCP, 66 UDP, 40 ICMP and 30 ARP. Its captured packet bytes total 12,188, and the timestamp span is 612.1 seconds. It contains 20 DNS queries, 26 DNS responses and six NXDOMAIN responses. All five rules match once on the supplied sample with the defaults.

These numbers describe this sample, not a performance benchmark. “Five findings” means one first matching window in each of five deliberately constructed patterns. It does not mean five confirmed attacks.

## Technology choices you can explain

- **Scapy:** understands packet formats, so the application can work with fields rather than binary offsets.
- **Dictionaries and lists:** keep the learning project readable and make JSON export straightforward.
- **Counter:** counts repeated values without manual “does this key exist?” code.
- **defaultdict(list):** creates a separate event list for each host or connection grouping.
- **deque:** removes old events from the front efficiently as time moves forward.
- **argparse:** provides arguments, help text, value conversion and useful errors.
- **hashlib:** fingerprints the capture bytes. The hash is not encryption or proof of provenance.
- **pytest:** checks edge cases, rule boundaries and the real CLI export.

## Resume wording

Use wording you can defend and adjust the verbs to your actual role:

- Developed and reviewed a Python/Scapy CLI for offline PCAP analysis, protocol statistics and five rule-based network anomaly checks.
- Implemented time-window detection using grouped events, deques and counters, with packet-number evidence and JSON exports.
- Added regression coverage for packet filtering, exact detection thresholds, destination attribution and input-file protection; exercised all five detectors on a synthetic 200-packet sample.

Do not invent throughput, accuracy, business impact, enterprise deployment, live monitoring, or authorship claims. The repository demonstrates implementation and learning; your explanation should show which parts you understand and contributed to.
