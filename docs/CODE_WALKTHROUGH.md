# CAPTRIVEX code walkthrough

## Start with one complete run

Run this from the repository root:

```powershell
python main.py captures/sample_200.pcap --all --json reports/analysis.json
```

Python imports the modules named at the top of `main.py`, defines its functions, and reaches `if __name__ == "__main__"`. That condition is true when the file is executed directly, so Python calls `main()`. `raise SystemExit(main())` passes its return value to the operating system: zero for success, one for a handled processing failure. `argparse` uses its own error exit for invalid arguments.

The main sequence is: read arguments → validate options → read packets → optionally inspect one packet → compute summary → run all five detectors → filter the display list → print requested output → optionally export JSON.

## `main.py`: the coordinator and terminal interface

### Imports and constants

`argparse`, `hashlib`, `json`, `Path` and `textwrap` are standard Python tools. Imports from `parser`, `analyzer` and `detections` call the actual analysis code. `CYAN` and `RESET` are terminal color escape sequences. `AUTHOR` is display text, not authentication or access control. `sys` is currently imported but unused.

### `print_banner()`

This prints the ASCII logo and version details. It does not parse traffic. Large printed output can make a file look complex even when the underlying logic is simple; separate presentation from behavior when explaining it.

### `filter_packets(packets, protocol=None)`

The function creates a fresh list and examines every packet. If no protocol was requested, it copies references to every record. Otherwise it includes only records whose `protocol` matches. It does not edit the source records.

```python
for packet in packets:
    if protocol is None or packet["protocol"] == protocol:
        filtered.append(packet)
return filtered
```

The position of `return` matters: it belongs after the loop. An earlier version returned inside the loop, so it inspected only the first packet. An empty input also returned `None`; the corrected function returns `[]`.

Filtering affects displayed packets only. `analyze_traffic` and all detectors receive the full capture before this filtered list is used. A TCP-only display therefore still produces a full-capture JSON summary and full findings.

### `capture_hash(file_path)`

The function opens the capture in binary mode, reads chunks of 1 MiB, and feeds each chunk to a SHA-256 object. An empty read means the file is finished. `hexdigest()` returns a 64-character hexadecimal fingerprint. Chunking avoids loading a second complete copy of the file just to hash it.

The analysis itself still holds all packet dictionaries in memory. Chunked hashing does not make the whole pipeline streaming. The hash is computed at export time, after packet processing, so a file changed during analysis would need additional integrity handling.

### Display helpers

| Function | Responsibility |
| --- | --- |
| `print_counts` | A small generic count printer; currently not called by the main flow |
| `inspect_packet` | Shows the selected record's general fields and protocol-specific fields |
| `print_traffic_summary` | Shows counts, percentages and simple text bars |
| `print_security_findings` | Shows each rule match, supporting packet numbers, time range and analyst note |
| `print_results` | Calls the traffic and findings printers together |

Inside `print_traffic_summary`, `heading` and `print_table` are nested helpers used only there. Protocol percentage is `count / total * 100`, with a zero-total guard. The bar has roughly one filled position per five percentage points; it is a visual aid, not a separate measurement.

`inspect_packet` uses packet-specific fields: TCP has flags, ICMPv4 has type/code, and ARP has sender/target IP and MAC details. ARP's fields are separate from the generic IP fields because ARP is not an IP packet.

### `main()` arguments and guards

The positional `capture` becomes a `Path`. `--all` requests both summary and findings. `--packet N` uses a human-friendly packet number starting at one. Python list indexes start at zero, so the selected record is `packets[N - 1]`.

`--min-ports` and `--window` configure only the port-scan detector. The other detectors retain their own defaults. `--protocol` uppercases its argument and accepts only `TCP`, `UDP`, `ICMP`, `ARP` and `OTHER`; `DNS` is not an accepted protocol filter.

The JSON guard compares resolved paths to reject the obvious case where the output path equals the input capture. It is not a comprehensive defense against every filesystem alias, such as hard links. After successful processing, `mkdir(parents=True, exist_ok=True)` creates missing output folders, and `json.dumps` serializes the result.

Errors caught by the processing block are `OSError` and `ValueError`; the current CLI prints a traceback. Threshold and overwrite errors use `cli.error` before that block. Running with no display/export flags processes the capture but prints only the banner; use `--all` for a visible summary.

## `parser.py`: turn packet objects into consistent records

### `read_packets(file_path)`

1. Convert the input to a `Path` and check it exists as a file.
2. Open it with `PcapReader` inside a `with` block so the reader closes automatically.
3. Use `enumerate(..., start=1)` to assign evidence packet numbers.
4. Convert Scapy's packet time to a float and an explicit UTC timestamp string.
5. Create a dictionary with every expected key and safe empty defaults.
6. Fill network, transport, ARP and DNS fields when the corresponding layers exist.
7. Append the record and return the complete list after reading finishes.

A simplified TCP record looks like this; the actual dictionary also contains the other protocol fields:

```python
{
    "number": 1,
    "timestamp": 1735689600.0,
    "time_utc": "2025-01-01T00:00:00.000000+00:00",
    "size": 54,
    "source_ip": "192.0.2.30",
    "destination_ip": "198.51.100.20",
    "protocol": "TCP",
    "source_port": 41000,
    "destination_port": 21,
    "tcp_flags": "S",
    "dns_type": None
}
```

`None` means “not available or not applicable”; it is different from zero. Port zero is still a numeric field, whereas an ARP packet has no TCP/UDP port.

The network-layer branch checks IPv4 first and IPv6 next. The transport branch recognizes TCP, then UDP, then ICMPv4, then ARP. The DNS branch runs separately, so a UDP packet can also have DNS metadata. The DNS name is decoded to text, lowercased and stripped of its final dot. For a DNS response, `rcode == 3` means NXDOMAIN.

The parser handles the first DNS question, not every question or answer. It does not decrypt TLS, reassemble TCP, or parse every IPv6 extension/application protocol. ICMPv6 is not the ICMPv4 class used here; an IPv6 address being recognized does not imply every IPv6 protocol is supported.

Scapy and selected file/parsing exceptions are converted to a `ValueError` with context. Missing files raise `FileNotFoundError` before the reader opens. Some malformed or truncated captures can still need stronger tests and recovery behavior.

## `analyzer.py`: count the traffic

### `analyze_traffic(packets)`

Five Counters collect protocol names, source IPs, destination IPs, destination ports and queried domains. Ordinary integer variables track totals such as DNS responses, NXDOMAIN replies and reset flags.

For each packet, the function counts its protocol and adds `size`. It counts IPs only when present, and ports only when not `None`. Ports become strings in the summary so the JSON object keys are predictable. Domain popularity counts query packets, not responses, to avoid counting a query and its reply as two requests.

The SYN statistic counts any TCP flag string containing `S`, including `SA`. The port-scan and repeated-SYN detectors instead require `S` without `A`. These are different questions: “how many SYN-bearing packets exist?” versus “which packets look like initial connection attempts?”

Duration is `max(timestamp) - min(timestamp)`, not the number of packets or the application's running time. An empty list has duration zero. The result uses the five most common entries for the top lists, and converts Counters to normal dictionaries for export.

Total bytes means the lengths of captured packet representations, not PCAP file size including file headers, and not necessarily original wire bytes if a capture was truncated.

## `detections.py`: five rules with one shared pattern

Every detector selects relevant packets, groups related events, sorts each group by timestamp, and moves a deque through the sorted events. A deque is like a line of people: new events join at the back and expired events leave from the front.

```python
window.append(packet)
while packet["timestamp"] - window[0]["timestamp"] > window_seconds:
    window.popleft()
```

The comparison is `>` rather than `>=`, so events exactly ten seconds apart remain together in a ten-second window. After adding and trimming, the detector checks the threshold. It saves the first matching window and `break`s for that group; it does not enumerate all later bursts.

| Function | Group key | Threshold with defaults | Why it is grouped that way |
| --- | --- | --- | --- |
| `detect_port_scans` | Source IP and destination IP | At least 5 distinct destination ports in 10 s | A vertical scan probes different services on one host |
| `detect_nxdomain_bursts` | Destination/client IP of DNS replies | At least 4 NXDOMAIN replies in 10 s | Failed replies return to the client doing the lookups |
| `detect_rst_bursts` | Source IP and destination IP | At least 5 RST-bearing packets in 10 s | Counts directional reset activity between two hosts |
| `detect_repeated_syn` | Source IP, destination IP and destination port | At least 5 SYN-without-ACK packets in 10 s | Repeated attempts target the same service |
| `detect_host_sweeps` | Source IP | At least 5 distinct destination IPs in 10 s | A horizontal sweep probes multiple hosts |

### Why `Counter` is needed inside the distinct-value rules

Suppose the window contains ports `80, 80, 443`. A set says there are two ports, but it cannot say how many port-80 events remain when the first one expires. A Counter holds `{80: 2, 443: 1}`. Removing one event leaves `{80: 1, 443: 1}`, so port 80 still counts as active. The key is removed only when its count reaches zero.

### Trace the sample port scan

Packets 1–6 target ports 21, 22, 23, 80, 443 and 8080 at half-second intervals. With the default threshold of five, packet 5 completes the first qualifying window. The finding lists packets 1–5 and those five ports. The rule then stops for that source/destination pair; the sixth packet is not part of that first finding's evidence. This is why a six-packet example can produce a five-packet finding.

The same principle gives four reply packets in the default NXDOMAIN evidence and five each in the corrected reset and repeated-SYN evidence. Thresholds describe the first trigger, not necessarily the entire suspicious episode.

### Evidence and complexity

Findings are dictionaries containing a title, severity, relevant endpoints/counts, packet numbers, start/end times, the rule description and a cautious analyst note. There are no class instances or database rows involved.

For N relevant events, sorting costs up to O(N log N). The subsequent window pass is O(N) because each event enters and leaves at most once, aside from the final evidence/value sorting. Each detector stores group lists, so memory use is O(N). Five detectors are a fixed number of passes; this does not make the project suitable for unbounded live traffic.

## `create_sample.py`: a controlled fixture

`add` sets a fixed timestamp and appends a packet. `make_tcp` builds Ethernet/IP/TCP layers, while `make_udp` optionally adds a payload. Scapy's `/` operator joins protocol layers; it is not numeric division in these expressions.

The script creates five suspicious patterns, ordinary handshakes, DNS exchanges, pings, ARP exchanges, ordinary UDP and IPv6 TCP/UDP packets. It asserts a total of 200 and writes `captures/sample_200.pcap` with `wrpcap`. It uses constructed addresses and `.test` names. There is no `send` or `sniff` call. It has top-level generation code, so importing this module also writes the sample; treat it as a script, not a reusable library.

## Tests and repository files

`tests/test_regressions.py` checks the actual bugs, distinct counting, SYN-ACK exclusion, sorted windows, invalid input, all five sample rules, JSON export and the input/output guard. `tmp_path` creates disposable test output. Parametrization runs the same threshold test against two detectors.

`requirements.txt` contains the runtime dependency Scapy. `requirements-dev.txt` adds pytest. `.gitignore` excludes local reports, environments and additional captures, while permitting only the deliberately supplied sample capture. The CI workflow runs the tests; it does not analyze third-party networks.

## Reference reading

- [Scapy packet utilities](https://scapy.readthedocs.io/en/stable/api/scapy.utils.html) for capture readers/writers.
- [Python collections](https://docs.python.org/3.13/library/collections.html) for Counter, defaultdict and deque.
- [Python hashlib](https://docs.python.org/3.13/library/hashlib.html) for hash objects.

These references explain the libraries. Feature claims above are based on the repository's source and tests.
