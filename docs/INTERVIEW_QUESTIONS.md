# CAPTRIVEX interview questions and answers

Practise a short answer first, then open the named function and explain its behavior. These answers describe the reviewed code; they do not claim personal ownership of every implementation decision.

## Project and architecture

### 1. What problem does CAPTRIVEX solve?

It makes an offline packet capture easier to investigate by extracting consistent packet metadata, summarizing traffic, and flagging five defined patterns. An analyst can use the packet numbers and timestamps to verify why a finding appeared. It is a focused educational analyzer, not a full intrusion-detection platform.

### 2. Walk me through a run from input to output.

`main` parses the CLI options, `read_packets` reads and normalizes the capture, `analyze_traffic` counts traffic, and the five detector functions create findings. Display helpers show the requested information. An optional JSON export includes the input's SHA-256, summary, findings and normalized packet records.

### 3. Why separate parsing, analysis and detection?

Parsing answers “what fields are in this packet?” Analysis answers “what totals do these fields produce?” Detection answers “does a specified pattern cross its threshold?” Keeping these responsibilities separate makes the rules easier to test using small dictionaries rather than real binary captures every time.

### 4. Why use Scapy?

Scapy understands protocol layouts and exposes fields such as `IP.src` and `TCP.flags`. Writing binary packet parsing from scratch would add complexity unrelated to the project's main goal. Scapy is used for offline reading and sample construction here, even though the library supports many other operations.

### 5. Is this a live IDS or a packet sniffer?

No. The tool accepts a capture that already exists and analyzes it offline. It does not listen on an interface, continuously process traffic, block connections, or send alerts to a SIEM. Live processing would require a different input loop, bounded state and operational safeguards.

### 6. What makes a finding traceable?

It includes supporting packet numbers, timestamps, grouping information and a description of the threshold. JSON also carries a fingerprint of the capture. This supports repeatable investigation, but does not establish a complete chain of custody or prove the traffic is malicious.

## Networking

### 7. What is a PCAP file?

A packet capture file stores recorded packet data with capture metadata such as timestamps. CAPTRIVEX reads the packets through Scapy and extracts selected fields. The file is not a text log; opening it as ordinary text does not reliably show its structure.

### 8. Explain SYN, ACK and RST in the context of this code.

SYN is used when starting a TCP connection, ACK acknowledges received sequence information, and RST resets a connection. The scan and repeated-attempt rules look for SYN without ACK to avoid treating SYN-ACK replies as new attempts. The reset rule accepts packets containing RST, including `RA`.

### 9. How does a port scan differ from a host sweep?

A port scan here means one source trying several destination ports on one destination host. A host sweep means one source trying several destination IPs. The port scan groups by source/destination pair; the sweep groups by source and counts distinct destinations.

### 10. Why does a DNS packet appear as UDP in the protocol summary?

The `protocol` field describes the selected transport or supported packet category. DNS is additional application metadata, so a DNS-over-UDP record has `protocol == 'UDP'` and a non-empty `dns_type`. The CLI does not implement a `--protocol DNS` option.

### 11. What does NXDOMAIN mean, and does it prove malware?

DNS response code three says the queried name does not exist. A burst can come from typing mistakes, broken configuration, search-domain behavior or automated activity. The rule counts the behavior; deciding whether it is malicious needs context and further evidence.

### 12. Why group NXDOMAIN responses by destination IP?

The response travels from the resolver back to the client. Counting the destination of those replies associates failures with the receiving client rather than blaming the resolver for generating many replies. This assumes the capture view and addressing preserve that useful relationship.

### 13. Does repeated SYN mean a SYN flood?

No. The implemented rule counts repeated SYN attempts to one destination service. Retransmissions and connectivity failures can produce the same pattern. The code does not measure victim exhaustion or complete handshakes and therefore does not establish a flood.

### 14. Does the parser fully support IPv6?

It extracts IPv6 addresses and recognizes TCP/UDP layers in the included examples. It does not implement every IPv6 protocol or extension scenario; ICMPv6 is not handled by its ICMPv4 branch. Say “IPv6 address extraction and tested TCP/UDP examples,” not “complete IPv6 analysis.”

### 15. How are ARP packets different from IP packets here?

ARP carries address-resolution information at the local-network layer. The parser puts it in `arp_sender_ip`, `arp_target_ip`, MAC fields and `arp_op`; generic source/destination IP fields remain empty. The inspector and summary use those ARP-specific fields rather than pretending ARP has TCP ports.

## Python and algorithms

### 16. Why use a dictionary for each packet?

It is easy to read, inspect and serialize. Starting with the same keys and `None` defaults lets the analysis code depend on a common record shape. The tradeoff is that key misspellings or incorrect value types are usually detected at runtime rather than by a strict model.

### 17. Why is `None` different from zero?

`None` means the value is absent or not applicable. Zero is a legitimate numeric value. Checking `destination_port is not None` preserves the distinction, whereas a simple truthiness check would also reject zero.

### 18. Why sort packets before using a time window?

The trimming logic assumes time moves forward. If input events are out of order, the first deque item may not be the oldest and expired events could remain. Sorting each group ensures the oldest event is at the front even if the capture's packet order is unusual.

### 19. Explain a sliding window simply.

Imagine keeping only events from the last ten seconds. Add the next event, remove old events until the time range fits, and then count what remains. A deque supports adding at the back and removing at the front efficiently.

### 20. Why not use a set to count active ports?

A set cannot track duplicates. If two port-80 packets exist and the older one expires, port 80 must stay active because the newer one remains. A Counter stores how many active packets use each port, and removes a port only when its count falls to zero.

### 21. Why is the window comparison `>` rather than `>=`?

The rule includes events exactly on its time boundary. With a ten-second window, events at times zero and ten can coexist. The regression tests check this boundary so the implementation agrees with the stated rule.

### 22. Why might six sample attempts produce evidence containing only five packets?

The detector emits the first window reaching the default threshold and then stops for that group. Five distinct ports are sufficient, so it need not wait for the sixth packet. The finding describes the trigger window, not the full episode.

### 23. What are the time and memory costs?

For N relevant events, grouping is linear, sorting is up to O(N log N), and deque processing is linear. Memory is O(N) because records and grouped event lists remain in memory. The whole application reads all normalized packet records, so it is not a bounded-memory streaming analyzer.

### 24. Why chunk the capture when hashing it?

Hashing can consume the file piece by piece and avoid a second full-file byte buffer. Each chunk updates the same digest, producing the hash of the entire ordered byte stream. This saves hashing memory but does not remove the parser's record list.

### 25. Is SHA-256 encryption?

No. It produces a fixed-length fingerprint, with no decryption key. Matching hashes support checking that byte content is unchanged relative to a trusted reference; they do not prove who collected the file or whether the original file was truthful.

## Debugging and review

### 26. What bug was found in packet filtering?

The `return filtered` line was inside the loop, so the function stopped after the first record. A TCP request could return an empty list when the first packet was UDP even if later packets were TCP. Moving the return outside the loop fixes both full traversal and empty-input behavior.

### 27. What was wrong with the reset and repeated-SYN thresholds?

They used `len(window) > minimum` although the rule text said “at least minimum.” At the default of five, they needed six events. Using `>=` makes the result agree with the rule, and tests cover just below, exactly at, and outside the time boundary.

### 28. What was the reset destination attribution bug?

The group loop unpacked its destination into a misspelled variable but later reported an older `destination` variable from an earlier loop. Multiple groups could therefore report the wrong peer. The corrected unpacking binds the destination for the current group, and the regression test uses two different destinations.

### 29. How would you validate a new detector?

Write down its input selection, grouping key, exact boundary and intended evidence. Test a normal case, a threshold-minus-one case, an exact-threshold case, expired events, shuffled timestamps and a plausible false-positive scenario. Then add a synthetic capture example to verify parser-to-rule integration.

### 30. What if a file is empty or malformed?

An empty normalized list has zero summary duration and counts. Missing files and selected parsing errors are handled, but malformed capture formats and truncation deserve broader fixtures. A CLI should fail clearly rather than silently treating an unreadable file as a clean result.

### 31. What does `--protocol TCP --json ...` change?

Only the displayed packet list is filtered. Summary, detection and JSON still use the full capture. This is an intentional distinction in the current flow and should be made clear to someone reading a report.

## Design and honesty

### 32. What causes false positives and false negatives?

Authorized scanners or monitoring can cross a threshold and look suspicious. A slow scan or distributed activity can stay below per-source time-window thresholds and be missed. Different environments need tuned rules and representative labeled data; one synthetic sample cannot estimate these rates.

### 33. How would you make it handle large files?

Process records incrementally, maintain bounded per-key state, and emit aggregates rather than retain every record. Preserve ordering assumptions or handle late events explicitly. Evidence storage, expired keys and report size need limits too; merely switching the reader does not solve all memory use.

### 34. What would you improve next?

Start with a shared rule configuration, clearer CLI errors, a default visible summary, and broader malformed-input/threshold tests. A larger change would separate structured report generation from terminal printing and add streaming analysis. Explain that these are proposed improvements, not completed features.

### 35. What would you say if asked which parts you wrote yourself?

Describe your real contribution: for example, implementation, integration, debugging, testing or studying assisted code. Then demonstrate understanding by tracing a function and explaining an edge case. Never substitute a memorized “I built everything” claim for an accurate account of your work.
