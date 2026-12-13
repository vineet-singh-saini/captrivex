# CAPTRIVEX demo and study guide

## Install and verify

From the repository root in PowerShell:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe main.py captures/sample_200.pcap --all
```

These commands use the environment's Python directly; activation is optional. On Linux/macOS use `.venv/bin/python` in the same commands. For normal use without tests, install `requirements.txt` instead.

## A five-minute interview demonstration

1. Say the 30-second pitch from the summary and identify the input as an offline, synthetic capture.
2. Run `python main.py captures/sample_200.pcap --all`. Point to 200 packets, four protocol categories and five rule matches.
3. Run `python main.py captures/sample_200.pcap --packet 1`. Explain source/destination addresses, destination port 21 and SYN flag.
4. Open `detect_port_scans`. Explain the source/destination grouping and the difference between packet count and distinct-port count.
5. Export JSON with the next command. Show the rule, packet numbers and hash, then run the regression suite.
6. End with one limitation and one realistic next improvement.

```powershell
python main.py captures/sample_200.pcap --all --json reports/demo-analysis.json
python main.py captures/sample_200.pcap --protocol TCP
python main.py captures/sample_200.pcap --all --min-ports 6 --window 5
python -m pytest -q
```

The TCP display should report 64 matching packets out of 200. At the default port threshold, the port-scan evidence is packets 1–5. At six ports within five seconds, the sixth scan packet is included. Other detectors' defaults are unchanged by these CLI options.

## Expected default sample results

| Item | Expected value |
| --- | --- |
| Packets | 200 |
| TCP / UDP / ICMP / ARP | 64 / 66 / 40 / 30 |
| Captured packet bytes | 12,188 |
| Timestamp span | 612.1 seconds |
| DNS queries / replies / NXDOMAIN replies | 20 / 26 / 6 |
| ICMP echo requests / replies | 20 / 20 |
| ARP requests / replies | 15 / 15 |
| Findings | 5, one per configured pattern |

Default evidence packet numbers are 1–5 for the port scan, 7–10 for NXDOMAIN, 13–17 for resets, 19–23 for repeated SYN, and 25–29 for the host sweep. Those are first-trigger windows rather than complete episodes.

## Troubleshooting

| Symptom | Explanation and next step |
| --- | --- |
| Capture not found | Run from the repo root and use `captures/`, with the final `s` |
| `No module named scapy` | Install dependencies using the same Python executable used to run the CLI |
| Scapy says no libpcap provider is available | Offline fixture reading may still work; verify with the sample and tests. Live capture is not used by this project |
| Only a banner appears | Add `--all`, `--show-packets`, `--protocol` or `--json` |
| `--protocol DNS` fails | DNS metadata is attached to TCP/UDP records; DNS is not a CLI protocol choice |
| Filtered display and full summary differ | Filtering applies to display; summary/detection/JSON use all records |
| JSON export fails | Choose a writable folder and a different file from the input capture |
| Colors show as odd characters | Use an ANSI-capable terminal; colors are presentation only |

## Six study sessions

| Session | Read and do | You are ready when you can explain |
| --- | --- | --- |
| 1 | Run the sample and inspect packets 1, 7 and an ARP packet | Input versus output; a packet's fields |
| 2 | Read `read_packets` and print one dictionary | Layer extraction, defaults, DNS metadata |
| 3 | Read `analyze_traffic` and manually count five records | Counter, bytes, top entries and duration |
| 4 | Trace `detect_port_scans` with five events | Grouping, sorted time, deque and duplicate counting |
| 5 | Read the other four rules and the review | Different keys, thresholds and false-positive explanations |
| 6 | Run tests, practise questions, give the demo | Explain a bug and prove its correction |

## Practice tasks and worked reasoning

### Task A: fix a first-packet-only filter

Input protocols are UDP, TCP, TCP. A TCP filter should return two records. If it returns zero, inspect where the loop exits. The solution is to put `return filtered` after the loop. Also test `[]` and no protocol selection; otherwise an incomplete fix can still fail edge cases.

### Task B: calculate a time window

Five distinct ports arrive at seconds 0, 2, 4, 6 and 10. With minimum five and a ten-second window, a finding appears. If the last event moves to 10.001, time zero expires and only four ports remain, so no finding appears. This checks the exact `>` expiry condition.

### Task C: explain duplicate counting

The active ports are 80, 80 and 443. Removing the first event should leave two distinct ports. Counter state goes from `{80: 2, 443: 1}` to `{80: 1, 443: 1}`. A set followed by an unconditional `discard(80)` would produce the wrong answer.

### Task D: propose an additional statistic

Add the number of distinct source IPs to the summary. The existing source Counter already contains one key per observed source IP, so `len(sources)` gives the value. Test empty input, repeated packets from one source and two different sources. Do not call it “unique users”: an IP address is not a person.

### Task E: improve a finding without overstating it

Replace “attacker detected” with the observed fact: “at least five distinct destination ports in ten seconds.” Keep packet numbers and a possible benign explanation. Clear evidence makes a stronger interview answer than dramatic wording.

## Last-minute revision

Be able to state the five rules and grouping keys, explain why Counter and deque are used, trace the first sample packet, distinguish a hash from encryption, reproduce the fixed filter bug, and explain why synthetic success is not real-world detection accuracy.
