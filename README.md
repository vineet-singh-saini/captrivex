# CAPTRIVEX

**Detailed viva preparation:** [94-page manual with 400 answered questions and the exact-source companion](docs/viva/README.md). Includes Word, PDF, offline HTML and Markdown editions.

**Offline network forensics and anomaly detection in Python.**

CAPTRIVEX reads a PCAP, summarizes packet metadata and flags five time-window patterns with packet-number evidence. It uses Scapy and a command-line interface. No live capture, network transmission or database is required.

## Quick start

```powershell
git clone https://github.com/vineet-singh-saini/captrivex.git
cd captrivex
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\python.exe main.py captures/sample_200.pcap --all
.\.venv\Scripts\python.exe -m pytest -q
```

Python 3.10+ is the intended baseline. Local validation used Python 3.13.2; CI declares 3.11 and 3.13. On Linux/macOS use `.venv/bin/python` instead of `.venv\Scripts\python.exe`. Install `requirements.txt` for runtime use without pytest.

## Features

- IPv4/IPv6 address extraction; TCP, UDP, ICMPv4, ARP and DNS metadata.
- Protocol, byte, host, destination-port, DNS and selected flag statistics.
- TCP port scan, NXDOMAIN burst, RST burst, repeated SYN and host-sweep rules.
- Packet inspection, display filtering and JSON export with a SHA-256 capture fingerprint.
- A synthetic 200-packet fixture and focused regression tests.

## Commands

```powershell
python main.py captures/sample_200.pcap --all
python main.py captures/sample_200.pcap --protocol TCP
python main.py captures/sample_200.pcap --packet 1
python main.py captures/sample_200.pcap --show-packets
python main.py captures/sample_200.pcap --all --min-ports 6 --window 5
python main.py captures/sample_200.pcap --all --json reports/analysis.json
python main.py --help
```

After installing into `.venv`, use its Python executable for these commands. `--min-ports` and `--window` configure the port-scan rule only. Protocol filtering affects displayed packets; statistics, findings and JSON still use the full capture. DNS is additional metadata, not a `--protocol` choice. Use `--all` to see the summary and findings.

## Expected sample

200 packets: 64 TCP, 66 UDP, 40 ICMP and 30 ARP. Captured packet bytes total 12,188; timestamps span 612.1 seconds. The default rules produce five findings, one for each deliberately constructed pattern. This is a functional fixture, not a benchmark of detection accuracy.

`python create_sample.py` regenerates the bundled capture locally. It uses reserved example addresses and fictional `.test` names and does not send traffic.

## How the code fits together

```text
main.py             CLI, terminal reports, JSON export and capture hashing
parser.py           PCAP -> list of packet dictionaries
analyzer.py         Dictionary records -> traffic statistics
detections.py       Dictionary records -> five time-window rule checks
create_sample.py    Local synthetic capture generator
captures/           Deliberately included sample_200.pcap
tests/              Boundary, regression and end-to-end checks
docs/               Summary, walkthrough, interview answers, review and demos
```

## Detailed learning and review documents

Start with the [documentation index](docs/README.md). It links to the [project summary](docs/PROJECT_SUMMARY.md), [code walkthrough](docs/CODE_WALKTHROUGH.md), [35 interview questions with answers](docs/INTERVIEW_QUESTIONS.md), [code review](docs/CODE_REVIEW.md), [demo/study exercises](docs/DEMO_AND_STUDY_GUIDE.md), [clickable source index](docs/SOURCE_INDEX.md), [validation record](docs/VALIDATION.md) and [two-project interview comparison](docs/PORTFOLIO_COMPARISON.md).

## Limits

Rules identify patterns worth investigating, not confirmed attacks. The pipeline stores all normalized records, reports only the first qualifying window per group, and does not decrypt TLS, reconstruct streams, capture live traffic or fully analyze every IPv6 protocol. SHA-256 supports content comparison; it is not encryption or a complete forensic chain of custody.

## Data and contributions

Analyze only captures you are authorized to inspect. Additional captures and runtime reports are ignored by default because they can contain sensitive information. See [security/data guidance](SECURITY.md) and [contribution guidance](CONTRIBUTING.md). No open-source license has been selected for this repository.
