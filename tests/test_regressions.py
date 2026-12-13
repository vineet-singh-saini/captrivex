"""Boundary and end-to-end checks for the packet analysis pipeline."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

from analyzer import analyze_traffic
from detections import (
    detect_host_sweeps, detect_nxdomain_bursts, detect_port_scans,
    detect_repeated_syn, detect_rst_bursts,
)
from main import filter_packets
from parser import read_packets

ROOT = Path(__file__).resolve().parents[1]


def record(number, timestamp, flags="S", destination="198.51.100.1", port=443):
    return {
        "number": number, "timestamp": timestamp, "time_utc": str(timestamp),
        "tcp_flags": flags, "source_ip": "192.0.2.1",
        "destination_ip": destination, "destination_port": port,
        "dns_type": None, "dns_rcode": None,
    }


def test_filter_checks_all_packets_and_returns_empty_list():
    packets = [{"protocol": "UDP"}, {"protocol": "TCP"}, {"protocol": "TCP"}]
    assert filter_packets(packets, "TCP") == packets[1:]
    assert filter_packets(packets) == packets
    assert filter_packets([], "TCP") == []


@pytest.mark.parametrize("detector,flags", [(detect_rst_bursts, "RA"), (detect_repeated_syn, "S")])
def test_exact_count_threshold_and_window(detector, flags):
    packets = [record(i + 1, i * 2.5, flags) for i in range(5)]
    assert detector(packets[:-1]) == []
    assert len(detector(packets)) == 1  # Exactly five events in exactly ten seconds.
    packets[-1]["timestamp"] = 10.001
    assert detector(packets) == []


def test_rst_evidence_uses_each_groups_destination():
    packets = [record(i + 1, i, "R", destination=destination)
               for destination in ("198.51.100.1", "198.51.100.2") for i in range(5)]
    findings = detect_rst_bursts(packets)
    assert {item["destination_ip"] for item in findings} == {"198.51.100.1", "198.51.100.2"}


def test_port_scan_counts_distinct_ports_and_ignores_syn_ack():
    repeated = [record(i + 1, i, port=443) for i in range(5)]
    assert detect_port_scans(repeated) == []
    varied = [record(i + 1, i, port=80 + i) for i in range(5)]
    assert len(detect_port_scans(list(reversed(varied)))) == 1
    for item in varied:
        item["tcp_flags"] = "SA"
    assert detect_port_scans(varied) == []


def test_host_sweep_requires_distinct_hosts():
    packets = [record(i + 1, i) for i in range(5)]
    assert detect_host_sweeps(packets) == []
    for i, item in enumerate(packets):
        item["destination_ip"] = "198.51.100." + str(i + 1)
    assert len(detect_host_sweeps(packets)) == 1


def test_empty_and_invalid_capture(tmp_path):
    assert analyze_traffic([])["duration_seconds"] == 0
    assert analyze_traffic([])["total_packets"] == 0
    with pytest.raises(FileNotFoundError):
        read_packets(tmp_path / "missing.pcap")
    invalid = tmp_path / "invalid.pcap"
    invalid.write_text("not a capture", encoding="utf-8")
    with pytest.raises(ValueError):
        read_packets(invalid)


def test_synthetic_capture_exercises_all_five_detectors():
    packets = read_packets(ROOT / "captures" / "sample_200.pcap")
    summary = analyze_traffic(packets)
    assert summary["total_packets"] == 200
    assert summary["protocols"] == {"TCP": 64, "UDP": 66, "ICMP": 40, "ARP": 30}
    assert summary["nxdomain_responses"] == 6
    assert any(item["source_ip"] == "2001:db8::10" for item in packets)
    for detector in (detect_port_scans, detect_nxdomain_bursts, detect_rst_bursts,
                     detect_repeated_syn, detect_host_sweeps):
        assert len(detector(packets)) == 1


def test_cli_json_and_input_overwrite_guard(tmp_path):
    capture = ROOT / "captures" / "sample_200.pcap"
    output = tmp_path / "analysis.json"
    run = subprocess.run([sys.executable, "main.py", str(capture), "--json", str(output)],
                         cwd=ROOT, capture_output=True, text=True)
    assert run.returncode == 0, run.stderr
    result = json.loads(output.read_text(encoding="utf-8"))
    assert len(result["capture_sha256"]) == 64
    assert len(result["findings"]) == 5
    original = capture.read_bytes()
    blocked = subprocess.run([sys.executable, "main.py", str(capture), "--json", str(capture)],
                             cwd=ROOT, capture_output=True, text=True)
    assert blocked.returncode != 0
    assert capture.read_bytes() == original
