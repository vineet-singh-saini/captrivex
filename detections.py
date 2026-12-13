
from collections import Counter, defaultdict, deque


def detect_port_scans(packets, min_ports=5, window_seconds=10):

    if min_ports < 2 or window_seconds <= 0:
        raise ValueError("min_ports must be >= 2 and window_seconds must be > 0")

    groups = defaultdict(list)

    for packet in packets:
        flags = packet["tcp_flags"] or ""


        is_syn_attempt = "S" in flags and "A" not in flags
        if not is_syn_attempt:
            continue
        if not packet["source_ip"] or not packet["destination_ip"]:
            continue
        if packet["destination_port"] is None:
            continue

        pair = (packet["source_ip"], packet["destination_ip"])
        groups[pair].append(packet)

    findings = []

    for (source, destination), attempts in groups.items():
        attempts.sort(key=lambda packet: packet["timestamp"])
        window = deque()
        port_counts = Counter()

        for packet in attempts:
            window.append(packet)
            port_counts[packet["destination_port"]] += 1


            while packet["timestamp"] - window[0]["timestamp"] > window_seconds:
                old_packet = window.popleft()
                old_port = old_packet["destination_port"]
                port_counts[old_port] -= 1
                if port_counts[old_port] == 0:
                    del port_counts[old_port]

            if len(port_counts) >= min_ports:
                findings.append({
                    "title": "Possible TCP port scan",
                    "severity": "medium",
                    "source_ip": source,
                    "destination_ip": destination,
                    "distinct_ports": len(port_counts),
                    "ports": sorted(port_counts),
                    "packet_numbers": [item["number"] for item in window],
                    "start_time": window[0]["time_utc"],
                    "end_time": window[-1]["time_utc"],
                    "rule": f"At least {min_ports} distinct TCP destination ports "
                            f"within {window_seconds} seconds using SYN attempts",
                    "note": "This pattern can also come from legitimate diagnostics "
                            "or monitoring. Investigate before claiming an attack.",
                })
                break

    return findings



def detect_nxdomain_bursts(packets, min_responses=4, window_seconds=10):

    if min_responses < 2 or window_seconds <=0:
        raise ValueError("Invalid Detection Thresholds")

    groups = defaultdict(list)

    for packet in packets:
        if packet["dns_type"] == "response" and packet["dns_rcode"] == 3:
            client_ip = packet["destination_ip"]

            if client_ip:
                groups[client_ip].append(packet)

    findings = []

    for client_ip, responses in groups.items():
        responses.sort(key=lambda packet: packet["timestamp"])
        window = deque()

        for packet in responses:
            window.append(packet)

            while packet["timestamp"] - window[0]["timestamp"] > window_seconds:
                window.popleft()

            if len(window) >= min_responses:
                findings.append(
                    {
                    "title": "DNS NXDOMAIN burst",
                    "severity": "low",
                    "client_ip": client_ip,
                    "count": len(window),
                    "packet_numbers": [item["number"] for item in window],
                    "start_time": window[0]["time_utc"],
                    "end_time": window[-1]["time_utc"],
                    "rule": f"At least {min_responses} NXDOMAIN responses "
                            f"within {window_seconds} seconds",
                    "note": "Could be typos, misconfiguration, or automated "
                            "DNS queries; not proof of malware.",
                    }
                )
                break
    return findings


def detect_rst_bursts(packets, min_resets=5, window_seconds=10):

    if min_resets < 2 or window_seconds <=0:
        raise ValueError("Invalid RST detection thresholds")

    groups = defaultdict(list)

    for packet in packets:
        flags = packet["tcp_flags"] or ""

        if "R" not in flags:
            continue

        source = packet["source_ip"]
        destination = packet["destination_ip"]

        if not source or not destination:
            continue

        pair = (source,destination)
        groups[pair].append(packet)

    findings=[]

    for (source, destination), resets in groups.items():
        resets.sort(key=lambda packet: packet["timestamp"])
        window = deque()

        for packet in resets:
            window.append(packet)

            while packet["timestamp"] - window[0]["timestamp"] > window_seconds:
                window.popleft()

            if len(window) >= min_resets:
                findings.append(
                    {
                    "title": "TCP RST burst",
                    "severity": "low",
                    "source_ip": source,
                    "destination_ip": destination,
                    "rst_count": len(window),
                    "packet_numbers": [item["number"] for item in window],
                    "start_time": window[0]["time_utc"],
                    "end_time": window[-1]["time_utc"],
                    "rule": f"At least {min_resets} TCP RST packets "
                            f"within {window_seconds} seconds",
                    "note": "Frequent resets may indicate connection "
                            "failures or unusual activity. Not proof "
                            "of an attack.",
                    }
                )
                break

    return findings


def detect_repeated_syn(packets, min_syn=5, window_seconds=10):

    if min_syn < 2 or window_seconds <=0:
        raise ValueError("Invalid SYN Detection Thresholds")

    groups = defaultdict(list)

    for packet in packets:
        flags = packet["tcp_flags"] or ""

        if "S" not in flags or "A" in flags:
            continue

        source = packet["source_ip"]
        destination = packet["destination_ip"]
        port = packet["destination_port"]

        if not source or not destination or port is None:
            continue

        key = (source,destination,port)
        groups[key].append(packet)

    findings = []

    for (source,destination,port), attempts in groups.items():
        attempts.sort(key=lambda packet: packet["timestamp"])
        window = deque()

        for packet in attempts:
            window.append(packet)

            while packet["timestamp"] - window[0]["timestamp"] > window_seconds:
                window.popleft()

            if len(window) >= min_syn:
                findings.append (
                    {
                    "title": "Repeated TCP SYN activity",
                    "severity": "low",
                    "source_ip": source,
                    "destination_ip": destination,
                    "target_port": port,
                    "syn_count": len(window),
                    "packet_numbers": [item["number"] for item in window],
                    "start_time": window[0]["time_utc"],
                    "end_time": window[-1]["time_utc"],
                    "rule": f"At least {min_syn} TCP SYN packets to the "
                            f"same destination port within {window_seconds} seconds",
                    "note": "Repeated SYN packets may be caused by retransmissions, "
                            "connection problems, or automated traffic. "
                            "This does not confirm a SYN flood.",
                    }
                )
                break
    return findings


def detect_host_sweeps(packets, min_hosts=5, window_seconds= 10):

    if min_hosts < 2 or window_seconds <=0:
        raise ValueError("Invalid Host Sweep Thresholds")

    groups = defaultdict(list)

    for packet in packets:
        flags = packet["tcp_flags"] or ""

        if "S" not in flags or "A" in flags:
            continue

        source = packet["source_ip"]
        destination = packet["destination_ip"]

        if not source or not destination:
            continue

        groups[source].append(packet)

    findings = []

    for source, attempts in groups.items():
        attempts.sort(key=lambda packet: packet["timestamp"])

        window = deque()
        host_counts = Counter()

        for packet in attempts:
            window.append(packet)

            destination = packet["destination_ip"]
            host_counts[destination] += 1

            while packet["timestamp"] - window[0]["timestamp"] > window_seconds:
                old_packet = window.popleft()
                old_host = old_packet["destination_ip"]

                host_counts[old_host] -= 1

                if host_counts[old_host] == 0:
                    del host_counts[old_host]

            if len(host_counts) >= min_hosts:
                findings.append({
                    "title": "Possible network host sweep",
                    "severity": "medium",
                    "source_ip": source,
                    "distinct_hosts": len(host_counts),
                    "destination_ips": sorted(host_counts),
                    "packet_numbers": [item["number"] for item in window],
                    "start_time": window[0]["time_utc"],
                    "end_time": window[-1]["time_utc"],
                    "rule": f"At least {min_hosts} different destination IPs "
                            f"contacted using TCP SYN within {window_seconds} seconds",
                    "note": "May indicate network reconnaissance or legitimate "
                            "monitoring. Investigate before concluding an attack.",
                })
                break

    return findings
