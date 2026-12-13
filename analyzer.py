
from collections import Counter


def analyze_traffic(packets):

    protocols = Counter()
    sources = Counter()
    destinations = Counter()
    ports = Counter()
    domains = Counter()

    dns_queries = 0
    dns_responses = 0
    nxdomain_responses = 0
    syn_packets = 0
    rst_packets = 0
    total_bytes = 0
    icmp_echo_requests = 0
    icmp_echo_replies = 0

    arp_requests = 0
    arp_replies = 0



    for packet in packets:
        protocols[packet["protocol"]] += 1
        total_bytes += packet["size"]

        if packet["source_ip"]:
            sources[packet["source_ip"]] += 1
        if packet["destination_ip"]:
            destinations[packet["destination_ip"]] += 1
        if packet["destination_port"] is not None:
            ports[str(packet["destination_port"])] += 1

        if packet["dns_type"] == "query":
            dns_queries += 1
            if packet["dns_domain"]:
                domains[packet["dns_domain"]] += 1
        elif packet["dns_type"] == "response":
            dns_responses += 1
            if packet["dns_rcode"] == 3:
                nxdomain_responses += 1

        flags = packet["tcp_flags"] or ""
        if "S" in flags:
            syn_packets += 1
        if "R" in flags:
            rst_packets += 1

        if packet["protocol"] == "ICMP":
            if packet["icmp_type"] == 8:
                icmp_echo_requests += 1

            elif packet["icmp_type"] == 0:
                icmp_echo_replies += 1

        elif packet["protocol"] == "ARP":
            if packet["arp_op"] == 1:
                arp_requests += 1

            elif packet["arp_op"] == 2:
                arp_replies += 1


    timestamps = [packet["timestamp"] for packet in packets]
    duration = max(timestamps) - min(timestamps) if timestamps else 0

    return {
        "total_packets": len(packets),
        "total_bytes": total_bytes,
        "duration_seconds": round(duration, 3),
        "protocols": dict(protocols),
        "top_source_ips": dict(sources.most_common(5)),
        "top_destination_ips": dict(destinations.most_common(5)),
        "top_destination_ports": dict(ports.most_common(5)),
        "top_domains": dict(domains.most_common(5)),
        "dns_queries": dns_queries,
        "dns_responses": dns_responses,
        "nxdomain_responses": nxdomain_responses,
        "tcp_syn_packets": syn_packets,
        "tcp_rst_packets": rst_packets,
        "icmp_echo_requests": icmp_echo_requests,
        "icmp_echo_replies": icmp_echo_replies,
        "arp_requests": arp_requests,
        "arp_replies": arp_replies,
    }
