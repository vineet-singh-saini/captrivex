# Clickable source index

Generated from the reviewed Python syntax trees. Links identify definitions in this revision; line numbers may move after edits. Use the code walkthrough for explanations.

## `analyzer.py`

- [analyze_traffic](../analyzer.py#L5) — lines 5–89.

## `create_sample.py`

- [add](../create_sample.py#L24) — lines 24–26.
- [make_tcp](../create_sample.py#L29) — lines 29–32.
- [make_udp](../create_sample.py#L35) — lines 35–41.

## `detections.py`

- [detect_port_scans](../detections.py#L5) — lines 5–64.
- [detect_nxdomain_bursts](../detections.py#L68) — lines 68–111.
- [detect_rst_bursts](../detections.py#L114) — lines 114–168.
- [detect_repeated_syn](../detections.py#L171) — lines 171–226.
- [detect_host_sweeps](../detections.py#L229) — lines 229–290.

## `main.py`

- [print_banner](../main.py#L19) — lines 19–49. Display the CAPTRIVEX terminal startup banner.
- [filter_packets](../main.py#L53) — lines 53–60.
- [capture_hash](../main.py#L66) — lines 66–75.
- [print_counts](../main.py#L78) — lines 78–84.
- [inspect_packet](../main.py#L89) — lines 89–159.
- [print_traffic_summary](../main.py#L164) — lines 164–240.
- [heading](../main.py#L167) — lines 167–169.
- [print_table](../main.py#L171) — lines 171–180.
- [print_security_findings](../main.py#L246) — lines 246–327.
- [print_results](../main.py#L333) — lines 333–335.
- [main](../main.py#L340) — lines 340–429.

## `parser.py`

- [read_packets](../parser.py#L12) — lines 12–116.

## `tests/test_regressions.py`

- [record](../tests/test_regressions.py#L21) — lines 21–27.
- [test_filter_checks_all_packets_and_returns_empty_list](../tests/test_regressions.py#L30) — lines 30–34.
- [test_exact_count_threshold_and_window](../tests/test_regressions.py#L38) — lines 38–43.
- [test_rst_evidence_uses_each_groups_destination](../tests/test_regressions.py#L46) — lines 46–50.
- [test_port_scan_counts_distinct_ports_and_ignores_syn_ack](../tests/test_regressions.py#L53) — lines 53–60.
- [test_host_sweep_requires_distinct_hosts](../tests/test_regressions.py#L63) — lines 63–68.
- [test_empty_and_invalid_capture](../tests/test_regressions.py#L71) — lines 71–79.
- [test_synthetic_capture_exercises_all_five_detectors](../tests/test_regressions.py#L82) — lines 82–91.
- [test_cli_json_and_input_overwrite_guard](../tests/test_regressions.py#L94) — lines 94–107.
