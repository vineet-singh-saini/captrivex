# Validation record

Reviewed on 13 December 2026 using Windows and Python 3.13.2. The following are actual local results; declared CI jobs are not local cross-platform verification.

| Package | Installed version used |
| --- | --- |
| scapy | 2.8.0 |
| pytest | 9.2.0 |

## Checks performed

`python -m pytest -q` completed with **9 passed**. For WebSentry the final invocation used `--basetemp reports/validation` to preserve fresh local demonstration outputs. Its temporary server tests required an environment permitting loopback sockets and child processes; the initial restricted run failed to reach the test server, while the permitted run passed.

CAPTRIVEX's tests cover full-list filtering, exact count/time boundaries, distinct ports/hosts, SYN-ACK exclusion, destination attribution, empty/malformed inputs, all five sample detectors, JSON output and the input overwrite guard.

WebSentry's tests cover scope, headers/cookies, actual vulnerable/secured lab comparisons, query/fixture-secret omission, strict acknowledgement, encoded-path rejection, relative links/forms, request safeguards, CORS interpretation, positive controls and HTML escaping.

## How to reproduce

```powershell
python -m pip install -r requirements-dev.txt
python -m pytest -q
```

The CI workflow declares Python 3.11 and 3.13 on Ubuntu and Windows. Its GitHub execution status is separate from these local results. Dependency files use version ranges, so a later fresh install can resolve newer compatible versions; this table records the versions actually checked rather than claiming a fully locked environment.

No throughput, memory benchmark, labeled detection-accuracy measurement, complete security audit, mutation test or coverage percentage was measured. See `CODE_REVIEW.md` for remaining gaps.
