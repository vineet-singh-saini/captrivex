# Two-project comparison and interview plan

## How the projects fit together

CAPTRIVEX analyzes recorded network traffic after collection. WebSentry sends selected approved HTTP requests and interprets their responses. Together they demonstrate two layers of security work: packet-level investigation and application-level access/configuration testing.

| Topic | CAPTRIVEX | WebSentry |
| --- | --- | --- |
| Input | Offline PCAP file and CLI rule options | Target URL and YAML/JSON profile |
| Main external libraries | Scapy | Requests, Beautiful Soup, PyYAML, Jinja2 |
| Core record | Packet dictionary | Response object, then finding dictionary |
| Main logic | Counts and grouped time-window rules | Response observations and identity-policy comparisons |
| Evidence | Packet numbers, timestamps, counts and capture hash | Status/field comparisons and redacted response observations |
| Demo environment | Synthetic 200-packet capture | Fictional vulnerable/secured localhost server |
| Output | Terminal and JSON | Terminal summary, HTML and JSON |
| Local tests after review | 9 passed | 34 passed |
| Main uncertainty | Threshold matches do not prove malicious intent | Configured HTTP checks do not prove complete security or browser exploitability |
| Main scaling limit | Retains normalized packets and grouped lists | Full response bodies and limited sequential discovery |

## A combined one-minute introduction

“My portfolio includes two Python security projects. CAPTRIVEX analyzes offline captures using Scapy, summarizes protocols and applies five time-window patterns with packet evidence. WebSentry assesses selected approved HTTP endpoints, including headers, cookies, CORS and access comparisons across isolated test sessions.

“Both turn low-level observations into structured findings, keep evidence visible and have controlled fixtures and automated tests. I can trace how data moves through each project and explain the review fixes. Their limitations are explicit: a packet threshold is not proof of an attack, and a successful web check is not a complete penetration test.”

Adjust this pitch to your actual role, especially if implementation was assisted or based on earlier material. Explain what you implemented, integrated, debugged, reviewed and learned without inflating ownership.

## Concepts shared by both projects

**Separate responsibilities.** Input reading is separated from interpretation and reporting. In CAPTRIVEX a packet parser should not decide whether a burst is suspicious. In WebSentry the request client should enforce URL scope before a check interprets the body.

**Use a common data shape.** CAPTRIVEX normalizes supported fields into packet dictionaries. WebSentry centralizes finding fields. This keeps downstream code simpler, but the dictionaries still need validation and clear contracts.

**Distinguish observation from conclusion.** Five contacted ports is an observation; malicious scanning is a stronger interpretation. A missing CSP is an observation; demonstrated XSS is a different claim. Good security work explains what the evidence supports and what remains unknown.

**Test boundaries.** “At least five” requires an exact-five test. “Explicit true” needs strings and numeric lookalikes tested. “Same origin” needs different schemes/ports and external URL forms. Happy-path demos alone miss these defects.

**Protect evidence.** A capture hash helps compare file contents. Omitted credential values reduce report exposure. Neither is a universal guarantee: hashes need trusted handling, while redaction must consider paths and custom text too.

## Ten cross-project interview questions

### 1. What do both tools have in common?

They take an input, normalize or organize evidence, apply explicit conditions and produce structured output. Both favor small readable functions and synthetic demonstrations. Neither can infer every security truth from a single match or response.

### 2. Which is passive, and which sends traffic?

CAPTRIVEX reads existing files and does not transmit traffic in its analysis flow. WebSentry sends selected HTTP requests to an approved target. Its method restrictions reduce behavior but do not prove every endpoint has no side effects.

### 3. How would you debug a wrong result?

First reproduce it with a small fixture. Check the normalized input, the exact condition, and the output evidence in order. Reduce the case until the mistaken assumption is visible, then add a regression that fails before the correction and passes after it.

### 4. How do you avoid false positives?

CAPTRIVEX gives the exact threshold and possible benign explanations, but would need real labeled data and tuning for accuracy measurement. WebSentry uses explicit protected fields, policy expectations and positive controls. Both need context; dramatic wording is not evidence.

### 5. Why are the tests useful if the fixtures are synthetic?

They are reproducible and can target difficult boundaries precisely. They verify that the code implements its stated behavior. They do not replace diverse real-world evaluation or prove general security.

### 6. What is the difference between unit and integration testing here?

A unit test calls a filter/rule/check with a small controlled input. An integration test connects several parts: reading the real sample and exporting JSON, or starting the local app and scanning it through Requests. Both kinds are useful because correct isolated functions can still be connected incorrectly.

### 7. How would you explain a bug you fixed?

State the trigger, old behavior, expected behavior, cause and regression. For example: “The first packet was UDP, so a TCP filter returned empty even though later packets were TCP; return was inside the loop. Moving it outside and testing later matches fixed traversal.”

### 8. Which data structures were important?

CAPTRIVEX uses Counter, defaultdict and deque to group/count active events. WebSentry uses dictionaries for profiles/findings, a set for visited URLs and a deque for breadth-first discovery. Explain what each structure does in a concrete example instead of listing names.

### 9. What would production readiness require?

Stronger validation, bounded resource use, broader input/response fixtures, deployment-specific isolation, reliable error handling and operational testing. CAPTRIVEX also needs scalable state and measured detection behavior; WebSentry needs stronger network boundaries if offered as a service. These are future requirements, not completed features.

### 10. How do you handle an unfamiliar question?

State what the current implementation does, identify the missing evidence, and propose a small test or source check. For example: “The parser recognizes these IPv6 TCP/UDP examples; I would need an ICMPv6 fixture and an explicit branch before claiming support.” That is more defensible than guessing.

## A seven-day preparation schedule

| Day | Main work | Deliverable you should produce yourself |
| --- | --- | --- |
| 1 | Read both summaries, run both demos | Two 30-second voice explanations and one architecture sketch |
| 2 | CAPTRIVEX parser and analyzer | Explain three packet dictionaries and manually verify a small summary |
| 3 | CAPTRIVEX detection and tests | Trace a deque window and reproduce an exact-threshold test |
| 4 | WebSentry profile, scope, sessions and crawler | Trace one URL and one relative link, including a blocked case |
| 5 | WebSentry authentication, authorization and CORS | Explain Alice/Bob/admin cases and a false-positive condition |
| 6 | Reports, code reviews and exercises | Explain one fixed bug and one remaining limit per project |
| 7 | Timed mock interview and demos | Clear answers without memorized paragraphs; revisit weak areas |

If time is short, prioritize the full data flow, one detailed function per project, corrected bugs and honest limitations. If time is longer, implement one small improvement with a meaningful regression.

## A 45-minute mock interview

| Minutes | Activity | What a strong answer demonstrates |
| --- | --- | --- |
| 0–5 | Introduce both projects | Specific inputs, outputs, scope and your real contribution |
| 5–13 | CAPTRIVEX walkthrough | Packet dictionary, grouping, Counter/deque and evidence |
| 13–23 | WebSentry walkthrough | Shared client, positive controls, policy and report interpretation |
| 23–31 | Debugging exercise | Reproduce, identify cause, make focused correction and test |
| 31–38 | Design/limitations discussion | Resource use, false positives, honest claims and next steps |
| 38–45 | Short demonstrations and follow-ups | Working commands, expected results and concise explanations |

Suggested self-scoring: 30% accurate code understanding, 25% security reasoning, 20% debugging/testing, 15% clear communication and 10% reproducible demonstration. This is a study rubric, not an employer's official scoring scheme.

## Language to use and avoid

| Prefer a supported statement | Avoid an unsupported claim |
| --- | --- |
| “Five threshold-based patterns on offline captures” | “AI detects all network attacks” |
| “Policy-based comparisons on configured endpoints” | “Automatically finds every IDOR” |
| “Eight observations/findings in the vulnerable fixture” | “Eight exploitable vulnerabilities confirmed” |
| “Forty-three tests pass across the two projects locally” | “One hundred percent accurate and production ready” |
| “SHA-256 capture fingerprint” | “Encrypted forensic evidence” |
| “CORS reflection is a potential issue needing browser validation” | “CORS headers alone prove credential theft” |

## Before an interview

Know the actual repository structure and commands. Have local dependencies ready and reports already generated in case a demo environment is unavailable. Keep real credentials out of the screen. Most importantly, be able to explain a decision and its limitation in your own words; the detailed answers are a reference, not a script to recite.
