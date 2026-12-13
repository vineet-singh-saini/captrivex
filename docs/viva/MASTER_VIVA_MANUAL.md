# CAPTRIVEX and WebSentry viva preparation manual

Prepared 13 December 2026. Detailed library reference, function-by-function explanations, dry runs and 400 answered viva questions. The separate Source Execution Companion reproduces and annotates every tracked Python file and the relevant configuration/template files.

# How to use this viva manual

This manual is for answering an examiner who points at your code and asks: “What does this line do, why did you use it, what happens next, and what if the input changes?” It covers the reviewed CAPTRIVEX and WebSentry V1 source in the private repositories. The source snapshot is identified in the coverage appendix. Examples use the synthetic capture and fictional localhost application.

Use three levels of preparation. First, learn a 20-second answer to each major question. Second, follow the explanation until you can trace the values yourself. Third, try the changed-input question without looking at the answer. You do not need to memorize every sentence. You do need to identify the relevant function, describe its input/output, and explain what evidence supports the result.

The question bank is deliberately broad: project selection, every production function, imported libraries, Python syntax, network/HTTP concepts, algorithms, outputs, errors, tests, review defects, modifications and examiner challenges. An examiner can invent further combinations, so use the reasoning patterns to handle unfamiliar follow-ups too.

## What you should be able to draw

For CAPTRIVEX: PCAP file -> Scapy packet -> normalized dictionary -> traffic counters and grouped time-window rules -> terminal/JSON evidence.

For WebSentry: URL/profile -> validation -> isolated sessions -> shared scoped request function -> header/cookie/CORS/discovery/access checks -> finding dictionaries -> HTML/JSON reports.

Be able to mark the boundary between observation and conclusion. “Five different ports were contacted” is observable. “This source is malicious” needs more context. “Bob received Alice's expected owner field” supports the configured access-policy failure. “The entire application is insecure” is broader than that evidence.

## Before explaining any function

Answer six things: who calls it; what each parameter means; which data it reads; which data or external state it changes; what it returns; and what makes it fail. For a security function, add a seventh: what the result does and does not prove.

## Python vocabulary used in the actual source

### Module, package, library and framework

A module is one importable Python file, such as `analyzer.py`. A package organizes modules, such as `core` or `checks`; their `__init__.py` files mark ordinary packages here. A library supplies reusable behavior, such as Scapy or Requests. Neither project uses a large web application framework: WebSentry's lab uses Python's standard HTTP server, and its scanner is a CLI.

`import json` binds the module name, so calls are written `json.dumps(...)`. `from pathlib import Path` binds one exported name directly, so calls are written `Path(...)`. Imported definitions are not the same thing as application functions you wrote. Python normally executes a module's top-level code on its first import in a process and caches the module in `sys.modules`.

### Variables, values and types

A variable name refers to an object. `packets = []` creates a list and binds a name to it; it does not reserve a fixed C-style array. `record['protocol']` looks up a dictionary value by its key. Lists retain ordered elements, dictionaries associate keys with values, tuples group fixed positional values, and sets represent unique hashable values.

Strings such as `"TCP"` are text. Capture bytes and HTTP wire output use bytes. Numeric counts are integers; timestamps and configurable windows are generally floats. `None` represents a missing/not-applicable value. Booleans are `True` and `False`. An empty list and an absent value are different objects even though both are falsy in a condition.

### Mutable objects and shared state

Lists and dictionaries can change in place. `state['requests'] += 1` changes the shared dictionary the caller passed; the caller sees the updated count. `sessions['alice']` retrieves the same Session object stored during construction. Passing an object to a function does not automatically create a deep copy.

`filtered.append(packet)` stores a reference to the existing packet dictionary. The filtered list is new, but its dictionaries are shared with the original list. The current filter does not mutate those records. If a future function changed a field through the filtered list, the original list would observe the same changed dictionary.

### Equality, identity and truthiness

`==` compares values according to the object's equality behavior. `is` compares object identity. `x is None` checks the single absence object; `ack is True` deliberately requires the literal boolean object. The number `1 == True` is true, while `1 is True` is false. This distinction explains WebSentry's strict acknowledgement fix.

`if text` asks whether the value is truthy. Nonempty `"false"` is truthy because Python does not interpret its English meaning. `flags = packet['tcp_flags'] or ''` supplies an empty string when the field is missing/None so that membership checks can run. Be careful: using `x or default` also replaces legitimate falsy values such as numeric zero.

### Control flow

`if` chooses a branch, `elif` tries an alternative when previous branches failed, and independent `if` statements can all run. This is why DNS metadata can be added after the transport-classification branch: a UDP packet can also carry DNS information.

`for` processes an iterable. `while` repeats while a condition remains true. `continue` skips the rest of the current iteration, `break` stops the nearest loop, and `return` exits the entire current function. Moving a return by one indentation level changed CAPTRIVEX from inspecting one packet to inspecting the complete list.

### Function calls, parameters and defaults

In `fetch(..., identity='anonymous', method='GET', headers=None)`, the last three values are defaults used when callers omit arguments. Keyword arguments make the caller's intent clear. Defaults are evaluated when the function is defined; using `None` for an optional object avoids unintentionally sharing one mutable default dictionary between calls.

`findings, errors = check_cors(...)` unpacks the returned two-element tuple into two names. `for (source, destination), attempts in groups.items()` unpacks each dictionary key/value pair, then the tuple key. A wrong variable spelling can leave a different old name in scope, which explains the reset-attribution defect.

### Comprehensions, generators and lambdas

`[p['timestamp'] for p in packets]` builds a list immediately. `(path, 0) for path in start_paths` is a generator expression consumed by the deque constructor. `any(...)` can stop on its first truthy item; `all(...)` can stop on its first falsy item. These avoid manually writing some loops, but nested expressions still need explanation.

`lambda packet: packet['timestamp']` is a small unnamed function used as a sort key. It tells sorting which value to compare. It does not call the detector or modify the timestamp. Sorting a group list changes that group's list order; it does not reorder the original full capture list.

### Exceptions and cleanup

`raise ValueError(...)` rejects invalid values explicitly. `try/except` handles selected failures; unlisted exception types continue outward. `finally` runs on ordinary completion, return, or exception through that block and is used to close sessions. A `with` block calls a context manager's enter/exit behavior to release a file/reader.

`raise ValueError(...) from error` keeps the cause chain for diagnosis. `from None` suppresses showing a previous exception as context. A broad error message that omits credentials can reduce accidental exposure, but it can also make debugging less specific. Good code preserves useful diagnostic information without printing secrets.

### Strings and formatting

An f-string evaluates expressions inside braces. `:02` pads a number with zeros to at least two positions, `:<30` left-aligns a value in a field, `:>8` right-aligns, `:5.1f` formats a decimal with one digit after the point, and `:,` adds grouping separators. These change display, not the stored measurement.

`'=' * 50` repeats a string. `', '.join(map(str, ports))` converts numeric ports to strings and joins them; join itself requires strings. A raw string prefix such as `r'''...'''` keeps most backslashes literal, useful in ASCII art. An escape sequence such as `\033[96m` is an ANSI terminal color code, not a network packet field.

### JSON, YAML and serialization

Serialization converts structured data into a representation that can be stored or transmitted. `json.dumps` returns JSON text; `json.load` reads JSON from an open file. JSON object keys are strings, while Python dictionaries can use more key types. `indent=2` improves readability and `ensure_ascii=False` preserves Unicode text directly before UTF-8 encoding.

YAML is convenient for profiles, but indentation and value types matter. A safe loader avoids arbitrary Python object construction; it does not prove the resulting configuration has the required schema. A profile can be syntactically valid YAML and still be wrong for the scanner.

### Complexity in plain language

O(N) means work grows roughly in proportion to the number of items. O(N log N) describes typical comparison sorting growth. O(1) means a particular operation's cost is treated as independent of input size under the stated model; it does not mean zero time. A deque's efficient front removal does not make a pipeline memory-efficient if it still stores all input records.

## Library and API reference

### `argparse` — command-line arguments

This standard-library module turns command-line strings into named values. `ArgumentParser(description=...)` creates the parser. `add_argument` declares a positional input or optional flag; `type=Path`, `type=int` and `type=float` convert values. `action='store_true'` makes a presence/absence flag. `choices` restricts accepted values, and `required=True` makes an option/subcommand mandatory. `parse_args()` reads the command line and produces a Namespace accessed as `args.capture`, `args.url`, and so on.

`cli.error(message)` prints usage and exits with an argument error. CAPTRIVEX uses this for invalid thresholds and an obvious input/output collision. WebSentry uses `add_subparsers` so `scan` is a named command. `argparse` does not authenticate a user, read packets, send HTTP requests, or validate the complete YAML profile.

### `pathlib.Path` — filesystem paths

`Path` represents paths with operations such as `/` joining, `is_file`, `open`, `resolve`, `parent`, `name`, `mkdir`, `read_text` and `write_text`. `resolve()` makes an absolute resolved path suitable for the equality guard, but equality does not catch every filesystem alias. `mkdir(parents=True, exist_ok=True)` creates missing parent folders and accepts an already-existing directory. `__file__` identifies the current module file, making fixture/template locations independent of the current shell folder where that code uses it.

Do not confuse Path's `/` joining with Scapy's packet-layer `/` operator; classes can give the same symbol different behavior. A Path object also is not an open file: `open()` obtains the file resource.

### `hashlib` — capture fingerprint

`hashlib.sha256()` creates an incremental digest object. `update(chunk)` incorporates the next bytes, and `hexdigest()` represents the final digest using hexadecimal characters. CAPTRIVEX hashes chunks of 1,048,576 bytes so hashing does not require a separate complete byte buffer. SHA-256 has a 256-bit output, hence 64 hexadecimal digits. It is a one-way digest, not reversible encryption and not proof of who collected a capture.

### `json` — structured input and reports

CAPTRIVEX uses it for JSON export. WebSentry uses it for JSON profiles, response fixtures, lab responses and report files. A Requests response's `.json()` method is supplied by Requests, not by calling `json.load` on the response directly. Parsing succeeds for JSON arrays too, so the access helpers also check that parsed data is a dictionary before looking up a field.

### `sys`, `textwrap`, `traceback`

`sys` exposes interpreter/process details. It is currently imported but unused in CAPTRIVEX's production `main.py`; in tests `sys.executable` ensures child processes use the current Python. `textwrap.fill` wraps rule and note prose to a terminal width, with chosen initial/subsequent indentation. `traceback.print_exc()` prints the active exception traceback; CAPTRIVEX currently uses it for handled processing errors. These modules do not contribute detection logic.

### `datetime` and `timezone`

`datetime.fromtimestamp(value, timezone.utc)` turns a Unix timestamp into an aware UTC datetime. `isoformat(timespec='microseconds')` gives a consistent timestamp string. WebSentry uses `datetime.now(timezone.utc).strftime(...)` to label report creation. Capture event time and report-generation time are different measurements. UTC avoids ambiguity from a local time zone, while display formatting does not add precision the original capture lacked.

### `Counter`, `defaultdict`, `deque`

Counter is a dictionary-like counting container: increment `counter[key]`, retrieve common entries with `most_common(5)`, or inspect how many distinct keys remain with `len(counter)`. A zero-valued key remains a key unless removed; CAPTRIVEX explicitly deletes it when its active count becomes zero.

`defaultdict(list)` supplies a new list for a missing accessed key, allowing `groups[key].append(packet)` without first initializing the group. Pass the factory `list`, not one shared list object. Group keys are tuples or IP strings, which are hashable.

A deque efficiently appends at one end and removes from the other using `popleft`. Detectors use it for a time window; the crawler uses it for a queue of work. Same container, different invariant: detectors keep a time interval, while the crawler processes breadth-first URL/depth pairs. [Python's collections reference](https://docs.python.org/3.13/library/collections.html) documents these APIs.

### Scapy: `PcapReader`, `wrpcap`, `Scapy_Exception`

`PcapReader` iterates decoded packets from a capture and works as a context manager. The application then stores the extracted records, so its overall analysis is not streaming even though reading is iterative. `wrpcap` writes constructed packets to a capture file. `Scapy_Exception` is one relevant library exception class caught by the parser. Neither `PcapReader` nor `wrpcap` sends the constructed fixture onto a network. [Scapy utility APIs](https://scapy.readthedocs.io/en/stable/api/scapy.utils.html) describe these reader/writer operations.

### Scapy: packet classes and fields

`Ether` represents an Ethernet frame with source/destination MAC addresses. `IP` represents IPv4 and `IPv6` represents IPv6. `TCP` supplies ports and flags, `UDP` supplies ports, `ICMP` covers the ICMPv4 examples, and `ARP` supplies operation, protocol addresses and hardware addresses. `Raw(load=...)` adds uninterpreted payload bytes.

`DNS` is a DNS message, `DNSQR` a question record and `DNSRR` a resource record used for the answer example. In the generator, `qr=0` is a query, `qr=1` a response, and `rcode=3` the non-existent-name response code. `qname` identifies the queried name, `qtype='A'` asks for an IPv4 address, and `rdata` holds the example answer's data. `rd` and `ra` are recursion-related header flags; setting them in a fixture does not perform recursive resolution.

`packet.haslayer(TCP)` checks layer presence. `packet[TCP]` obtains that layer; `.sport`, `.dport`, `.flags`, `.src` and `.dst` expose fields appropriate to the class. `len(packet)` measures the current serialized packet representation. The `/` operator composes Scapy protocol layers in expressions such as `Ether()/IP()/TCP()`. The fixture assigns `packet.time`; that sets capture metadata and does not wait in real time.

### Requests: sessions, responses and exceptions

`requests.Session()` maintains cookies, default headers and pooled connections across calls. `session.cookies.set` supplies a configured cookie and `session.headers[name] = value` supplies default headers. `session.request(method, url, ...)` returns a Response or raises a request-related exception. Separate sessions maintain separate cookie jars; they do not themselves prove that two configured tokens belong to different people.

A Response exposes `status_code`, `headers`, `url`, `text`, `raw` and `.json()`. `headers` is case-insensitive in a real Requests response. `.text` is decoded text; raw network bytes are a different representation. `requests.RequestException` catches a family of transport failures. `timeout=(3, 7)` configures connect/read waits and `allow_redirects=False` suppresses automatic subsequent requests. Neither value sets a whole-scan deadline or a response-byte limit. [Requests' advanced guide](https://requests.readthedocs.io/en/stable/user/advanced/) explains the client behavior.

### `os` and `time`

`os.getenv(name)` reads an environment variable so a real test cookie can be provided without writing its value into YAML. Environment variables are not encrypted storage and can still be exposed by the surrounding environment. `time.sleep(delay)` pauses between request attempts or while a test waits for a server. It is rate spacing, not a concurrency-safe shared throttle or a precise real-time scheduler.

### URL utilities

`urlsplit` separates URL components. `.hostname` excludes the port while `.netloc` retains the authority representation. Accessing `.port` can raise ValueError for invalid ports. `urlunsplit` rebuilds a URL from components. `urljoin` applies URL-reference resolution and can replace the origin, so the joined result must be checked. `unquote` percent-decodes once; repeated decoding by different components is a source of ambiguity. `parse_qs` parses query values into lists; WebSentry stores only its keys, and its default behavior omits blank-value fields.

### Beautiful Soup

`BeautifulSoup(response.text, 'html.parser')` builds an HTML parse tree. `find_all('a', href=True)` selects anchors that have an href; `find_all('form')` selects forms. A Tag's `.get` retrieves an optional attribute; bracket access assumes the attribute exists. The crawler inventories names with `find_all(['input', 'select', 'textarea'])`. This parser does not execute JavaScript, click buttons, submit forms, or enforce browser security policies.

### PyYAML

`yaml.safe_load` produces ordinary Python data from the profile. `yaml.YAMLError` is caught by the CLI for YAML parsing failures. YAML `true` and YAML `"true"` are not the same type under this loader; that difference matters for the literal acknowledgement. No complete nested schema validator currently exists in the scanner.

### `SimpleCookie`, `CookieError`, `getattr`, `hasattr`

`SimpleCookie()` parses cookie header text into cookie objects and attributes. `CookieError` represents relevant parsing problems. The cookie helper probes optional `response.raw.headers.getlist` support using `getattr` and `hasattr`, so it can preserve separate Set-Cookie lines when available. `getattr(object, name, default)` returns a default if that attribute is absent; it does not validate the header's meaning. A merged Set-Cookie fallback can be less reliable for multiple headers.

### Jinja2

`Environment` holds rendering configuration. `FileSystemLoader` finds the HTML template under `reporting/templates`. `select_autoescape(['html', 'xml'])` selects escaping for those template extensions. `get_template('report.html')` loads it and `template.render(report=report)` passes the report dictionary under the name `report`. Autoescaping prevents inserted text from becoming active markup; it does not remove sensitive values from readable output.

### Python HTTP server classes

`BaseHTTPRequestHandler` provides HTTP request parsing and dispatch to methods such as `do_GET`. `ThreadingHTTPServer` accepts connections and handles them using threads. The lab overrides methods and uses `send_response`, `send_header`, `end_headers` and `wfile.write` to construct responses. `self` refers to the current handler object, while `DemoHandler.secure_mode` is a class-level setting shared by the handler instances. This simple fixture is not a production web framework or hardened server.

### Test-only imports

`pytest` discovers `test_...` functions, parametrizes cases and provides fixtures such as `tmp_path` and `monkeypatch`. `pytest.raises` checks expected exceptions. `subprocess.run` executes a child and waits for a result; `Popen` starts a process that tests manage later. `socket` chooses a temporary loopback port and probes readiness. `copy.deepcopy` makes independent nested profile data. These support verification; none is a production attack detector.

## Common viva traps before project details

Do not call a library's capabilities your application's implemented features. Scapy can send packets, but this project does not. Requests can POST, but the shared WebSentry wrapper rejects it. A lab route can be vulnerable while the scanner correctly classifies only part of that behavior.

Do not turn display into analysis. CAPTRIVEX's cyan bars are not detection scores, and its protocol filter does not restrict JSON evidence. WebSentry's HTML is a saved report, not a running frontend. A report's `confirmed` label is conditional on the supplied expected policy, not an independently audited business rule.

Do not equate tests with universal correctness. Explain exactly what a fixture triggers, which boundary is asserted, and which untested cases remain. An answer that identifies the limitation and proposes a precise test is stronger than an unsupported guarantee.


# CAPTRIVEX: defend every stage of the code

## Project opening answer

“CAPTRIVEX is an offline Python network-forensics CLI. Scapy reads an existing capture, the parser creates packet dictionaries, an analyzer produces statistics, and five grouped time-window rules produce investigation leads. The interface can display packets or export JSON with evidence and a capture fingerprint. My demonstration uses 200 locally constructed packets; no live capture or packet transmission is part of the application flow.”

If asked why this project matters, explain that manually inspecting raw packets is time-consuming and that a traceable summary helps an analyst decide where to investigate. If asked about novelty, say it is a focused implementation and learning project; do not claim it replaces Wireshark, Zeek, Suricata or a production forensic suite.

## Repository and calling relationships

`main.py` imports three analysis areas. `parser.py` is the only production analysis module that needs Scapy packet objects. `analyzer.py` and `detections.py` work with ordinary dictionaries. That separation allows direct rule tests using tiny synthetic records. `create_sample.py` constructs the fixture; the CLI does not call it automatically.

Calling order is important. Even if you request one packet with `--packet`, the program continues through summary/detection computation afterward. Even if you select `--protocol TCP`, summary/detection/JSON operate on the full packet list. The filter is applied to the display list, not fed back into the analysis pipeline.

## Function: `read_packets(file_path)` in `parser.py`

**Called by:** `main`, and direct parser/integration tests. **Input:** a path string or Path-like input accepted by `Path`. **Output:** a list of dictionaries, one per decoded packet. **Side effects:** reads a local file; it does not send packets. **Failures:** missing file raises FileNotFoundError before reader creation; selected Scapy/file/EOF/value failures are wrapped as ValueError.

### Path and reader setup

`file_path = Path(file_path)` normalizes the interface so `.is_file()` can be called. It does not verify the capture format. `records = []` is the accumulation list. The outer `try` protects reading/extraction. `with PcapReader(str(file_path)) as capture` asks Scapy to open the file and ensures the reader is closed when that block exits.

`enumerate(capture, start=1)` yields `(number, packet)`. The number is the position in the capture reader, not a TCP sequence number, an IP identification field, or a network-global identifier. A later finding can refer to packet number 17 to help the analyst return to that capture position.

### Timestamp and record construction

`float(packet.time)` converts the capture timestamp to a standard numeric form usable in subtraction/sorting. The UTC string uses an aware datetime and microsecond formatting. A float conversion can lose some submicrosecond or large-value precision, so the formatting is not a guarantee that all original timestamp precision is retained.

Every record starts with `protocol='OTHER'`, `None` for optional fields, and general number/time/size data. This means an unsupported packet still contributes to packet and byte totals. It also means the analyzer can look up expected keys without using `.get` everywhere, assuming the parser's schema is respected.

### Full packet field dictionary

| Field | Meaning, type and important detail |
| --- | --- |
| `number` | Integer position assigned by the reader, starting at one |
| `timestamp` | Float seconds used for sorting and window comparisons |
| `time_utc` | UTC text used for human-readable evidence |
| `size` | Length of the decoded packet's byte representation; not total PCAP file size |
| `source_ip`, `destination_ip` | IPv4/IPv6 address text, or None when no recognized IP layer |
| `protocol` | One category: TCP, UDP, ICMP, ARP or OTHER |
| `source_port`, `destination_port` | Integer TCP/UDP ports, otherwise None |
| `tcp_flags` | Scapy flag string such as S, SA or RA, otherwise None |
| `icmp_type`, `icmp_code` | ICMPv4 message identifiers, otherwise None |
| `arp_op` | ARP operation such as one/request or two/reply |
| `arp_sender_ip`, `arp_target_ip` | ARP protocol addresses kept separate from IP-layer fields |
| `arp_sender_mac`, `arp_target_mac` | ARP hardware addresses |
| `dns_type` | query, response, or None |
| `dns_domain` | First question's normalized name, when available |
| `dns_rcode` | Response code for DNS replies, otherwise None |

### Layer branches

IPv4 and IPv6 use an `if/elif` pair, so the first recognized branch supplies the generic addresses. TCP/UDP/ICMP/ARP use another `if/elif` chain to choose one category. A packet with multiple nested network layers is not fully modeled; the code takes the selected Scapy layer lookup results rather than reconstructing tunnel contexts.

TCP fields use `int` for ports and `str` for flags, keeping report data simple. ICMPv4 extracts type/code. ARP does not fill the generic IP-layer fields, so an ARP sender is not automatically counted in `top_source_ips`; ARP-specific details remain available for inspection.

### DNS branch in minute detail

The DNS check is independent of transport classification. `dns.qr == 1` identifies a response; other values follow the query branch. Only replies get a response code. If a question section exists, the parser selects its first question, supporting the representation check for list versus a direct question-like value in this code.

`qname` can be bytes. `.decode('ascii', errors='replace')` converts it to text and replaces invalid bytes rather than crashing. `.rstrip('.')` removes final dot characters and `.lower()` normalizes case for counting. This does not implement full internationalized-domain-name policy or parse every question/answer. An absent question leaves `dns_domain=None` even if other DNS metadata exists.

`records.append(record)` occurs after these branches, so a packet is recorded once, not once per detected layer. On success, `return records` runs after the reader is closed.

**Examiner challenge:** “Is using PcapReader enough to make it low-memory?” **Answer:** “No. The reader iterates, but I append all records and the detectors build grouped lists. The whole pipeline remains proportional to input size in memory.”

## Function: `analyze_traffic(packets)` in `analyzer.py`

**Input:** the parser's complete list, not raw Scapy packets. **Output:** one summary dictionary. **Mutation:** local Counters and integers; original packet records are read. **Complexity:** one main pass plus timestamp collection and top-count selection, with memory for distinct keys and the timestamp list.

Five Counters count protocol labels, source IPs, destination IPs, destination ports and queried domains. `counter[key] += 1` works for a new key because Counter treats a missing count as zero. Additional integers track DNS queries/replies, NXDOMAIN, SYN/RST, bytes, echo requests/replies and ARP requests/replies.

The source/destination checks skip absent generic IPs. The port check uses `is not None`, preserving numeric zero. Destination ports become strings so JSON summary keys have a stable representation. The top-port summary aggregates TCP and UDP destination-port numbers together; it does not label each transport separately.

DNS query names are counted only for query records. Counting replies as additional queries would double-count ordinary successful exchanges. An NXDOMAIN reply increments both DNS-response count and the NXDOMAIN subset count. `rcode == 3` is the specific failure code used by the rule.

`flags = ... or ''` makes absent flags safe for membership checks. The summary increments SYN when `S` appears anywhere, so `SA` counts. Detection of initial attempts is stricter and rejects `A`. RST includes both `R` and `RA`; each record increments the count at most once in that condition.

The protocol branch checks ICMP type eight/request and zero/reply, then ARP operation one/request and two/reply. Other types/operations still count as ICMP/ARP protocol packets without entering those selected subcounts.

`timestamps` is a list comprehension. `max - min` gives the timestamp span even if input order is shuffled. For zero records, it returns zero without calling max/min on an empty list. `round(duration, 3)` changes the reported decimal precision. One packet also has span zero, which does not mean no packet existed.

`most_common(5)` returns at most five key/count pairs. A small fixture can have fewer. Equal-count ordering is not a measured ranking of risk: it follows Counter behavior, and a top talker is not automatically suspicious. Conversion with `dict(...)` makes an ordinary serializable mapping.

### Verified summary arithmetic

TCP: 6 port-scan SYNs + 6 resets + 6 repeated SYNs + 6 sweep SYNs + 30 normal handshake packets + 10 IPv6 TCP packets = 64.

UDP: 6 NXDOMAIN replies + 40 successful query/reply packets + 10 ordinary IPv4 UDP + 10 IPv6 UDP = 66. ICMP = 40; ARP = 30; total = 200. SYN-bearing packets = 6 + 6 + 6 + 20 from ten three-way handshakes + 10 IPv6 SYN/SYN-ACK packets = 48. Initial SYN attempts counted by the relevant rules exclude those SYN-ACK replies.

## Shared detector algorithm before individual functions

Every rule validates its numerical minimum/window, selects relevant records, groups them, sorts each group's list, then walks forward with a deque. The grouping key expresses what the rule considers one activity source or connection relationship.

The window invariant is: after trimming, every remaining event is no more than `window_seconds` older than the newest event. Because a current packet has just been appended and the validated window is positive, the window retains at least that current packet for ordinary finite timestamps. The code relies on sensible finite timestamp/window values; NaN and infinity deserve explicit validation.

Each relevant event enters once and is removed at most once in the deque pass. Sorting dominates at up to O(N log N). Separate detector calls repeat grouping/sorting for their selected subsets. `break` after a match ends only that group's event loop; the outer group loop still examines other groups.

## Function: `detect_port_scans(packets, min_ports=5, window_seconds=10)`

**Selection:** SYN flag present and ACK absent, both generic IPs present and destination port not None. **Group:** `(source_ip, destination_ip)`. **Trigger:** number of distinct active destination ports is at least the minimum. **Return:** list of first-trigger finding dictionaries, at most one per group.

`is_syn_attempt` is a boolean intermediate that names the condition. The `continue` checks discard irrelevant records early. `pair` is a tuple, suitable as a dictionary key. `groups[pair].append(packet)` stores a reference in that pair's list.

After sorting, every append increments that port's active packet count. When an old packet expires, its port count is decremented. Only a zero count removes the key. `len(port_counts)` therefore measures distinct active ports, while `len(window)` measures active packets; these numbers are not interchangeable.

The finding copies current evidence numbers, sorted distinct ports and the oldest/newest timestamps. `sorted(port_counts)` sorts keys, not counts. A list comprehension gathers packet numbers in timestamp order; it need not be numeric capture order for an out-of-order capture.

### Dry run: duplicates and expiry

| New event | Active ports/events after expiry | Counter state | Trigger with minimum 3? |
| --- | --- | --- | --- |
| t=0, port 80 | 80 | 80:1 | No |
| t=1, port 80 | 80,80 | 80:2 | No |
| t=2, port 443 | 80,80,443 | 80:2,443:1 | No |
| t=10.5, port 22 | 80 at t=1,443,22 | 80:1,443:1,22:1 | Yes |

The first port-80 event expires because 10.5−0 exceeds ten. The second remains because 10.5−1 is 9.5. A naïve set/discard approach would incorrectly remove port 80 entirely. At the default threshold five, the supplied sample triggers with packets 1–5, not all six sample attempts.

**Changed input:** five duplicate destination ports do not trigger; five distinct ports with SYN-ACK flags do not trigger; five distinct initial SYN ports outside one window do not trigger. Slow scans, other TCP scan styles and UDP scans are outside this particular rule.

## Function: `detect_nxdomain_bursts(packets, min_responses=4, window_seconds=10)`

**Selection:** DNS response and rcode three. **Group:** response destination/client IP. **Trigger:** at least four response records in ten seconds by default. **Return:** first-trigger findings per client, with count and packet evidence.

There is no distinct-domain counter. Four replies concerning one name can meet the threshold. The code does not verify that each reply has a corresponding recorded query or that the resolver is authentic. It measures an observed failure pattern in the available capture.

In the sample, packets 7–12 are six failed replies to `192.0.2.40`; the first four trigger. A missing destination IP prevents grouping. Normal successful replies with rcode zero are ignored by this rule but remain in traffic statistics.

**Examiner challenge:** “Why not group by DNS source?” **Answer:** “The resolver sends failures to clients. Grouping by receiving client associates a burst with the client doing the lookups; grouping all clients under a busy resolver would answer a different question.”

## Function: `detect_rst_bursts(packets, min_resets=5, window_seconds=10)`

**Selection:** `R` present in flags, both IPs present. **Group:** directional `(source, destination)` pair. **Trigger:** five or more resets in the window. **Evidence:** `rst_count`, peer addresses, packet numbers and times.

Direction matters: A→B and B→A form separate groups. The rule does not count distinct destination ports and does not establish the cause of resets. Resets can occur during normal refused/aborted connections. The severity/note expresses a low-priority lead rather than a confirmed attack.

Two reviewed defects are particularly useful viva material. The original `>` threshold contradicted “at least five.” The original group unpacking used a misspelled destination name but reported a different stale variable. Correct code binds the destination from the current tuple. A one-group sample could hide that attribution defect, which is why the regression uses two groups.

## Function: `detect_repeated_syn(packets, min_syn=5, window_seconds=10)`

**Selection:** SYN without ACK and valid source/destination/port. **Group:** `(source, destination, destination_port)`. **Trigger:** at least five active attempts to that service. Source port is not part of the key, so new client ephemeral ports still contribute.

The rule counts attempts, not distinct ports. Five attempts to one service can trigger this rule while failing the port-scan rule. Conversely, attempts to five different services can trigger port scanning without reaching five attempts in any one repeated-SYN group.

Repeated initial SYNs may be retransmissions, a down server, filtering or automation. This code does not correlate each attempt with a completed handshake, maintain sequence-number state, or prove a SYN flood. The exact-five review correction is tested alongside the reset rule using pytest parametrization.

## Function: `detect_host_sweeps(packets, min_hosts=5, window_seconds=10)`

**Selection:** SYN without ACK and both IPs. **Group:** source IP. **Trigger:** at least five distinct destination IPs in the active window. Destination port need not be identical across hosts; source/destination-port selection differs from the port-scan rule.

`host_counts` plays the same duplicate-expiry role as `port_counts`. A thousand packets to one host still count as one distinct host. The finding contains the source, distinct host count, sorted destination list and first-window evidence. IPv4 and IPv6 address strings can be keys; the logic does not model subnets, NAT users or address ownership.

## Function: `filter_packets(packets, protocol=None)` in `main.py`

**Purpose:** build the display subset. **Input:** list of packet dictionaries and an optional exact category. **Output:** new list of references. **Mutation:** none to records. **Empty case:** always `[]`, not None.

The loop condition uses short-circuit OR: if protocol is None, it accepts every record without needing equality. Otherwise category must match. CLI parsing uppercases user text before it reaches the function. A direct function caller passing lowercase `tcp` does not receive that automatic conversion.

The corrected return is outside the loop. To explain the defect, use `[UDP,TCP,TCP]` filtered by TCP: old logic stopped on UDP and returned empty; current logic reaches the two later matches. With no filter, old logic returned only one record. With no packets, an inside-loop return was never reached and the function implicitly returned None.

## Function: `capture_hash(file_path)`

**Input:** a Path with an `.open` method, supplied by argparse in normal use. **Output:** 64 hex characters. **Side effect:** reads the file again. The loop exits on `b''`, the end-of-file result, not on a line break. A capture containing zero bytes is not an EOF marker inside a nonempty chunk.

The function hashes original file bytes, not the JSON-normalized records. A serialization change to JSON does not change a capture's digest. Conversely, changing a capture's file metadata/bytes can change the file digest even when a chosen summary remains the same. Export-time hashing also leaves a possible change-during-analysis window; stronger forensic handling would tie analysis to an immutable copy or before/after checks.

## Presentation functions and every important format choice

### `print_banner()`

No parameters, no useful return value: it implicitly returns None after printing. It uses a raw multiline ASCII logo, repeated separators and ANSI colors. `AUTHOR` and version text are display constants. Removing the banner should not change parser or detector results.

### `print_counts(title, counts)`

Takes a title and mapping, prints an empty message or aligned key/count rows, and returns None. It remains unused by the active main path. Identifying unused code is a valid review observation; do not pretend every defined function is executed in a sample run.

### `inspect_packet(packet)`

Takes one normalized record and prints general metadata, then conditional details. `or 'N/A'` supplies display text for missing generic addresses. TCP/UDP receive ports, TCP receives flags, DNS-capable records receive DNS details, ICMPv4 receives a named type using `dict.get`, and ARP gets an operation label through a nested conditional expression. Nothing is decoded from raw bytes here; that happened in the parser.

### `print_traffic_summary(summary)` and its nested helpers

`total` supplies the percentage denominator. Nested `heading(number,title)` prints section labels; `print_table(number,title,data,column='ADDRESS')` prints common mapping layouts, with `column='PORT'` or `'DOMAIN'` when appropriate. Its early return applies only to the nested helper on empty data, not the outer summary function.

`filled = round(percentage / 5)` maps the percentage to roughly twenty positions. `'#' * filled + '.' * (20 - filled)` builds a textual bar. Rounding can make displayed bar proportions approximate, and it is unrelated to rule confidence. Summary `.get(...,0)` calls for ICMP/ARP counters provide a defensive display default.

### `print_security_findings(findings)`

Prints total count and returns early if empty. Each finding has a general title/severity, while optional-key checks decide which source, destination, client, count or target list is available. `map(str, ...)` and join display lists cleanly. Packet evidence and times are printed before the wrapped rule/note. `textwrap.fill(width=65, initial_indent=..., subsequent_indent=...)` improves reading without changing stored strings.

### `print_results(summary, findings)`

A small wrapper calling the two printers. It combines presentation only; it does not rerun parsing or analysis. The function returns None. This is a useful example of composition: a function can coordinate other functions rather than contain all logic itself.

## Function: `main()` in full execution order

1. Build argparse declarations. `capture` becomes Path; `--json` becomes Path; `--packet` becomes int; `--min-ports` int; `--window` float; protocol text is uppercased and restricted.
2. Parse arguments, then print the banner. Invalid argparse input can exit before the banner.
3. Reject port minima below two or nonpositive windows. This does not yet reject every NaN/infinite numeric case.
4. Reject a JSON path resolving to the same path as the capture. This catches a common collision, not all aliases/hard links.
5. Read all records within a processing try block.
6. If `--packet` was supplied, require one through len(packets), then index with N−1 and inspect it.
7. Calculate full traffic summary and call all five detectors. Only the port detector receives CLI minimum/window arguments; the other four use their function defaults.
8. Create the filtered display list.
9. Print summary/findings only when `--all` is set. Print packet rows when `--show-packets` or a protocol was supplied, with protocol-specific detail formatting.
10. If JSON is requested, compute the file hash, combine capture filename/summary/findings/all packets, create parents and write UTF-8 indented JSON.
11. Return zero. On caught OSError/ValueError, print the traceback and return one. The module guard passes that return through SystemExit.

**Viva distinction:** `--packet 1` is not a request to analyze only packet one. `--protocol TCP` is not a detector input filter. `--window 5` is not the global setting for all five rules. State the code's actual behavior before proposing a clearer CLI design.

## Fixture functions and all twelve traffic blocks

`add(packet, seconds)` mutates the constructed Scapy packet's `.time` to `BASE_TIME + seconds` and appends it to the module's `packets` list. It returns None. `make_tcp(src,dst,sport,dport,flags)` returns an Ether/IP/TCP construction. `make_udp(...,payload=None)` returns Ether/IP/UDP and conditionally adds the payload. Because no send function is called, construction alone does not transmit anything.

| Block | Packet numbers | Count | Purpose |
| --- | --- | --- | --- |
| Port scan | 1–6 | 6 | Six services on one destination at half-second spacing |
| NXDOMAIN | 7–12 | 6 | Failed DNS replies directed to one client |
| Reset burst | 13–18 | 6 | RST/ACK packets in one directional pair |
| Repeated SYN | 19–24 | 6 | One service with repeated initial attempts |
| Host sweep | 25–30 | 6 | Six destination hosts from one source |
| TCP handshakes | 31–60 | 30 | Ten S/SA/A triplets |
| Successful DNS | 61–100 | 40 | Twenty query/response pairs with A answers |
| ICMPv4 | 101–140 | 40 | Twenty echo-request/reply pairs |
| ARP | 141–170 | 30 | Fifteen address-resolution request/reply pairs |
| Ordinary UDP | 171–180 | 10 | IPv4 payload examples without DNS |
| IPv6 UDP | 181–190 | 10 | Documentation-prefix IPv6 payload examples |
| IPv6 TCP | 191–200 | 10 | Five SYN/SYN-ACK pairs |

The script's assertion checks the count, not security correctness. `Path(__file__).resolve().parent` locates the project's captures folder. It creates that directory if needed and `wrpcap` writes the complete list. All generation is top-level except the three helpers, so importing this module executes generation and overwrites the sample; a future refactor should put the run behind a main guard.

## What the tests prove, function by function

`record(...)` makes a minimal detector record; it is intentionally not a full parser schema and should not be passed to `analyze_traffic`. `test_filter_checks_all_packets_and_returns_empty_list` checks later matches, no filter and empty input. `test_exact_count_threshold_and_window` is run twice, once for RST and once for repeated SYN, and checks below/exact/outside boundaries.

`test_rst_evidence_uses_each_groups_destination` uses two destination groups to expose stale-variable attribution. Its packet numbers repeat across groups, which is adequate for this narrow address test but not a realistic unique-number fixture. `test_port_scan_counts_distinct_ports_and_ignores_syn_ack` covers duplicates, reversed input and SYN-ACK exclusion. `test_host_sweep_requires_distinct_hosts` distinguishes repeated events from distinct targets.

`test_empty_and_invalid_capture` checks empty summary and missing/bad-format files. It does not read an actual empty valid PCAP fixture. `test_synthetic_capture_exercises_all_five_detectors` reads the real fixture, checks expected categories/NXDOMAIN/one IPv6 address, and expects one result per detector. `test_cli_json_and_input_overwrite_guard` launches the actual CLI with the current interpreter, verifies JSON output and verifies the input file is unchanged after an obvious collision is rejected.

There are eight test functions beginning `test_`, with one parametrized function producing two cases, hence nine collected passing tests. Test count is not code-coverage percentage.

## Code review answers you should defend

The fixed filter bug is control flow; the exact-five fixes are boundary correctness; the reset peer fix is evidence integrity. Remaining issues include O(N) retained data, one episode per group, incomplete protocol handling, limited threshold configuration, file-change/alias considerations, minimal finite-number validation, tracebacks as user errors and unused helpers/imports.

When asked “why not fix everything?”, distinguish a small correctness correction from a redesign. A streaming engine, full TCP state tracking or accurate real-world evaluation needs new requirements and tests. Do not describe those proposed features as already implemented.


# WebSentry V1: defend every request and decision

## Project opening answer

“WebSentry is a Python CLI for selected authorized HTTP security checks. A profile defines approved hosts/paths, request limits, identities and expected access policy. A shared request function enforces the configured boundary. Check modules inspect headers/cookies/CORS and compare access to protected JSON data. The result is a finding list plus endpoint/form inventory, exported as HTML and JSON. A fictional loopback lab demonstrates vulnerable and secured access-control behavior.”

The scanner and the lab are different processes. The scanner is the client; `lab/demo_app.py` is the target server. The HTML template is a saved report design, not a web frontend receiving scanner commands. There is no SQL database, JavaScript execution engine, password-guessing component, exploitation framework or machine-learning model in this implementation.

## Follow one complete data path

The CLI reads URL/profile/output choices. `load_profile` returns a Python dictionary. `run_scan` validates selected constraints and creates a dictionary of independent Requests sessions. Every check shares that dictionary and the same mutable request-count dictionary. Checks return finding dictionaries and error messages. The crawler returns an inventory dictionary. `run_scan` merges results, assigns IDs, builds a report and calls `save_reports`.

The request/response objects are not written wholesale into reports. Selected facts become strings or dictionaries. Removing raw bodies reduces exposure but does not prove all user-controlled strings are harmless or non-sensitive. Every security conclusion depends on how that selected evidence was interpreted.

## Function: `load_profile(filename)` in `main.py`

**Input:** filename string from argparse. **Output:** top-level dictionary. **Side effect:** reads a UTF-8 file. The code calls `filename.lower().endswith('.json')`; direct callers should pass a string, since a Path object does not provide `.lower()` even though `open` accepts it.

A JSON filename selects `json.load(file)`. Other suffixes select `yaml.safe_load(file)`, so `.yaml` and `.yml` work, but an arbitrary suffix is also treated as YAML. `isinstance(profile, dict)` rejects an empty YAML file producing None, a list or a scalar. It does not validate nested sections, identity settings, rule field types, URLs or finite numeric ranges.

The with block closes the profile file on success or failure. Errors reach the CLI's selected exception handler. JSON decoding failures are ValueErrors; YAML parsing failures are YAML errors. An object with the right top-level type can still be semantically invalid.

## Function: `run_scan(url, profile, report_format, output_folder)`

**Returns:** full report dictionary after writing outputs. **Changes:** session cookie state, request count, result lists, local output files and terminal output. **Calls:** scope/client/check/crawler/reporting functions. This is orchestration; it does not independently implement the detailed checks.

### Validation before network sessions

`origin(url)` rejects unsupported schemes, missing host and embedded credentials and validates port access. `profile.get('scope', {}).get('allowed_hosts', [])` supplies empty defaults only when the keys are absent; a key explicitly set to None is not replaced by that default and can fail later.

The selected host is lowercased and stripped of final dot characters. Approved host values are converted to strings and similarly normalized before membership testing. The actual request restriction is subsequently the exact origin, not every hostname in the approved list. The target hostname must be explicitly acknowledged by the profile, but this list does not prove authorization was granted outside the application.

`profile.get('authorization_acknowledged') is not True` rejects false, None, strings and the integer one. It addresses Python truthiness; it is not identity verification or a legal-permission database.

### Working state and scan stages

`sessions` maps names to Session objects. `state={'requests':0}` is shared by reference. `findings` and `errors` accumulate results, and `inventory` starts with the expected three keys. `checks` is a reporting counter, not vulnerability coverage.

The initial fetch requests `/`, even if the selected target URL includes another base path. It checks two modules against that response, adding two to the activity count only when the initial fetch/check sequence completes. Its inner try catches RequestException/ValueError and records only the exception class name, limiting accidental response/credential text in that message.

CORS follows, then discovery, authentication and authorization. Each returned finding list is extended into the main list; `append(new)` would instead nest the entire list and break later item access. Error lists are merged separately, so an error is not silently presented as a clean result.

The caller's finally closes sessions after the scan-stage block. Creation occurs before that try, so a partial construction error remains a cleanup gap. If an unexpected error escapes a stage, sessions close, but the code does not necessarily write a partial report because report construction occurs afterward.

### IDs, report and activity arithmetic

Findings receive sequential IDs with `str(number).zfill(3)`. This gives WS-001, WS-002, etc.; it pads to a minimum width and does not truncate WS-1000. IDs reflect list order in that run and are not stable vulnerability identifiers across changed profiles.

The supplied demo's request arithmetic is initial 1 + CORS 1 + crawler 4 + authentication 2 + authorization 4 = 12. Its activity counter is initial modules 2 + CORS case 1 + endpoints 4 + authentication case 1 + authorization cases 2 = 10. Different metrics count different units. The crawler's duplicate visit to `/` is a real extra fetch, not reused from the initial header response.

The report includes scope but not identities. It contains target display text, creation time, methodology, finding list, inventory, errors, statistics and limit statements. `save_reports` returns path objects printed afterward. The function returns the in-memory report so tests can inspect it without reparsing terminal text.

## Function: `main()` in the scanner

Argparse declares a required subcommand and the `scan` parser. URL and profile are required. Output format has three choices; output folder defaults to `reports`. On the normal scan path, it loads the profile, runs the scan and returns zero.

The outer exception handler covers OSError, ValueError and yaml.YAMLError. It does not catch every KeyError, TypeError or AttributeError arising from a malformed nested profile. The module guard invokes `raise SystemExit(main())`; importing `main` for tests defines functions without automatically launching a scan.

## Function: `origin(url)` in `core/scope.py`

**Input:** URL text. **Output:** `(lowercase_scheme, normalized_hostname, effective_port)`. The result is a tuple used for exact comparison. A path, query or fragment is not part of origin. HTTP without an explicit port uses 80; HTTPS uses 443. Explicit zero remains zero rather than triggering a fallback.

The function rejects URL credentials because putting username/password in a URL can leak through logs/display and complicate origin handling. `.port` access is wrapped because malformed/non-numeric/out-of-range ports can raise ValueError. `from None` presents the deliberate error without chaining the parser's internal exception context.

Case and final hostname-dot normalization are naming rules, not DNS resolution. Two names resolving to one IP remain different names. A name changing its IP later is not prevented. Host normalization also does not guarantee server-side path interpretation or block every SSRF scenario.

## Function: `safe_display_url(url)`

It splits a URL and rebuilds it with the original scheme/netloc/path, a fixed marker instead of any nonempty query, and no fragment. It hides query values and parameter names in the displayed URL. The crawler stores names separately in `parameters`, so names remain visible by design.

It does not scrub tokens embedded in path segments or arbitrary labels and does not itself reject userinfo in netloc. In the normal target path `origin` rejects credentials first. The function is targeted display redaction, not a general-purpose secret sanitizer.

## Function: `resolve(target, path, allowed_paths=None)`

**Output:** joined, checked URL with query retained and fragment removed. The parameter named `path` may contain a relative reference, root-relative path or complete URL. `urljoin` applies standard reference rules. `//example.org/x` can replace authority; an absolute HTTPS URL can replace scheme/host/port. The subsequent origin comparison blocks changes.

The decoded path is checked for backslashes, residual percent characters, control characters, DEL, and `.`/`..` segments after one decoding pass. The residual-percent rejection addresses possible later decoding at the cost of rejecting some legitimate percent-containing paths. This is deliberate narrow input support, not a model of every web server's parser.

Prefix matching permits `/api`, `/api/` and descendants for an approved `/api`, while rejecting `/api-admin`. A `/` prefix permits all selected-origin paths. If `allowed_paths` is falsy, that prefix block is skipped; a stricter future schema should define what an empty approved-path list means instead of relying on falsiness.

Literal dot segments can be normalized during joining before validation. The code checks the final resulting path against scope. Query values are not removed from the actual request: the scanner must send the configured request while redacting only displayed URLs.

## Function: `create_sessions(profile)` in `core/client.py`

**Returns:** mapping containing anonymous and configured named sessions. Every session starts with its own cookie jar and underlying connection pool. The function rejects an identity literally named `anonymous` so the reserved role cannot be replaced.

For each identity, explicit cookie settings are inserted after `str(value)`. A configured `cookie_env` loads one additional value from the environment; missing/empty values raise an error. The code expects `cookie_name` when that environment option is used. Configured headers become session defaults, also converted to strings.

Cookie insertion does not specify domain/path here, relying on Requests cookie handling and the exact-origin wrapper to restrict where calls go. The tool does not perform a form login. Reusing a named session across multiple checks also means legitimate Set-Cookie responses can update that identity's state during a scan.

The anonymous session may accumulate a guest cookie from the target. In the supplied lab, `sessionid=fictional-visitor` does not authenticate because authentication uses the separate `lab_session` name. Do not assume an anonymous session always has an empty cookie jar after its first response.

## Function: `fetch(target, path, profile, sessions, state, identity='anonymous', method='GET', headers=None)`

This is the only normal network path used by the scan modules. It centralizes constraints so checks do not each reinvent them. Method comparison is exact and case-sensitive against GET/HEAD/OPTIONS; a direct lowercase `get` is rejected. It then checks the identity name, resolves the URL and reads scope limits.

`maximum=int(...)` converts the request limit. `state['requests'] >= maximum` blocks before delay/increment/network. A blocked attempt does not increase the count. `delay=max(0.0,float(...))` clamps ordinary negative delays to zero, but does not replace full finite-number validation. There is no delay before the first attempted request.

The counter increases immediately before `.request`, so a timeout still consumes budget. A per-request header dictionary begins with the scanner User-Agent; caller headers can update/override that dictionary. Session defaults are handled by Requests. CORS supplies an Origin header for that call and does not permanently change the session header dictionary in this wrapper.

`timeout=(3,7)` is connect/read waiting behavior. Automatic redirects are off, TLS verification retains Requests' default behavior, and ordinary response loading can still allocate an unbounded body. Proxy/environment settings can affect the connection; this code does not disable every inherited environmental behavior.

**Examiner follow-up:** “Is the counter thread-safe?” **Answer:** “The current scanner is sequential. The dictionary check/increment is not a designed concurrent limiter. Parallelizing it would require coordinated budget/rate handling and careful session ownership.”

## Function: `close_sessions(sessions)`

Iterates `.values()` and calls each session's `.close()`. It returns None. Closing releases resources such as pooled connections; it does not erase every credential copy elsewhere or log a user out on the server. Its reliability depends on the caller reaching the cleanup block and on the session collection containing valid objects.

## Function: `finding(...)` in `core/models.py`

The parameters are category, title, severity, status, endpoint, observed, expected, fix and optional evidence. It returns a dictionary with a blank ID, the supplied descriptive fields, `remediation` populated from `fix`, and a display-redacted endpoint. It does not validate severity against an enum or confirm the observation itself.

Severity describes expected impact/priority; status describes how strong the evidence is. A HIGH/confirmed access-policy case differs from a MEDIUM/potential CORS observation or INFO/informational header absence. The word confirmed is conditional on the supplied test policy and field selection.

## Function: `check_headers(response)`

The function reads the response URL, header mapping and content type. Nosniff is lowercased/stripped before exact comparison with `nosniff`; missing/other values yield a LOW/potential finding. For HTML, missing enforced CSP and missing explicit Referrer-Policy yield INFO observations. A CSP-Report-Only header does not satisfy the enforced-CSP lookup.

For HTTPS URLs only, the function looks for `max-age=` inside lowercased HSTS text. That is a presence check, not correct positive-age validation. A zero/malformed age can evade its warning. Existing local lab integration is HTTP, so focused response fixtures are needed to exercise HTTPS-only logic.

The function checks one response, not all endpoints automatically. It returns a list and does not modify the target or the response. Four independent checks can yield multiple findings from one HTTP call.

## Function: `cookie_header_lines(response)`

Nested `getattr` obtains optional raw/header objects safely. If raw headers support `.getlist`, all Set-Cookie values are returned separately. Otherwise it obtains the merged header value and returns `[header]`, or `[]` when absent. Its return type is always list-like in the normal paths, simplifying the caller's loop.

Raw multi-header preservation matters because Set-Cookie is not safely treated as a simple comma-separated list. The fallback is compatibility behavior, not a guarantee that every combined cookie field parses correctly.

## Function: `check_cookies(response)`

Each header line is parsed into a fresh SimpleCookie. Parsing CookieError/ValueError skips that line; this is not currently an explicit inconclusive report. Each cookie name is checked for session/auth/token/sid substrings. `any` stops as soon as one substring matches. Cookies outside the heuristic are skipped.

For a likely session cookie, absent HttpOnly yields LOW/potential and absent SameSite yields INFO. Absent Secure yields LOW only when the response URL starts with HTTPS. The code does not validate recognized SameSite values, enforce SameSite=None plus Secure, inspect cookie domain/path breadth, or prove this heuristic cookie is actually used for login.

Names/values do not enter the generated evidence. This omission protects the normal finding shape, while the original Response remains in memory. An HTTPS cookie with every required flag can produce no findings even if its value is weak; entropy is not assessed.

## Function: `check_cors(target, profile, sessions, state)`

A disabled config returns two empty lists. The test Origin defaults to a fictional HTTPS origin and gets a simple HTTP(S)-prefix check; it is not fully parsed and validated as an origin. Each case supplies path and optional identity, then fetch sends an Origin header.

The condition is three-way AND: exact echoed allowed-origin text, credentials lowercased to `true`, and status 200. If any fails, that specific finding is not added. Errors from RequestException/ValueError become error messages. A malformed case's path lookup occurs outside that try, so some profile errors can still escape.

The implementation lowercases the credential-header value; browser grammar expects its proper literal form, so accepting an unusual uppercase variant can overapproximate browser acceptance. Whitespace handling is limited too. Combined with missing preflight/SameSite/private-body checks, this reinforces why status remains potential.

Wildcard credentials are intentionally not classified as reflected credentialed sharing. The program does not send a preflight just because OPTIONS is allowed by the wrapper. The check's actual method is GET unless its call is changed.

## Function: `json_value(response, key)`

Attempts `.json()`, returns None on ValueError, and retrieves `.get(key)` only for a dictionary. It reads a top-level key, not a dotted nested path. Missing and explicit JSON null both become None, so this helper intentionally cannot distinguish those two cases.

Zero, False and empty string are not None and therefore can be evidence values, although weak/constant fields are poor choices. Equality follows Python semantics; values such as False and zero can compare equal. A stronger comparison policy should validate field meaning and type when needed.

## Function: `check_authentication(...)`

For each case, fetch the same path as anonymous and as its configured identity. Extract the selected protected field from each JSON dictionary. A finding requires authenticated status 200, non-None protected value and equality in the guest response. Guest status is recorded but need not be 200 for this condition: a sensitive value in an error body is still observed data.

If the user positive control is non-200 or lacks a usable field, record inconclusive. If the positive control works and the guest field differs/is absent, this code adds neither a finding nor an explicit pass record. It does not compare arbitrary HTML pages, complete JSON structures, session fixation or login strength.

The lab's profile API always requires login, so this check adds no finding in either demo mode. An examiner may ask why the module is present when the sample count is zero: capability and whether a particular fixture triggers it are different questions.

## Function: `read_json_dict(response)`

Parses JSON, returns a dictionary only, otherwise None. Unlike `json_value`, it gives the whole dictionary so authorization can compare an expected field/value. An empty dictionary is returned as `{}`, but the caller's `not allowed_data` treats it as insufficient positive control. A JSON list, scalar or parse error is not accepted as resource evidence by this helper.

## Function: `check_authorization(...)`

For each explicit case, it fetches the allowed and prohibited account responses, then extracts dictionaries and profile expectations. Both calls happen before the positive control is checked. If the approved response is not 200, is empty/non-dictionary, or mismatches the expected field, the case is inconclusive and the rest of that iteration is skipped.

If the prohibited status is 401/403/404, it continues as expected denial without inspecting for a protected-body leak. Otherwise a prohibited 200 with a dictionary containing the expected value yields HIGH/confirmed. Other statuses or mismatched data are inconclusive. This is not automatic ID guessing: the path is already configured.

### Authorization truth table

| Allowed response | Prohibited response | Current classification |
| --- | --- | --- |
| 200 and expected protected value | 200 and same expected value | Confirmed configured-policy violation |
| 200 and expected value | 403 | Expected denial, no finding |
| 200 and expected value | 404 | Expected denial, no finding |
| 401 or missing expected value | Any response | Inconclusive positive control |
| 200 and expected value | 200 with unexpected/missing value | Inconclusive |
| 200 and expected value | 500 | Inconclusive |
| 200 and expected value | 403 with protected value in body | Currently treated as denial; documented blind spot |

Schema quality matters. An explicit expected None combined with a missing key can create ambiguity because `.get` also returns None. The demo uses meaningful concrete expected strings. A full profile validator and typed protected-field policy would be improvements.

## Function: `crawl(target, profile, sessions, state)`

Disabled discovery immediately returns the expected empty three-key inventory. Depth is clamped to at least zero and page limit to at least one. The initial deque contains `(start_path,0)` pairs; visited URLs are stored in a set.

The loop continues while work remains and the visited count is below the page limit. It resolves a candidate, skips duplicates, adds it to visited, then fetches it. A failed fetch remains counted as visited because insertion happened first. This limits retries, but visited count is not identical to successful endpoint count.

A successful response adds URL/status/depth/parameter names. `parse_qs` returns lists of values; only keys are saved. Blank query values are dropped by its default behavior. The crawler does not automatically feed discovered endpoints into all security checks; the access/CORS lists remain configured explicitly.

At the depth boundary or on non-HTML content, parsing stops for that response. This also means forms on a page at maximum depth are not inventoried in the current flow, even though the page itself was fetched. BeautifulSoup is only used below that boundary.

Forms: missing/empty action uses the current absolute URL; approved actions are recorded with uppercase method and named input/select/textarea fields. Field values are not saved. Anchors: href values resolve against the current document, then scope checks apply. A visited check plus scanning pending queue entries avoids most duplicates. That queue scan is O(queue length); a separate queued set would improve larger crawls.

The HTML `<base>` element, JavaScript navigation and browser state are not fully modeled. The code records form method POST if found but does not send POST. Inventory is information about markup, not proof of safe or vulnerable form handling.

## Function: `save_reports(report, format_name, folder)`

Converts folder to Path and creates it. JSON/both writes `websentry-results.json` with indentation and UTF-8. HTML/both locates the template relative to the generator module, creates an escaped Jinja environment, renders with the `report` variable and writes `websentry-report.html`. Returned path list reflects only formats selected.

A direct unrecognized format can return an empty list after creating the folder because this function itself does not enforce argparse's choices. Existing filenames are overwritten. JSON is written before HTML in both mode, so an HTML failure can leave a JSON file already written; this is not atomic multi-file publication.

### HTML/Jinja/CSS in detail

The doctype selects modern HTML. `lang`, UTF-8 charset and viewport support readable display. Embedded CSS defines dark colors, typography, statistics/cards, two-column detail grids, small-screen layout and print styling. CSS classes based on lowercased severity change presentation; they do not calculate risk.

`{{ value }}` inserts escaped values. `{% for ... %}` repeats sections. `{% if ... %}` chooses an empty-result message or populated area. `| join(', ')` formats collections. Dotted dictionary access such as `report.statistics.requests_sent` is Jinja lookup syntax. The template displays scope, inventory, errors and limitations so a report does not hide incomplete assessment context.

It has no script that performs scanning, no form that sends credentials and no server connection required to view a generated report. Autoescaping and not using `|safe` for target-controlled strings help keep inserted text inert; sensitive data must still be omitted before rendering.

## The lab class and every method

### `DemoHandler(BaseHTTPRequestHandler)`

This is inheritance: the handler reuses request parsing and response infrastructure and overrides selected method hooks. `secure_mode=False` is a class attribute changed before server start. Each request handler uses `self` for request-specific headers/path/command/output stream.

### `session_user(self)`

Reads Cookie header or empty text. Splits on semicolons, checks for equals, and splits once so an additional equals in a value remains part of that value. If the name is `lab_session`, it returns the user from TOKENS or None for unknown data. It returns on the first matching named cookie. This is a simple fictional authentication fixture, not secure password/session management.

### `reply(self, status, content, content_type='application/json', cookie=False, cors=False)`

Encodes content to UTF-8 bytes before calculating Content-Length, so length is bytes, not Unicode character count. Sends status and required headers. Secure mode adds nosniff/referrer policy and CSP for HTML. The cookie option adds a fictional visitor cookie with flags only in secure mode. CORS reflection occurs only when requested, vulnerable mode is active and an Origin header exists.

`end_headers()` finishes the header block before any body bytes. A HEAD request suppresses body writing while retaining content metadata. This fixture uses plain HTTP and does not add Secure to its visitor cookie; the scanner's Secure check is HTTPS-conditional.

### `json_reply(self, status, data, cors=False)`

Serializes data with json.dumps and delegates to reply. It keeps JSON response construction consistent. It returns None because reply is used for its network side effect. It is not the same function as Requests Response.json, which parses an incoming body in the scanner.

### `do_GET(self)`

Extracts the path without its query and obtains the session user. `/` serves HOME and a visitor cookie; `/help` serves HTML; `/search` returns empty results. `/api/profile` denies anonymous access in both modes and returns fictional profile data for valid sessions.

Invoice 1042 denies anonymous users; secure mode also denies every user other than Alice. In vulnerable mode any recognized logged-in identity gets Alice's invoice. Admin settings similarly require a valid session, then in secure mode require admin. The use of a mode flag makes a controlled before/after fixture, not a patch to an actual business application.

Unknown routes return JSON 404. The class does not implement a complete login, persistence, TLS or every HTTP method.

### `do_HEAD(self)` and `do_OPTIONS(self)`

HEAD calls the GET handler to reuse status/headers; reply suppresses the body by checking the command. OPTIONS returns 204 and `Allow: GET, HEAD, OPTIONS`. This Allow header is not a CORS Access-Control-Allow-Methods policy and does not implement a full credentialed preflight flow.

### Lab `main()`

Parses port and secure flag, sets the handler class mode, binds a threaded server to literal loopback and prints startup lines with flush. `serve_forever()` blocks waiting for requests. KeyboardInterrupt is handled, and `server_close()` runs in finally. Passing a different port changes only the listening port; no flag changes the bind address to public interfaces.

## Every test/helper family

`free_port` binds loopback port zero so the OS assigns a free port, then reads its number and closes the temporary socket. There is a small availability race before the real server binds, so this is a practical fixture technique rather than a permanent reservation. `wait_for_server` retries a connection up to 100 times with short waits and raises if readiness never occurs.

`test_live_lab_authorization` runs twice via secure False/True. It starts the actual lab with `Popen`, deep-copies the profile, scans the selected loopback port and asserts expected authorization/CORS outcomes, zero errors, output files and omission of selected fixture secrets. Finally it terminates and waits for the child. Starting a real server tests integration; it does not exercise browser CORS enforcement.

`DummyRaw.Headers.__init__` stores fake header lines and `getlist` returns Set-Cookie lines. `DummyRaw.__init__` supplies that collection. `make_response` creates a small Response with status, URL, headers and byte content. Setting `_content` is test setup of an internal attribute, not production network parsing.

The original check tests exercise missing/good headers, HTTPS-only HSTS relevance, missing/good cookie attributes and invalid JSON. Scope tests exercise exact origin, same-origin resolution, three external forms, approved prefixes, display query hiding and invalid scheme. These are focused examples, not every possible malformed URL.

Regression tests exercise five rejected acknowledgement values, five encoded path cases, explicit-zero port and one nested-page relative-link/form case. Their nested `fake_fetch` returns controlled HTML and records requested URLs. `monkeypatch.setattr('core.crawler.fetch', ...)` replaces the name used by that module, so no actual HTTP call is needed for that test.

The client/evidence file's `response` helper creates controlled JSON Responses. A nested fake Session.request asserts redirects/timeouts and returns a Response. Other tests ensure methods/budgets fail before a request, distinguish wildcard/reflected CORS, require a working authorization positive control and escape a script-looking string in HTML output. Lambdas accept unused args/kwargs so their call signature tolerates the production helper's call shape.

Collected test count is 34 after parameter expansion. Six original check cases + eight original scope cases + two live modes + twelve new scope/config/discovery regression cases + six client/evidence cases = 34.

## Profile, ignores, dependencies and CI

The demo profile has one allowed host, all paths under `/`, request cap 45, 0.05-second spacing, discovery depth two/page cap twelve and three fictional identities. It configures one CORS case, one authentication case and two authorization cases. Authorization expectations are owner Alice and access_level admin, not inferred labels.

`.gitignore` permits only the fictional demo profile under profiles and the reports placeholder. Runtime output and environment files stay local by default. A force-add can still override ignores; no ignore rule validates file contents. Requirements separate runtime libraries from pytest. CI declares two Python versions on two OSes, installs development dependencies and runs pytest; its workflow uses read-only repository permissions and disables persisted checkout credentials.

## Code-review defense

The corrected acknowledgement is about explicit types, relative URLs are about correct document context, encoded paths are about normalization ambiguity, and explicit zero ports are about distinguishing None from zero. Remaining issues include nested schema validation, weak HSTS/cookie value checks, protected-body/error-status edge cases, partial-construction cleanup, response-size limits, environmental network behavior and targeted rather than universal redaction.

When asked “is the secured demo secure?”, answer precisely: “Those configured observations no longer trigger in that controlled mode, and the comparison tests pass. That does not prove the whole application or deployment is secure.”


# Viva question bank A: Python and library fundamentals

## PY-01. Why did you choose Python for these projects?

Python makes protocol/HTTP libraries, dictionary processing and command-line tools accessible in a readable codebase. Scapy handles packet representation and Requests handles HTTP mechanics, leaving the application code focused on interpretation. The tradeoff is runtime type checking and resource overhead, so I would not claim the implementation is a high-throughput production engine.

## PY-02. What happens when Python executes `main.py`?

It executes top-level imports and assignments, defines the functions, then evaluates the module guard. When run directly, `__name__` is `__main__`, so the guard calls main. Function bodies are not executed merely because their definitions are encountered. CAPTRIVEX's sample generator is an exception to that pattern because its generation loop is top-level.

## PY-03. What does importing a module do?

Python locates the module, executes its top-level code on its first normal import in that process, and exposes its names through the imported binding. It normally caches the module rather than rerunning it for every import. Therefore importing `create_sample` can write a file, whereas importing the scanner's main module does not automatically start a scan.

## PY-04. What is the purpose of `__init__.py`?

It marks an ordinary package and can contain package initialization code. WebSentry uses small package markers so imports such as `from core.client import fetch` have a clear package structure. Python also supports namespace packages without this file, but that is not a reason to invent behavior in these simple marker files.

## PY-05. What is the difference between a function and a method?

A function such as `analyze_traffic` is called with explicitly supplied arguments. A bound instance method such as `session.request` is accessed through an object and receives that object as its instance context. In the lab, `session_user(self)` is a method; `self` refers to the handler processing the current request.

## PY-06. What do parameters and arguments mean?

Parameters are names in a function definition, while arguments are values supplied at a call. In `detect_port_scans(packets, min_ports=5)`, min_ports is a parameter with a default. Passing `min_ports=6` supplies a keyword argument for that call; it does not change the default for all later calls or other detector functions.

## PY-07. Why is `headers=None` preferable to `headers={}` as a default?

Default objects are created when a function is defined. A mutable dictionary default could be reused across calls and accidentally retain changes. None is an explicit sentinel, allowing a function to create per-call state when needed. WebSentry's fetch uses None and creates its request-header dictionary inside the function.

## PY-08. Does passing a list copy it?

No automatic deep copy occurs. The function receives a reference to the same object, so list/dictionary mutation can be visible to the caller. CAPTRIVEX's filter creates a new outer list but keeps references to existing records. The WebSentry request counter is intentionally a shared dictionary so increments survive across check calls.

## PY-09. What is a shallow copy versus a deep copy?

A shallow copy creates a new outer container but shares nested objects. A deep copy recursively copies nested values according to their copy behavior. The integration test deep-copies the nested profile so modifications for one case do not accidentally affect another. Network sessions themselves should not be assumed safely deep-copyable.

## PY-10. Why use dictionaries rather than many classes here?

Dictionaries keep the project approachable and map naturally to JSON. Packet and finding keys provide a common contract between modules. Their weakness is that misspelled keys, missing fields and wrong types are checked only at runtime unless additional validation is added. A dataclass or validated schema could improve larger versions if the complexity is justified.

## PY-11. How are list, tuple, set and dictionary used differently?

Lists keep packet/finding order; tuples represent compound group keys or queue pairs; sets track visited unique URLs; dictionaries associate names/fields with values. A tuple of strings is hashable and can be a group key. A list is mutable and cannot be a normal dictionary key because its hashable identity is not defined that way.

## PY-12. What is hashability in these projects?

A hashable value can be used as a dictionary key or set member with a stable equality/hash relationship. Source/destination strings and tuples of those strings work as group keys. Packet dictionaries themselves are not hashable. Hashing for dictionary lookup is a different purpose from SHA-256 capture fingerprinting.

## PY-13. Why is `None` important?

It explicitly represents absent or inapplicable fields, such as a UDP packet having no TCP flags. It should not be confused with numeric zero or empty text. The parser's consistent None defaults simplify downstream code, while `is not None` preserves valid zero-valued fields that a truthiness check would accidentally discard.

## PY-14. What is truthiness?

Conditions can interpret values as true or false. Empty containers, zero, None and False are falsy; nonempty strings are truthy, including the string `"false"`. WebSentry therefore requires the exact boolean True for acknowledgement. The text stored in a string does not automatically acquire the meaning of a boolean.

## PY-15. What is the difference between `==` and `is`?

Equality asks whether values compare equal; identity asks whether references point to the same object. Use `is None` for the absence sentinel and the project's deliberate `is True` for strict acknowledgement. Do not use `is` to compare arbitrary strings or numbers because object reuse is an implementation detail rather than value semantics.

## PY-16. Why can False and zero be a subtle access-comparison problem?

Python considers `False == 0` true. The JSON-field check currently uses normal equality, so differently typed but equal-looking values can match. The supplied ownership fields are clear strings, but a stronger generic policy could require the expected type as well as value. That would need tests for false, zero, null and absent fields.

## PY-17. What does short-circuit evaluation mean?

In an AND expression, Python stops when a condition is falsy; in OR it stops when a condition is truthy. The filter's `protocol is None or ...` accepts all when no filter exists. Authorization's chained checks avoid some dictionary lookups when the positive-control data is absent, though a complete schema validator is still needed.

## PY-18. How do `break`, `continue` and `return` differ?

Break exits the nearest loop, continue moves to its next iteration, and return exits the current function. The detectors break after one first-trigger window per group, then continue with other groups. The original filter's misplaced return ended the whole function after its first packet, which was a correctness bug rather than a formatting issue.

## PY-19. Why does indentation matter?

Indentation defines blocks in Python. A return aligned inside a for loop executes during an iteration; aligned outside it executes after traversal. The filter regression is a concrete example. An examiner can change no tokens except whitespace indentation and still change control flow dramatically, so explain block structure as well as individual expressions.

## PY-20. What is `enumerate(..., start=1)`?

It pairs iterable items with a counter starting at one. The parser uses it to assign human-readable capture positions, and findings use it for display IDs. These counters are not TCP sequence numbers. A one-based packet number requires subtracting one when indexing Python's zero-based list.

## PY-21. What is tuple unpacking?

It assigns positional elements to several names in one operation. `source,destination = key` unpacks a pair, and `new,failures = check(...)` unpacks a two-value return. The reset bug showed why the exact unpacked names matter: reporting a different leftover variable can misattribute evidence even though the code still runs.

## PY-22. What does `.append` do compared with `.extend`?

Append adds one object as a list element. Extend iterates an iterable and adds each element. WebSentry extends a list with new finding dictionaries; appending the returned finding list would create a nested list and later break accesses such as `item['severity']`. CAPTRIVEX appends one record or finding at a time.

## PY-23. How does `.get(key, default)` differ from bracket lookup?

Bracket lookup raises KeyError if the key is absent. Get returns the supplied default for an absent key, but not when the key explicitly stores None. This explains why chained profile `.get` calls do not validate arbitrary malformed nested values. Use bracket access when the schema guarantees presence, and validate that schema deliberately.

## PY-24. What do `.items()`, `.keys()` and `.values()` provide?

They expose mapping key/value pairs, keys and values respectively. Detectors iterate grouped pairs with `.items`, crawler query inventory uses `.keys`, and cleanup closes session objects from `.values`. They are views over the dictionary rather than deep copies. Mutating the mapping's size during such iteration usually requires care.

## PY-25. What is a list comprehension?

It creates a list by evaluating an expression for selected iterable items. The analyzer builds timestamps and findings build evidence numbers this way. It is concise but not automatically lower-memory than an explicit accumulation loop; it still materializes the list. Explain its output values, not merely its syntax name.

## PY-26. What is a generator expression?

It yields values lazily as a consumer requests them. The crawler feeds `(path,0)` pairs into a deque constructor using one. The deque then stores those pairs, so laziness during construction does not mean the entire crawler has no queue memory. Any/all can also short-circuit generator evaluation.

## PY-27. What is the lambda in sorting?

It is a small unnamed function returning each packet's timestamp as the sort key. Sorting compares these returned values rather than the whole packet dictionaries. It does not modify packet timestamps. Using a named helper would also work; the lambda is reasonable because the operation is short and local.

## PY-28. What is the difference between `sort` and `sorted`?

List.sort changes a list in place and returns None. Sorted creates a new sorted list from an iterable. The detectors sort group lists by event time, while evidence ports/hosts are produced with sorted keys. Assigning `attempts = attempts.sort(...)` would incorrectly replace the reference with None.

## PY-29. Why not remove the first item from a list for each event?

Removing index zero repeatedly shifts remaining list elements. A deque is designed for efficient removal from the front and append at the back. That suits an expiring time window and a breadth-first queue. It improves that operation but does not remove the cost of grouping, sorting or retaining full records.

## PY-30. What does Counter count, and what does its length mean?

Counter maps values to their counts. Its length is the number of stored keys, not the sum of counts. In the active-port rule a zero-count key must be deleted before length accurately represents active distinct ports. In the traffic summary, sum of category counts corresponds to total records under the parser's single-category design.

## PY-31. What does `defaultdict(list)` supply?

When an absent key is accessed through the relevant lookup, it creates and stores a new list using the factory. This allows direct append into each source/pair group. It is not one list shared by all groups. A normal dictionary plus setdefault could express similar behavior, but the factory makes the intent clear.

## PY-32. What is a context manager?

It provides entry/exit behavior for a with block, often to release a resource. The parser's PcapReader and file opens are used this way, so they close when the block exits even on an exception. A context manager does not automatically catch and hide all errors; cleanup and exception suppression are separate behavior.

## PY-33. What is the purpose of `finally`?

It performs cleanup when execution leaves the protected block, including ordinary completion or an exception. WebSentry closes created sessions there and tests terminate child processes there. Its protection begins only after the try has been entered, so session-construction failures before the try remain a documented cleanup gap.

## PY-34. Why catch specific exception types?

Specific catches handle failures the program knows how to interpret while letting unexpected programming defects remain visible. The parser catches selected Scapy/file/value errors; checks catch request/value/config-key problems in defined regions. A blanket except could hide bugs and create false clean results. The current CLI still needs broader deliberate profile validation.

## PY-35. What does `raise ... from error` mean?

It explicitly records a cause chain so a higher-level error retains the original failure context. The parser wraps low-level errors with a capture-reading message. Using `from None` suppresses an earlier error's displayed context, as the port validator does. Neither operation changes the need to avoid printing sensitive values in messages.

## PY-36. What is the distinction between bytes and text?

Bytes represent binary values, while str represents Unicode text. Captures are opened in rb mode and fed to hashlib as bytes. Lab response text is encoded to UTF-8 before sending, and DNS bytes may be decoded to text for reports. Encoding and decoding are inverse representation operations, not encryption and decryption.

## PY-37. Why specify UTF-8 on text files?

It makes reading/writing independent of a machine's locale default and supports Unicode report text. Both projects explicitly write JSON reports with UTF-8. The lab calculates Content-Length after encoding because byte length can differ from character count. UTF-8 does not sanitize content or protect secrets.

## PY-38. What does `errors='replace'` do when decoding DNS text?

Invalid byte sequences are replaced with a replacement character instead of raising a decoding error. That keeps a malformed name from crashing this extraction path, at the cost of losing exact original byte representation in that text field. The original capture remains the evidence source when exact bytes matter.

## PY-39. What is an f-string?

It evaluates expressions inside braces and formats them into a string. The CLI uses it for counters, labels, colors and aligned output. Numeric formatting changes presentation only; rounding a duration for display does not alter timestamps used earlier by the detector. An f-string is not a security boundary or a SQL-safe substitution mechanism.

## PY-40. Explain `', '.join(map(str, ports))`.

Map converts each port to text and join inserts a comma-space between those strings. Join cannot directly join integers. The result is a readable display string rather than a list suitable for analysis. JSON evidence retains structured lists separately, so consumers do not need to parse a terminal display string.

## PY-41. Why use a raw string for the banner?

ASCII art contains many backslashes. A raw string treats most backslashes literally, avoiding unintended escape processing and making the logo easier to write. That changes string-literal interpretation only. The normal `\033` color string deliberately uses an escape sequence and therefore has a different purpose.

## PY-42. What is a Unix timestamp?

It represents time relative to the Unix epoch, commonly in seconds with a fractional part. CAPTRIVEX uses numeric timestamps for comparisons and explicit UTC strings for evidence display. Report creation time in WebSentry describes the scan artifact, not the original event timestamps from a capture or the server's clock.

## PY-43. What makes a datetime timezone-aware?

It includes timezone information rather than being an unlabeled local time. Passing timezone.utc when converting capture time or generating report time makes the intended time basis explicit. This avoids local-zone ambiguity, but does not correct an inaccurate source capture clock or create precision the source did not contain.

## PY-44. How does JSON serialization affect dictionary keys?

JSON object keys are strings, while Python permits other hashable key types. The analyzer explicitly uses string destination-port keys and plain dictionaries for report summaries. Values such as tuples may serialize as arrays, but not every Python object is directly serializable. Raw Requests Sessions and Scapy packets are intentionally not stored in normal report dictionaries.

## PY-45. Why is YAML safe loading not enough?

Safe loading limits object construction, but it does not enforce the scanner's expected data structure. An allowed-host list can still be the wrong type and a case can still omit a required field. Validation should check both type and meaning before networking. The current top-level dictionary check is only one part of that work.

## PY-46. What does `Path.resolve` guarantee here?

It gives a resolved absolute path suitable for catching the obvious same-path input/output collision. It does not identify every hard link or guarantee the file cannot change between analysis and export. A stronger forensic workflow would consider file identity and immutable copies as well as text path equality.

## PY-47. Why is `sys.executable` used in tests?

It points to the Python interpreter running the current test process. Starting children with it avoids accidentally using another interpreter with missing/different dependencies. CAPTRIVEX's production import of sys is unused, however. Be precise about where a module is actually needed instead of inventing a runtime role for every import.

## PY-48. What is an exit code?

It is a process result communicated to the operating system or calling script. Main returns zero for the normal path and one for selected handled processing errors; argparse commonly uses its own argument-error exit. Tests inspect returncode rather than deciding success merely because text was printed. A partial report with inconclusive checks can still have normal CLI completion.

## PY-49. How would you explain O(N) versus O(N log N)?

A single pass over N records is proportional to N, while comparison sorting typically grows as N log N. Detector grouping and deque scanning are linear around a sorting step. These labels describe scaling under assumptions, not measured seconds. Both runtime constants and retained record size still matter in actual memory/time measurements.

## PY-50. Is hashing the same as encryption?

No. SHA-256 maps bytes to a fixed-length digest and has no decryption key. Encryption is designed to be reversible by an authorized key holder. Matching capture digests support content comparison against a trusted reference, but do not establish collection provenance, authorization or chain of custody by themselves.

## PY-51. Why is a hash digest 64 hexadecimal characters?

SHA-256 outputs 256 bits. One hexadecimal digit represents four bits, so 256 divided by four is 64. Hexadecimal is the text representation returned by hexdigest; the underlying digest is 32 bytes. The length alone does not validate that a report refers to the intended immutable input file.

## PY-52. Why read the hash in chunks?

The digest can be updated incrementally, so hashing needs only one bounded byte chunk at a time. A 1 MiB chunk is an implementation choice balancing reads and temporary memory. It does not make parsing/detection bounded-memory because packet dictionaries are still accumulated elsewhere. The same ordered file bytes yield the same digest regardless of chunk boundaries.

## PY-53. What is inheritance in the lab?

DemoHandler inherits request-processing infrastructure from BaseHTTPRequestHandler and supplies do_GET, do_HEAD and do_OPTIONS hooks. The server dispatches requests to those methods. Inheritance avoids rewriting HTTP parsing, but the lab still implements only a deliberately small route set and is not a production authentication framework.

## PY-54. What is a class attribute versus an instance attribute?

DemoHandler.secure_mode is set at class level before the server runs and is shared as a default across handler instances. `self.path` and request headers belong to a particular request handler. Confusing these scopes could accidentally make per-request state global. The fixture deliberately shares only the selected run mode.

## PY-55. What do `getattr` and `hasattr` do in cookie parsing?

They inspect optional attributes such as response.raw.headers and its getlist method. This supports both real network responses and simple fixtures without assuming every object has the same internals. It is capability detection, not proof that cookie contents are valid or that a fallback merged header preserves every Set-Cookie boundary.

## PY-56. Why can an unused import be mentioned in a viva review?

It shows the difference between declared dependencies and executed behavior. CAPTRIVEX imports sys in production main without using it, and an unused display helper remains. That is a maintenance/readability observation, not a major security vulnerability. Removing such code should be focused and should not be presented as improving detector accuracy.

## PY-57. How does operator overloading appear here?

Scapy defines `/` to compose protocol layers, while Path defines `/` to join filesystem path components. The symbol's behavior depends on the operands' types. Neither operation means ordinary numeric division in those contexts. An examiner may ask the type of the returned object: constructed packet versus Path, respectively.

## PY-58. What is a side effect?

A side effect changes state outside a returned value: reading/writing files, printing, sending a request, mutating a shared dictionary or starting a process. The analyzer mostly computes a returned summary; the main functions coordinate many side effects. Knowing this distinction helps design direct unit tests versus integration tests that manage external resources.

## PY-59. Why are environment variables not a complete secret-management system?

They avoid embedding a credential value in a tracked profile, which reduces one exposure path. The process and its environment can still expose that value through logs, debugging or other access. WebSentry reads a value but does not encrypt or rotate it. Reports and source changes still require careful omission of real credentials.

## PY-60. How should you answer a Python question you cannot recall exactly?

State the observed code behavior you can establish, identify the uncertainty and propose a tiny reproducible test or authoritative reference. For example, test whether a particular JSON type comparison matches before claiming typed equality. Do not invent a library guarantee. Being precise about evidence is part of both programming and security reasoning.


# Viva question bank B: CAPTRIVEX

## CAP-01. What is the exact input and output of your project?

The input is an existing capture file plus CLI display/port-rule options. Output can be a terminal summary, selected packet display, and JSON containing normalized packet records, summary, findings and a capture SHA-256. The CLI does not take a live interface name, host target or credentials for network access.

## CAP-02. What does PCAP mean, and is it a text file?

PCAP refers to a packet-capture format/ecosystem storing captured packet bytes with timing and capture metadata. It is a binary representation, not an ordinary line-oriented text log. Scapy's reader interprets it, and the project extracts selected metadata rather than printing every byte or implementing the file format from scratch.

## CAP-03. Why use an offline tool rather than live capture?

Offline input makes analysis repeatable and separates collection from interpretation. The same synthetic fixture can be rerun for tests without interacting with a network. Live processing would require capture permissions, continuous resource management and stronger operational design. Those features are not implied merely because Scapy supports them elsewhere.

## CAP-04. How is your tool different from Wireshark?

It is a small CLI focused on a consistent metadata schema, a summary and five explicit rules. It does not provide Wireshark's broad protocol decoding, graphical analysis, stream features or ecosystem. Its value in a viva is that the entire implemented flow can be traced and defended, not that it replaces an established suite.

## CAP-05. Which source file actually knows about Scapy packets?

The parser reads Scapy packet objects and the fixture generator constructs them. The analyzer and detectors work with dictionaries and therefore need not know Scapy's layer API. Main coordinates those dictionary-based functions. This boundary makes unit tests easier because small records can be constructed without writing a binary capture each time.

## CAP-06. What does `read_packets` return if no records are decoded?

On a successfully readable capture with no yielded records, its accumulation list remains empty and it returns that list. This differs from an unreadable/malformed file, which can raise an error. The current empty-summary test calls the analyzer with an empty list; it should not be described as testing every valid empty-capture format.

## CAP-07. Why initialize all record keys before checking layers?

It establishes a predictable dictionary contract, with None for absent fields and OTHER as the default category. Downstream functions can access expected keys directly under that contract. It also preserves unsupported packets in totals. This consistency is useful, but it does not validate arbitrary dictionaries supplied by an external direct caller.

## CAP-08. What is packet number one?

It is the first packet yielded by the capture reader, assigned with enumerate starting at one. It is not an IP ID, TCP sequence number or universal network identifier. Findings refer to these numbers so the analyst can locate evidence in this particular capture. A different file ordering can change positions even if traffic content overlaps.

## CAP-09. Does `len(packet)` equal PCAP file size?

No. It measures the packet representation's byte length. The capture file also has file/per-record metadata, and a captured packet may have been truncated during collection. The sample's summary totals 12,188 packet bytes, while the file's total on-disk length is larger. Do not call the summary a file-size measurement.

## CAP-10. How does the parser choose IPv4 or IPv6 addresses?

It checks IP first, then IPv6 in an elif branch, and reads src/dst from the selected Scapy layer. It does not construct a full model of tunnels or every nested network layer. The recognized generic addresses support grouping/counting, but they do not identify a person or establish ownership of a host.

## CAP-11. What protocols are accepted by the display filter?

TCP, UDP, ICMP, ARP and OTHER, with user text uppercased by argparse. DNS is metadata added to transport records, so DNS is not an allowed protocol choice. A direct call to filter_packets does not uppercase its argument; that conversion belongs to the CLI declaration rather than the filter function itself.

## CAP-12. Why is DNS metadata separate from protocol classification?

DNS is an application protocol that can be carried by transport protocols. A UDP record can therefore also be a DNS response with a name and response code. Keeping the checks independent allows both facts to be represented. Calling the UDP/DNS categories mutually exclusive would misdescribe the actual schema.

## CAP-13. What does DNS qr indicate?

In the DNS header, qr distinguishes query and response. The parser labels qr equal to one as response and uses the other branch as query. Only responses get the response-code field populated. That classification does not independently verify that a response is legitimate, matched to a query, or from a trustworthy resolver.

## CAP-14. What is NXDOMAIN?

It is the DNS non-existent-name response code, represented as rcode three here. The project counts bursts of those replies delivered to a client. Such failures can result from misconfiguration or typos as well as automation. The rule therefore produces an investigation lead rather than declaring malware or a domain-generation algorithm.

## CAP-15. Why normalize DNS names to lowercase and remove a trailing dot?

It reduces superficial representation differences when counting query names. A final dot represents an absolute DNS name's root, while case differences should not create separate ordinary name counts. This normalization is limited: the implementation uses the first question and does not provide complete IDNA or malformed-wire-name analysis.

## CAP-16. What happens if qname contains non-ASCII bytes?

If it is bytes, the parser decodes using ASCII with replacement on invalid data. That keeps this text extraction from failing on that condition, but the displayed name is not an exact preservation of all original bytes. For byte-accurate forensic interpretation, return to the original capture rather than trusting a lossy normalized text field.

## CAP-17. Why are ARP source fields different from IP source fields?

ARP is not an IPv4/IPv6 packet carrying TCP/UDP. It has its own sender/target protocol and hardware addresses. The parser keeps those in arp-specific keys, leaving generic IP fields empty. Consequently ARP activity is counted in its protocol/subcounts but not automatically included in the generic top-source-IP Counter.

## CAP-18. What do ARP operations one and two mean here?

One is an ARP request and two is a reply. The analyzer counts these selected operations, and the inspector maps them to readable labels. Other operation values would still be ARP category records without entering those request/reply subcounts. The project does not detect ARP spoofing or maintain an IP/MAC consistency baseline.

## CAP-19. Which ICMP messages does the summary count separately?

ICMPv4 type eight as echo request and type zero as echo reply. The inspector also has names for destination unreachable and time exceeded, but naming a packet type is not a detector. ICMPv6 uses different Scapy classes and is not fully covered by this ICMPv4 branch.

## CAP-20. Does “IPv6 supported” mean every IPv6 feature works?

No. The reviewed code extracts IPv6 addresses and recognizes the sample's TCP/UDP layers. It does not fully analyze ICMPv6, every extension chain, fragmentation or tunnels. In a viva I would describe the specific tested coverage and identify an explicit additional fixture/branch before claiming broader support.

## CAP-21. Explain a normal TCP handshake using the sample.

The generator builds SYN, SYN-ACK and ACK triplets for ten ordinary IPv4 connections. The summary counts both SYN and SYN-ACK as SYN-bearing packets because it tests flag membership. The initial-attempt detectors exclude ACK-bearing SYNs so server replies are not treated as new client attempts. No full stateful handshake tracker is implemented.

## CAP-22. Why can TCP flags be strings like SA or RA?

Scapy represents flag combinations in a readable form. SA combines SYN and ACK; RA combines RST and ACK. The code tests whether particular letters occur, not exact equality to one flag string in every rule. This supports combined reset flags while excluding ACK-bearing initial attempts where intended.

## CAP-23. Why do detectors not explicitly check protocol equals TCP?

They rely on the parser contract that TCP flags are populated for TCP records and otherwise None. Under that normalized schema, checking flags selects relevant records. An arbitrary hand-made dictionary with inconsistent protocol/flags could violate the assumption. A stricter model could validate that relationship rather than trust every caller.

## CAP-24. What does `analyze_traffic` mutate?

Its local Counters, integer totals and timestamp collection. It reads packet fields but does not intentionally edit packet dictionaries. It returns ordinary summary data. This is distinct from the detector sorting its own grouped lists, which changes those local lists' order while still leaving original record field values unchanged.

## CAP-25. Why only the five most common addresses/ports/domains?

It keeps terminal/report summaries manageable. The full packet metadata remains in the optional JSON, so the summary is not the complete frequency table. Most common means highest event count, not highest severity, most bytes or unique users. Equal-frequency ranking should not be overinterpreted as a security priority.

## CAP-26. What exactly is capture duration?

It is the maximum timestamp minus the minimum timestamp among normalized records, rounded to three decimal places in the summary. It is not the tool's execution time. A one-packet capture has span zero, and shuffled record order does not change max/min. The supplied sample spans 612.1 seconds.

## CAP-27. Does the top destination-port table separate TCP and UDP?

No. It counts destination-port numbers from both recognized transports under string keys. TCP 443 and UDP 443 would contribute to the same numeric key. If transport-specific service analysis were needed, use a compound `(protocol,port)` key and explain the JSON representation and tests for that change.

## CAP-28. Why count DNS domains only on queries?

Counting both query and reply as independent queries would inflate ordinary lookup activity. The analyzer increments domain popularity on query records, while replies enter response and NXDOMAIN totals. A missing/undecodable question name can leave a query counted without a domain-popularity entry. This is selected metadata, not complete DNS transaction reconstruction.

## CAP-29. What is a port scan in this implementation?

At least five distinct destination ports reached by SYN-without-ACK attempts from one source to one destination within ten seconds by default. That is one specific rule definition. It does not cover every scan style or establish intent. The minimum/window can be changed for this rule through the CLI.

## CAP-30. What is a host sweep in this implementation?

One source sends SYN-without-ACK traffic to at least five distinct destination IPs within the default ten-second window. Unlike the port rule, the group key is only the source. The destination port does not have to be the same across all hosts. Authorized discovery can produce the same observable pattern.

## CAP-31. Why use a source/destination pair for a port scan?

It asks whether one source probes several services on one host. If destinations were merged, ordinary connections to different servers could falsely look like a vertical scan. Host sweep intentionally asks a different multi-destination question. The grouping key is therefore part of the detection definition, not an arbitrary implementation detail.

## CAP-32. Why group repeated SYN by destination port too?

The rule measures repeated attempts to one service. Adding destination port separates repeated attempts to port 443 from attempts to port 22. Source port is not included, so changing client ephemeral ports still contributes. It does not prove these are retransmissions of the same TCP sequence or a denial-of-service event.

## CAP-33. Why group reset bursts directionally?

The key `(source,destination)` distinguishes resets A→B from B→A. That can help show which peer emitted repeated resets. Combining both directions would be a different metric and require a canonical undirected key. The code does not currently infer which endpoint caused the underlying connection problem.

## CAP-34. What does the NXDOMAIN detector count: unique names or replies?

Replies. It does not maintain a distinct-name Counter. Four matching response records to one client can trigger even if they refer to the same name. A distinct-domain extension would need to preserve duplicate counts during expiry, similar to the port/host Counter rules, and would change the rule's meaning.

## CAP-35. Why sort each group before applying the deque?

Expiry assumes the oldest event is at the front and the current event is newest. Capture file ordering may not guarantee timestamp order, so sorting makes that invariant explicit. The original full packet list is not reordered by sorting a separately accumulated group list. Evidence order follows time within the group.

## CAP-36. How does the sliding window expire an event?

It subtracts the oldest retained timestamp from the current event timestamp and removes old events while the difference exceeds the configured seconds. Equality remains inside the interval. After trimming, the active queue represents the rule's current event interval. The implementation expects sensible finite numerical times and should validate unusual NaN/infinite cases more strictly.

## CAP-37. Why use a while instead of one if for expiry?

Several old events may be outside the new interval after a time jump. One removal would leave additional expired events and inflate counts. The while repeats until the oldest remaining event fits. Each event is removed at most once, so this loop does not make the entire deque pass quadratic.

## CAP-38. Why is a Counter better than a set for active ports?

Duplicates need to survive one occurrence expiring. With ports 80,80,443, removing the first 80 should still leave port 80 active. Counter tracks two then one; a naïve set discard would remove the port entirely. A set can work only with additional duplicate-tracking logic, effectively recreating the needed counts.

## CAP-39. Why delete a key when its active count becomes zero?

Counter keeps zero-count entries unless explicitly removed. The trigger uses len(counter), so a zero key would incorrectly count as an active distinct value. Deleting at zero keeps stored keys equal to currently active ports/hosts. The queue and Counter must stay synchronized when each expired packet is removed.

## CAP-40. Why does “at least five” require `>=`?

Five is already enough under that wording. The original greater-than comparison waited for six resets or SYN attempts, contradicting the rule description. The correction is verified at threshold-minus-one, exactly threshold and a just-expired time case. A sample containing six events alone could hide the exact-five defect.

## CAP-41. What does break do after a finding?

It stops scanning further event windows for that group, not all groups and not the whole function. This avoids repeated overlapping findings in the current design but omits later separate episodes from the same group. A future episode-merging design would need clear overlap/gap behavior and corresponding tests.

## CAP-42. Why does a six-packet scan report five evidence numbers?

The first five distinct ports already meet the default threshold, and the detector stops for that source/destination group. The sixth sample event therefore is not in that first finding's evidence. The finding describes the first qualifying window, not the complete duration or full set of all scanning activity.

## CAP-43. Can one packet contribute to more than one detector?

Yes. Detectors independently examine the same full list, and their conditions can overlap. A SYN can contribute to a port-scan grouping and a host-sweep grouping, for example. Findings are not a mutually exclusive partition of packets, and their count is not the number of unique malicious packets or attacks.

## CAP-44. What happens with a slow scan?

If too few distinct ports coexist inside the chosen interval, this rule does not trigger even when a longer-term observer might consider the activity suspicious. That is a threshold-based false-negative risk. Extending windows or adding baselines changes memory/false-positive tradeoffs and requires representative evaluation, not simply a larger number chosen without evidence.

## CAP-45. Could a legitimate tool trigger these rules?

Yes. Authorized inventory, diagnostics, monitoring or repeated connectivity failures can cross the thresholds. The rule text and notes make the observable condition explicit. An analyst should correlate timing, asset role and authorized activity before concluding intent. Synthetic trigger success does not quantify the false-positive rate on real networks.

## CAP-46. Why is a repeated SYN not automatically a SYN flood?

This rule counts repeated initial attempts to a service. It does not measure half-open server state, resource exhaustion, traffic volume at scale or successful handshakes. Retransmissions can also create the pattern. The cautious title and note reflect that narrower evidence rather than claiming a denial-of-service attack is confirmed.

## CAP-47. How could NAT affect interpretation?

Many internal clients may share one observed source address, or capture location may show translated rather than original addresses. Grouping by the available source can combine distinct actors. The tool does not de-NAT traffic or identify users. Explain the capture vantage point before attributing behavior to a particular machine or person.

## CAP-48. How do out-of-order timestamps affect evidence numbers?

Each group's events are sorted by time, so the deque can work correctly under ordinary values. Evidence packet numbers then appear in temporal order and may not be ascending capture position. The numbers still refer to original reader positions. Sorting cannot fix an inaccurate clock or infer missing packets.

## CAP-49. What is the actual time complexity of detection?

For N relevant events, grouping is linear, sorting can be O(N log N), and the deque pass is linear because each event enters/leaves once. Final evidence/list-key sorting adds work at emitted findings. This is an algorithmic description, not a measured performance claim; the implementation also retains O(N) records and group references.

## CAP-50. Does protocol filtering reduce memory use or detector input?

No. Reading, summary and all rules happen on the full record list before the display subset is used. JSON also includes full records. A processing filter would require an explicitly different pipeline and report semantics. The current CLI help describes filtering displayed packets, and the viva answer should follow that behavior.

## CAP-51. What does `--packet 101` do?

It validates that 101 is in the capture range and inspects `packets[100]`. In the supplied fixture this is the first ICMP echo request because earlier blocks occupy packets 1–100. Processing continues afterward, so this option does not restrict all analysis to one packet or bypass other rule computation.

## CAP-52. Which options actually change detector thresholds?

Only `--min-ports` and `--window` are forwarded to detect_port_scans. The other four detectors are invoked without override arguments and retain their defaults. This can surprise users, so the documentation states it clearly. A future profile could expose per-rule settings, with tests ensuring the intended configuration reaches every call.

## CAP-53. What if I run only `python main.py sample.pcap`?

The code parses, analyzes and detects but normally prints only the banner because no summary/packet/export display flag is selected. It still does work internally. Adding a default visible summary would be a usability improvement, but the current behavior should be described honestly rather than assuming all CLI tools show results automatically.

## CAP-54. Why can JSON include sensitive information even without payload dumps?

Addresses, queried domains, ports, timing and traffic relationships can identify private systems or behavior. CAPTRIVEX exports all normalized records, not just aggregate counts. The bundled sample is fictional, while real captures/reports need appropriate handling. A file extension or JSON formatting does not make data anonymous.

## CAP-55. What protects the capture from being overwritten by JSON?

Main rejects equal resolved input/output paths before parsing. The test verifies that obvious same-file case leaves the input bytes unchanged. Other aliases such as hard links deserve additional protection, and hashing after reading does not guarantee the file remained unchanged. This is one useful guard, not complete forensic immutability.

## CAP-56. What is the hash computed over?

The original capture file's bytes, read in chunks at export time. It is not a hash of summary JSON, packet dictionaries or only suspicious packets. Reformatting JSON leaves the input digest unchanged. A stronger workflow should account for changes between analysis and hashing if forensic integrity requirements are higher.

## CAP-57. How do you know the sample has 200 packets?

The generator asserts the constructed list length before writing, and the parser-based regression reads the actual fixture and checks its record count. These are two different checks: construction intent and file-reading integration. They do not establish real-world detection accuracy, validate every packet semantic, or measure the application on large captures.

## CAP-58. How is the sample traffic safe to generate locally?

The script constructs packet objects, assigns timestamps and writes them with wrpcap. It does not call send or sniff. Its addresses/domains are fictional example data. Constructing a Scapy packet is not the same operation as transmitting it; a library's wider capabilities do not imply those actions occur here.

## CAP-59. Why does fixture time not take ten real minutes to generate?

The script assigns numeric packet.time values rather than sleeping until those moments. A 612.1-second capture span is synthetic event metadata, not generator runtime. The analyzer later subtracts those assigned times. This illustrates the difference between event time represented in data and actual wall-clock execution time.

## CAP-60. What happens if someone imports `create_sample.py`?

Its top-level loops construct packets and write the fixture because there is no main guard around generation. That is an import side effect and a refactoring opportunity. Tests deliberately read the existing fixture instead of importing the module. A reusable design would expose construction functions and call writing only under a direct-execution guard.

## CAP-61. Explain the fixed filter bug with a concrete input.

With UDP,TCP,TCP and a TCP filter, the old return inside the loop processed UDP and returned an empty list immediately. The corrected return runs after all three iterations and returns the last two records. Empty input now returns an empty list consistently. The regression checks no-filter behavior too, preventing a partial correction.

## CAP-62. Explain the reset-attribution bug.

The group-loop destination was unpacked into a misspelled name, but the finding referenced another destination variable left from earlier iteration. That could report the wrong peer when several groups existed. Correct binding and a two-destination regression test address it. Evidence correctness matters even when total finding count appears unchanged.

## CAP-63. Why does a one-group demo not catch every grouping bug?

If a stale value happens to equal the only group's value, output can look correct despite flawed variable binding. Multiple distinct groups force attribution to differ, exposing the issue. This is why test design should target the mistaken assumption rather than simply repeat a larger version of the happy-path fixture.

## CAP-64. What failures are caught, and what is shown to the user?

The parser wraps selected capture-reading failures, and main catches OSError/ValueError from processing, prints a traceback and returns one. Argparse handles argument errors separately. A concise user error plus optional debug traceback would improve usability. Catching everything indiscriminately would risk hiding programming defects or suggesting an unreadable capture is clean.

## CAP-65. How would you handle a much larger capture?

Redesign around incremental records, bounded per-key state and controlled evidence storage rather than append everything. Address event ordering, late data, expired groups and report size too. Simply using PcapReader is insufficient because it is already used while all normalized records are retained. Benchmark the redesigned version before claiming throughput improvement.

## CAP-66. How would you add distinct source count?

The source Counter already has one key per recognized generic source IP, so len(sources) provides that count. Add a named summary field and presentation/JSON handling as needed. Test empty input, repeated records from one source and multiple sources. Call it distinct IPs, not distinct people, devices or users without additional evidence.

## CAP-67. How would you add a DNS display filter?

Decide whether filtering should select records with dns_type rather than alter their transport category. Add explicit CLI semantics and tests for query/reply/non-DNS records. Keep statistics/detection behavior clear: a display-only feature should not silently change full-capture analysis. Avoid pretending DNS is always UDP, since the application metadata concept is broader.

## CAP-68. What evidence would be needed to claim an accuracy percentage?

A representative labeled dataset, defined positive/negative conditions, evaluation protocol and counts of true/false positives and negatives. The synthetic sample is constructed to cross rules and cannot supply a meaningful production accuracy rate. State that the implemented examples work, then describe how broader evaluation would be designed.

## CAP-69. What is your strongest code-level learning from this project?

Match control flow and boundary conditions to the written rule, and make evidence traceable. The misplaced return, greater-than thresholds and stale destination each show a different way plausible output can be wrong. A strong answer explains a trigger and regression rather than merely saying “I learned Python and cybersecurity.”

## CAP-70. What would you improve first and why?

For a small next change, improve finite-number/profile validation and clearer CLI behavior, backed by focused tests. For a large-file goal, prioritize bounded-state processing and evidence limits. The priority depends on the intended use. Distinguish your proposed roadmap from features actually present in this reviewed version.


# Viva question bank C: WebSentry

## WEB-01. What problem does WebSentry solve?

It makes selected HTTP configuration and access-policy checks reproducible with a small readable scanner. A profile defines the approved target, identities and expectations, while reports preserve the interpreted evidence. It does not discover every vulnerability automatically or replace a penetration test. The localhost lab provides a controlled demonstration independent of third-party websites.

## WEB-02. What are its inputs and outputs?

Inputs are URL, YAML/JSON profile, format and output directory. Outputs are a terminal summary, HTML/JSON reports and an in-memory report returned by run_scan. The profile includes scope, identity credentials and explicit comparisons; the report deliberately omits the identities dictionary and raw bodies. Paths and custom text can still be sensitive.

## WEB-03. Why use a profile rather than only a URL?

A URL does not tell the scanner which accounts may access which resource, which paths are approved or what request budget is acceptable. A profile makes those expectations explicit and reproducible. Incorrect expectations can still produce misleading conclusions, so configuration is part of test correctness rather than an unquestionable source of truth.

## WEB-04. What is an HTTP request?

It is a method and target with headers and sometimes a body sent to a server. WebSentry's wrapper permits GET, HEAD and OPTIONS and constructs a scoped URL before sending. The check module's intention does not bypass that wrapper. The scanner interprets responses rather than rendering a complete browser page.

## WEB-05. What is an HTTP response?

It contains a status, headers and possibly a body. Requests exposes these through Response fields such as status_code, headers, text and json(). A status alone is not enough to determine resource ownership or whether protected data leaked. WebSentry combines selected fields with configured expectations for its access comparisons.

## WEB-06. What does GET mean in this project?

It is the default request method used to retrieve selected responses. The tool does not submit form values or send POST through the wrapper. However, a poorly designed server can change state on GET, so allowed method names do not guarantee harmless target semantics. The profile must select suitable authorized endpoints.

## WEB-07. How does HEAD differ from GET?

HEAD requests response metadata without the normal response body. The lab reuses its GET route logic but reply suppresses body writing when the command is HEAD. The wrapper permits HEAD, although the supplied check flows primarily call GET. Permitting a method is different from exercising it in every scan.

## WEB-08. What does OPTIONS do, and is the lab's OPTIONS a full preflight?

OPTIONS can describe communication options. The lab replies 204 with an Allow header, but that is not a complete credentialed CORS preflight implementation. WebSentry does not automatically run a browser preflight because the wrapper permits OPTIONS. It currently makes selected HTTP observations rather than browser-equivalent cross-origin requests.

## WEB-09. What do 200, 301, 401, 403, 404 and 500 imply?

They broadly indicate success, redirection, missing/failed authentication, refusal, absence/concealment and server failure. They do not alone prove the body is the expected resource or that it contains no private data. The scanner disables redirect following and uses selected JSON evidence. Inconclusive responses must not silently become proof of security.

## WEB-10. Why not automatically follow a 302 login redirect?

Following can create another request to a different host, scheme, port or path before scope revalidation. The shared client intentionally leaves redirect responses visible. This limits full login-flow analysis, but preserves a simpler request boundary. A future redirect implementation should resolve and validate every hop, with explicit limits and credential-handling rules.

## WEB-11. What is an origin?

The combination of scheme, hostname and effective port. HTTP and HTTPS differ, as do two ports on one host. Paths and query values are not part of origin. The resolver compares this tuple after URL joining; it does not treat all names resolving to one IP as the same approved origin.

## WEB-12. What does allowed_hosts enforce?

It requires the selected target hostname to be explicitly listed in the profile before sessions are created. Later actual requests are still restricted to the selected exact origin. A hostname list is not a DNS/IP pinning mechanism, nor external proof of authorization. Host normalization handles case and final dots, not every network risk.

## WEB-13. What does allowed_paths enforce?

It checks the resolved decoded path against approved prefixes with a path-segment boundary. `/api` permits `/api/profile` but not `/api-admin`. A root prefix permits all paths on the selected origin. Falsy lists skip this block in current code, so future schema validation should define and enforce empty-scope semantics explicitly.

## WEB-14. Why validate the joined URL rather than the original link?

An absolute or protocol-relative reference can replace the destination during urljoin. Validating only a starting target would miss that change. WebSentry compares the result's origin and path before fetch sends it. URL joining is a convenience for correct references, not an automatic scope-safety function.

## WEB-15. How do relative and root-relative links differ?

From `/docs/index.html`, `details` refers to `/docs/details`, while `/details` starts from the origin root. The crawler must use the current document as the base. The reviewed fix covers anchors and forms. Different trailing-slash bases also change reference resolution, so a base URL should not be treated as arbitrary string concatenation.

## WEB-16. Why reject encoded dot segments and backslashes?

Different layers may decode or normalize paths differently, letting a superficially approved prefix reach another path. The reviewed resolver rejects those ambiguities after one decode and also rejects remaining percent escapes/control characters. That narrows supported URLs. It does not prove every backend/proxy interpretation is identical or create a complete network sandbox.

## WEB-17. Why retain query strings for requests but hide them in reports?

The configured endpoint may require query values to behave correctly. Removing them from the actual request would change the test. Display redaction replaces the query with a marker, and crawler inventory stores parameter names separately. Secrets in paths or labels remain a separate concern not solved by hiding the query.

## WEB-18. What is a fragment, and why remove it?

A fragment identifies client-side document context and is not normally part of the HTTP request target sent to the server. The resolver/display function drops it, avoiding duplicate or sensitive display details. This does not implement JavaScript route navigation; the crawler is an HTTP/HTML parser rather than a browser interpreting client-side state.

## WEB-19. Why preserve explicit port zero in origin comparison?

Zero is an explicitly provided numeric value, not the absence sentinel None. The previous `port or default` expression conflated the two because zero is falsy. The corrected comparison keeps the literal origin distinction. Whether an actual connection to port zero is appropriate is a separate validation/use question.

## WEB-20. Is this a complete SSRF defense?

No. Origin/path checks do not pin DNS answers, constrain every proxy environment behavior or model all backend normalization. The tool is designed for local use against explicitly approved targets. Offering it as a public scanning service would require stronger egress/address controls and isolation. Do not turn a useful scope check into an unsupported security guarantee.

## WEB-21. What is a Requests Session?

It carries cookies, default headers and pooled connection state across requests. WebSentry creates one for each named identity plus anonymous so their cookie jars do not mix. Session reuse makes comparisons practical, but valid credentials and expected policy still need verification. A Session object is not itself an authenticated user until the server interprets its credentials.

## WEB-22. Can the anonymous session receive cookies?

Yes. A public page can set a visitor cookie and Requests will retain it in that session. In the lab, that visitor cookie does not authenticate because the lab checks a different cookie name. Anonymous means the reserved test role was not configured with a named user's credential, not that its jar is always physically empty.

## WEB-23. Why reserve the identity name anonymous?

Allowing a profile to overwrite that session could turn the supposed guest comparison into an authenticated comparison and invalidate conclusions. The constructor rejects that literal name. This prevents one configuration mistake but does not verify that two other configured names contain distinct or correctly labeled credentials.

## WEB-24. How are real cookie values loaded?

A profile may name an environment variable using cookie_env and provide cookie_name. The constructor reads the value and rejects a missing/empty variable. This keeps the value out of the tracked YAML when used correctly. It does not encrypt it, prevent all process exposure or validate the server identity associated with that token.

## WEB-25. Does the tool log in by itself?

No. It uses preconfigured authorized cookies/headers. There is no form-login submission, password guessing or credential acquisition flow. The local lab's fictional tokens make the comparison reproducible. Adding login automation would need separate endpoint semantics, safe credential handling and tests; it should not be assumed from session support.

## WEB-26. What happens if session creation fails halfway?

An exception can occur after some Session objects exist but before run_scan enters its cleanup try/finally. Those partial sessions are not currently closed through that caller block. Profile prevalidation and constructor-local cleanup would address the gap. This is a resource-handling limitation, distinct from finding accuracy.

## WEB-27. Why share the request count dictionary?

All check modules should consume one overall budget instead of each resetting a private counter. Dictionary mutation is visible across calls, so state['requests'] tracks attempts throughout the scan. The current sequential code does not provide a concurrent atomic limiter; parallel requests would need synchronization and carefully owned sessions.

## WEB-28. Does a timeout consume a request budget slot?

Yes. The counter is incremented before the actual request, so a failed/timeout attempt still counts. A request rejected earlier for method, identity, URL or exhausted budget does not reach that increment. This prevents repeated transport failures from evading the intended attempt limit, while the report label remains an attempted-call metric.

## WEB-29. What does the `(3,7)` timeout mean?

It sets Requests' connect/read wait behavior, not a seven-second total scan deadline. Multiple calls, delays and streaming read behavior affect overall duration. Normal response handling can still load a large body. A robust scanner would separately enforce body-size and broader elapsed-time budgets if those were requirements.

## WEB-30. How is the request delay applied?

No delay precedes the first attempt. Later attempts sleep for the configured nonnegative delay before incrementing/sending. Actual rate also depends on response duration, and the code is sequential. Clamping ordinary negative values is not complete numeric validation; malformed, NaN or infinite settings require deliberate handling in a stronger profile schema.

## WEB-31. What is User-Agent used for?

It identifies the client in a request header; this project uses a WebSentry label. It does not authenticate the operator or grant scope permission. A caller-supplied header can override the per-call dictionary entry in this wrapper. Server behavior may vary by headers, so they are part of the request context.

## WEB-32. Does fetch disable TLS verification?

No explicit disabling parameter is supplied, so Requests retains its normal verification behavior. That does not mean the HTTP localhost demo tests TLS, certificates or HTTPS deployment. A separate controlled HTTPS setup would be needed for those integration questions. State the absence of a bypass rather than claiming all TLS settings were audited.

## WEB-33. Why do checks return findings and errors separately?

A failed or inconclusive check is different from a demonstrated issue or a clean result. Separate collections allow the report to show both evidence and coverage gaps. A timeout should not become “no vulnerabilities.” The main coordinator merges the two result types into the appropriate report fields rather than treating all messages as findings.

## WEB-34. What are the finding dictionary fields?

ID, category, title, severity, status, endpoint, observed, expected, remediation and evidence. The shared factory supplies a consistent shape and redacts displayed query details. It does not itself decide whether evidence is sound; callers provide that interpretation. IDs are assigned centrally after checks finish and reflect the current run's ordering.

## WEB-35. How do severity and status differ?

Severity concerns likely impact/priority; status concerns the strength/type of evidence. A HIGH confirmed access-policy comparison differs from a MEDIUM potential CORS reflection or INFO missing-policy observation. Confirmed is relative to supplied expectations. Neither severity text nor report color is a computed exploit probability or an independently verified CVSS score.

## WEB-36. Which headers are checked?

X-Content-Type-Options, enforced Content-Security-Policy and Referrer-Policy for HTML, plus a limited Strict-Transport-Security presence check for HTTPS. These are selected response-configuration checks, not every security header or every endpoint. The code does not parse complete CSP quality or prove that a missing header creates a specific exploit.

## WEB-37. What does nosniff do conceptually?

It tells supporting browsers not to infer certain resource types in ways contrary to declared type. The checker expects the literal nosniff value after normalization. Its absence becomes a potential configuration issue. It does not prove a MIME-confusion exploit exists, and setting it does not fix all content injection or application validation flaws.

## WEB-38. What is CSP, and why is its absence informational here?

Content Security Policy lets a site declare browser restrictions on resource execution/loading and related behavior. A missing policy is a defense-in-depth observation, not proof of XSS. The checker looks for enforced-header presence on HTML, not the quality of every directive. A permissive present policy can therefore pass this limited absence check.

## WEB-39. Does CSP-Report-Only satisfy the enforced CSP check?

No. The code looks up Content-Security-Policy specifically. A report-only policy collects reports without the same enforcement behavior, so treating it as equivalent would overstate protection. The checker still does not decide whether a present enforced policy is appropriate; that would require directive-aware evaluation and application context.

## WEB-40. What is Referrer-Policy?

It controls what referrer information a browser includes in certain outgoing requests. The checker notes missing explicit policy on HTML and suggests deliberate configuration. Browser defaults and application needs matter, so missing the header alone is not proof of information theft. The current check inspects presence rather than every policy value.

## WEB-41. Why check HSTS only on HTTPS responses?

HSTS is a browser policy associated with securely received HTTPS behavior. Treating ordinary HTTP loopback absence as the same production HTTPS issue would be misleading. The implementation checks only directive presence on HTTPS URLs. Its HTTP lab therefore does not validate transport or HSTS deployment, and zero findings there cannot prove HTTPS hardening.

## WEB-42. Why is `max-age=0` a blind spot?

The checker searches only for `max-age=` text, so zero satisfies presence even though zero removes stored HSTS policy rather than enabling a protective duration. Malformed text can also be mishandled. A better implementation would parse/validate numeric directives and test positive, zero, malformed, absent and HTTP cases.

## WEB-43. What is the difference between Cookie and Set-Cookie?

Set-Cookie is a server response header setting cookie state; Cookie is a client request header sending selected cookies back. The scanner inspects Set-Cookie attributes, while the lab reads Cookie to map fictional sessions. Confusing the direction would misidentify which side controls attributes and when those attributes are available to inspect.

## WEB-44. Why use raw header getlist for Set-Cookie?

There may be multiple separate fields and cookie date attributes can contain commas. A merged dictionary string is not a safe simple comma-delimited list. The helper prefers preserved lines and falls back only when that capability is unavailable. Tests provide a fake raw collection to exercise this path without real networking.

## WEB-45. What does HttpOnly protect?

It restricts normal JavaScript access to that cookie. It does not prevent injected script from making actions in the victim's page context or solve every XSS consequence. WebSentry flags its absence for likely session cookies as a configuration concern. The heuristic does not prove that every matched cookie is actually used for authentication.

## WEB-46. What does Secure protect?

It limits cookie transmission to secure transport in supporting browser behavior. It is different from HttpOnly and does not encrypt a cookie value at rest. The checker warns only on HTTPS responses lacking that attribute. The plaintext localhost fixture is not a test of actual HTTPS cookie transport.

## WEB-47. What does SameSite control?

It affects when cookies are sent in cross-site contexts, with different settings for application compatibility and risk. It is not the same thing as CORS and not a universal CSRF solution. The current implementation checks whether an explicit attribute exists, not every recognized value or required attribute combination.

## WEB-48. Why is the cookie-name heuristic imperfect?

Substring matches session/auth/token/sid can miss an unusual real session-cookie name or include an unrelated cookie. That creates false-negative/false-positive risks. A profile option explicitly identifying session cookies would be more reliable for known targets. Name matching alone does not prove cookie sensitivity, entropy or lifecycle quality.

## WEB-49. Does the cookie check validate expiry, domain and path?

No comprehensive validation of those attributes is implemented. It focuses on selected flag presence for heuristic session-like names. A cookie can have all checked flags and still have overly broad scope, weak value or poor invalidation. State the actual checked conditions before discussing a proposed broader cookie assessment.

## WEB-50. What happens to malformed cookie lines?

Selected parsing failures are caught and the line is skipped. The code does not currently add a specific inconclusive message for every malformed line, so absence of a finding can include skipped input. Stronger reporting could expose parse limitations without printing cookie secrets. Tests should cover malformed and multiple-header behavior before broadening claims.

## WEB-51. What is the same-origin policy?

It is a browser security model limiting how one origin's scripts interact with another origin's data. It is different from the scanner's operator-defined request scope. Requests is not a browser and does not enforce browser response-sharing policy. WebSentry therefore inspects signals without pretending its successful HTTP read proves browser exploitability.

## WEB-52. What is CORS?

It is the browser/server mechanism for permitting selected cross-origin response access. Related headers describe which origin and credentials are allowed. It is not a replacement for authentication or authorization on the server. The scanner's test asks whether a configured endpoint reflects a chosen origin with credentials, then reports that as potential evidence.

## WEB-53. What exactly triggers the CORS finding?

A 200 response with Access-Control-Allow-Origin exactly matching the supplied test-origin string and Access-Control-Allow-Credentials normalized to true. That is the implemented conjunction. It does not check a private field or execute a browser, and it does not assess every origin. A single qualifying response is a lead requiring contextual validation.

## WEB-54. Why not flag wildcard plus credentials as the same exposure?

Browsers do not permit credentialed response sharing using Access-Control-Allow-Origin wildcard. Reflection of a specific untrusted origin with credentials is a different condition. The regression test protects this distinction. The wildcard configuration may merit other review, but the scanner deliberately does not mislabel it as that particular credentialed browser exposure.

## WEB-55. Why can a reflected-origin response still be nonexploitable?

The browser may not send needed cookies, a preflight may fail, third-party-cookie policy may block the flow, or the response may expose no private information. The code does not validate those prerequisites. That is why it uses potential rather than confirmed and why a Python client response is not a browser proof.

## WEB-56. Does the CORS test-origin value get full origin validation?

No. The code uses a basic HTTP/HTTPS prefix check, not complete parsing of a serialized origin. A malformed configured value can weaken the interpretation. This belongs in full profile validation. The default fictional origin is a clear controlled value, but a sound default does not validate every user-supplied profile.

## WEB-57. Why mention uppercase credentials-header values as a limit?

The code lowercases the value, potentially accepting nonstandard uppercase text as true while browser grammar is stricter. It also does not normalize every whitespace case. These details show that string comparison can overapproximate or miss real browser interpretation. Potential wording and additional browser-context validation remain necessary.

## WEB-58. Does the tool execute JavaScript to test CORS?

No. It sends HTTP requests with an Origin header through Requests. It cannot reproduce browser cookie restrictions, response blocking, script execution or DOM access by that operation alone. A future browser validation component would be a separately scoped feature with its own controls, not something already provided by BeautifulSoup or HTML reporting.

## WEB-59. What is authentication?

It establishes who is making a request through acceptable credentials or a session. WebSentry compares a designated protected field as guest and as a test identity. It does not measure password strength or discover every login flaw. The local lab's profile endpoint requires a valid fictional session in both vulnerable and secured modes.

## WEB-60. What is authorization?

It decides whether an established identity may access a particular resource or action. Bob can be validly logged in and still be prohibited from Alice's invoice. The scanner uses explicit allowed/prohibited identities and expected resource fields. Authentication success alone cannot establish permission to every object or admin function.

## WEB-61. What is horizontal privilege escalation in the lab?

Bob, an ordinary logged-in user, reads Alice's invoice resource. Their general privilege level is similar, but the ownership boundary is crossed. The profile supplies owner Alice as the expected protected evidence. Secure mode denies Bob while still allowing Alice, which demonstrates the intended comparison rather than merely removing all access.

## WEB-62. What is vertical privilege escalation in the lab?

Alice receives settings intended for the admin role in vulnerable mode. The allowed admin positive control verifies the resource and expected access_level field. Secure mode denies Alice and allows admin. This is a role boundary rather than another same-level user's object, illustrating a different authorization policy with the same comparison engine.

## WEB-63. Does the scanner automatically find IDOR/BOLA everywhere?

No. It tests specified read-only endpoints and supplied expected ownership/role values. It does not enumerate every identifier, infer policy from object names or crawl all authenticated states. The correct claim is a configurable comparison method demonstrated on horizontal/vertical cases, not comprehensive automatic access-control discovery.

## WEB-64. What is the authentication positive control?

The authenticated identity must return status 200 and a non-None value in the configured protected JSON field. Without that reference, the guest comparison is inconclusive. A mislabeled/expired credential can therefore prevent a reliable conclusion. Selecting a genuinely private and meaningful field is also part of the control's validity.

## WEB-65. Does the guest need HTTP 200 for an authentication finding?

Not in the current condition. If the authenticated positive control works and a guest body exposes the same non-None protected value, a finding can be emitted even with an error status. Status text does not remove leaked data. This differs from the authorization module's current early treatment of selected denial statuses.

## WEB-66. Why is a public constant a bad protected field?

Both guest and authenticated responses may legitimately share it, so equality can create a false claim of private-data exposure. A field should represent the protected resource and expected policy, preferably with type/context checks where needed. Automated comparison is only as meaningful as its selected evidence and policy assumptions.

## WEB-67. What does json_value do with missing, null, false and zero?

Missing keys and explicit JSON null become None. False and zero remain actual non-None values, although Python equality can consider them equal. The authentication condition rejects None but may accept other falsy values. This is why checking `is not None` differs from simple truthiness and why typed evidence policies can be useful.

## WEB-68. Does json_value support dotted nested fields?

No. It retrieves one top-level dictionary key. A configured string like `user.email` would be treated literally as a key, not traversed as nested objects. Nested-field support would require a specified path format, missing/type behavior and tests. It should not be assumed merely because JSON can contain nested objects.

## WEB-69. What is the authorization positive control?

The allowed identity must return 200, nonempty dictionary data and the expected protected field/value. If it fails, the case is recorded inconclusive rather than clean. The code fetches both allowed and prohibited responses before evaluating the control, so a failed control does not undo the already-attempted second request.

## WEB-70. Why is HTTP 200 from Bob insufficient on its own?

Bob might receive a login page, generic message or different resource. The checker also requires JSON dictionary evidence matching the configured expected value after the allowed account has verified it. This reduces one class of false positives. It still depends on selecting a meaningful field and does not compare every possible data leak.

## WEB-71. What happens if Bob returns 403?

The current authorization checker accepts 403 as expected denial and adds no finding for that case. The same early branch covers 401/404. It does not inspect those bodies for matching protected data, which is a documented blind spot. A denial status is useful evidence but cannot universally prove the body is harmless.

## WEB-72. What happens if Bob returns 200 with a different owner?

If Alice's positive control is valid but Bob's dictionary does not match the expected protected value, the current code records an inconclusive unexpected response. It does not label that as the configured violation. Investigate whether the endpoint legitimately personalizes data, the profile expectation is wrong, or another sensitive field needs assessment.

## WEB-73. What if the allowed account is broken and Bob is denied?

The case remains inconclusive because the tool never established the expected resource through the positive control. Calling it safe would confuse a failed test setup with correct access control. Repair the allowed identity/profile or endpoint selection first. This is a key reason separate errors/inconclusive counts remain visible in the report.

## WEB-74. What if expected_value is None and the field is absent?

Dictionary.get also returns None for an absent field, so a poorly validated profile can create ambiguous matches in otherwise nonempty data. The demo avoids that by using clear string values. A stronger validator should require meaningful fields/expectations and distinguish absence from explicit null where the policy requires it.

## WEB-75. What is an inconclusive result?

It means the implemented test lacked reliable evidence to decide the configured condition, such as a failed positive control or unexpected response. It is neither a confirmed issue nor proof of security. Showing it separately lets an examiner/analyst understand what was attempted and what still needs manual investigation or corrected setup.

## WEB-76. Why use breadth-first crawling?

A queue processes starting pages, then their immediate links, then deeper links, making depth limits easy to understand. Each work item stores URL/path and depth. This is a small inventory design, not proof of complete application mapping. JavaScript-only routes, authenticated states and unlinked endpoints can remain outside discovered pages.

## WEB-77. How does visited prevent loops?

An absolute URL already in the set is skipped rather than fetched again by the crawler. The queue is also checked before adding a duplicate candidate. Different query URLs can still be distinct while their displayed form hides values. The shared request cap remains an additional bound beyond page/depth controls.

## WEB-78. Do failed crawler fetches count as visited?

Yes. The URL enters visited before fetch, so a failed attempt still consumes a visited slot and is not repeatedly retried through the same path. Successful endpoints therefore need not equal visited count. This is current behavior, and a future retry policy should distinguish attempts from successful inventory without creating uncontrolled loops.

## WEB-79. Are forms on the maximum-depth page inventoried?

Not in the current flow. The response is recorded as an endpoint, then the depth condition skips HTML parsing, including form discovery. An examiner can ask this to test statement order. If form inventory at the boundary is desired, split form parsing from link-expansion depth checks and add a regression.

## WEB-80. What parameter data is stored?

The crawler stores query parameter names from parse_qs keys, not their values. Default parse_qs behavior omits blank-value entries, which can under-inventory names such as `q=`. Displayed URLs hide the whole query. This is a limited metadata choice rather than a full input surface map or secret-redaction guarantee.

## WEB-81. Does discovering a form submit it?

No. The crawler records approved action, declared method and named fields. A form declaring POST can appear in inventory even though fetch rejects POST. Observation of markup and execution of an operation are separate. No SQL injection, CSRF submission or password test is performed just because a field is listed.

## WEB-82. Does BeautifulSoup act like Chrome?

No. It parses supplied HTML text into searchable elements; it does not execute scripts, perform browser navigation, apply CORS enforcement or manage all rendering state. That makes it suitable for simple link/form inventory. It also means client-side applications and browser-dependent flows need different tooling before claiming complete discovery.

## WEB-83. Are discovered endpoints automatically scanned for every check?

No. Discovery creates inventory, while configured CORS/authentication/authorization cases remain explicit profile lists. Header/cookie inspection is based on the initial response in this pipeline. A discovered endpoint count is not equivalent to complete security testing of each endpoint. An expansion would need clear request-budget and policy rules.

## WEB-84. Why does the admin test work without a home-page link?

The authorization profile explicitly specifies `/api/admin/settings`. Discovery is not the only source of paths used by checks. This separates known-policy testing from opportunistic HTML inventory. The supplied scan therefore inventories four pages but also tests a configured admin path, explaining why counts across stages use different units.

## WEB-85. What is Jinja2 doing here?

It renders a static HTML template with the completed report dictionary. Environment/loader configuration finds the local template and selects autoescaping. This is reporting, not a server application framework in the scanner. Once written, the self-contained HTML can be viewed without the lab or scanner continuing to run.

## WEB-86. Why is autoescaping important?

Target/profile-controlled strings should appear as text rather than active tags or scripts in a report. Jinja2 escaping changes markup-sensitive characters accordingly, and a regression tests a script-looking value. Escaping is not redaction: an escaped credential would still be readable. Sensitive-data omission must happen separately during report construction.

## WEB-87. What do `{{ }}` and `{% %}` mean?

Double braces insert an expression's rendered value, while statement delimiters control loops/conditions. The report repeats finding cards and inventories with loops and uses conditions for empty/error messages. Filters such as join and lower affect display. The template should not be mistaken for Python being executed in the target browser.

## WEB-88. Are the HTML report's colors a risk-scoring algorithm?

No. CSS maps already-supplied severity classes to visual styles. The check modules choose severity strings; the template displays them. Responsive and print styles improve reading but do not verify evidence or calculate exploit probability. A polished report can still contain a mistaken conclusion if input policy or check logic is wrong.

## WEB-89. Does JSON omit all secrets automatically?

No general-purpose redaction engine exists. Normal construction excludes identities, raw bodies and selected protected values and hides URL queries. Paths, scope data and custom case names can still be sensitive. The integration tests check selected fixture strings, which is valuable but not a universal data-loss-prevention guarantee.

## WEB-90. What happens if HTML generation fails after JSON writing?

In both mode JSON is written first, so it can remain even if template rendering or HTML writing later fails. The function is not an atomic two-file transaction. It returns paths only when execution reaches the return. A stronger reporting workflow could write temporary files and publish them after all formats succeed.

## WEB-91. Why do reports get overwritten?

The generator uses fixed filenames in the chosen output folder. Repeating a scan in that folder replaces those files. Separate vulnerable/secure directories preserve comparisons, as the demonstration commands do. Timestamped run folders would be a useful extension, but are not silently provided by the current default.

## WEB-92. What does the lab's token map represent?

It maps fictional session cookie values to Alice, Bob and admin for deterministic testing. It is not secure token issuance, encryption, expiry or password verification. The point is to provide known identities for access comparisons. The lab's intentional weaknesses and hardcoded demo values should not be presented as a production authentication implementation.

## WEB-93. Why calculate Content-Length after UTF-8 encoding?

HTTP length is measured in bytes, and a Unicode character can occupy multiple UTF-8 bytes. Calculating character count first could produce an incorrect header. The lab encodes content, then uses len(body) and writes those bytes. This is representation correctness, independent of the security check interpretation.

## WEB-94. What is self in DemoHandler methods?

It is the handler instance associated with the current request, giving access to headers, path, command and output stream. The server/framework passes it through method binding. The class-level secure_mode is shared run configuration, while request fields belong to that instance. Confusing the scopes can create unintended shared state.

## WEB-95. Why bind the lab to 127.0.0.1?

It keeps the deliberately vulnerable training server on the local loopback interface. The CLI port option does not change the bind address. That supports controlled demos but is not an application hardening certification. Exposing the fixture publicly would change its risk and is not part of the intended test design.

## WEB-96. What is the vulnerable-versus-secure result?

With the supplied profile, vulnerable mode produces eight observations/findings: three headers, two cookies, one potential CORS and two authorization. Secured mode produces zero for those checks. Both attempt twelve requests and inventory four endpoints with zero errors in the checked runs. This comparison does not establish broad application security.

## WEB-97. Why is there no authentication finding in the vulnerable demo?

The profile endpoint requires login in both modes. Vulnerable mode intentionally weakens authorization after login, not every possible security control. The authentication module exists and runs but its condition does not match this fixture. A separate controlled guest-data-leak response would be needed to demonstrate that finding path.

## WEB-98. Can zero findings mean the scan failed to assess important behavior?

Yes. The profile may omit endpoints, checks may lack meaningful protected fields, browser-only behavior may be absent from discovery, or errors may make tests inconclusive. Read scope, errors and methodology as well as finding count. The secured fixture's zero demonstrates its configured examples only, not a universal pass certificate.

## WEB-99. How would you improve the tool first?

Validate the complete profile before sessions/networking, clean up partial construction and add stronger protected-field/status edge cases. Parse effective HSTS/cookie values and bound response sizes for robustness. A browser-backed mode or public service is a larger separate design. Priorities should follow intended use, and proposed features must not be described as implemented.

## WEB-100. How do you defend the project's scope honestly?

State exactly which endpoints, methods, values and expectations were tested and what the evidence showed. Explain that CORS is potential, header absence is contextual and confirmed access cases depend on configured policy. Then demonstrate a passing regression and a remaining limitation. Accurate boundaries show stronger understanding than claiming a complete automated penetration test.


# Viva question bank D: testing, debugging and design

## TEST-01. What is a unit test in these projects?

It checks a small behavior with a controlled input, such as filtering three records or interpreting a fake Response. It helps isolate a rule without file/network setup. A unit test should assert meaningful expected behavior, not merely repeat the implementation. It cannot by itself prove modules connect correctly in a real run.

## TEST-02. What is an integration test here?

It connects several components, such as parsing the actual PCAP and exporting JSON, or starting the real localhost lab and scanning it through Requests. That catches path, process, serialization and call-sequence issues isolated checks can miss. It remains a controlled fixture, not evaluation of every external capture or website.

## TEST-03. What is a regression test?

It reproduces behavior that was wrong and asserts the intended outcome so the defect is less likely to return. The filter test uses a nonmatching first packet with later matches; threshold tests use exact boundaries. A useful regression should fail with the old logic and pass after the focused correction.

## TEST-04. What does pytest discover?

By convention it collects appropriately named test files/functions, such as test_regressions.py and test_filter_checks_all_packets_and_returns_empty_list. Fixtures provide controlled dependencies. Parametrization expands a function into several cases, so function count is not necessarily collected test count. The projects' local counts are nine and thirty-four after that expansion.

## TEST-05. What does `@pytest.mark.parametrize` do?

It runs one test body with multiple declared argument combinations. CAPTRIVEX applies the same boundary assertions to RST and repeated-SYN detectors. WebSentry varies secure mode, external URLs, acknowledgement values and CORS headers. This reduces duplicated test code while preserving distinct cases with independently checked results.

## TEST-06. What does tmp_path provide?

It supplies a unique temporary Path for test output. Reports or invalid fixtures can be written without overwriting normal project data. The CLI test inspects JSON in this directory. Temporary storage isolation does not automatically stop child servers; their lifetime still needs a finally cleanup block.

## TEST-07. What does monkeypatch do?

It temporarily replaces an attribute/environment setting for a test and restores it afterward. Replacing core.crawler.fetch lets the test supply controlled nested-page HTML without real HTTP. Patch the name looked up by the module under test, not an unrelated definition that was already imported into another namespace.

## TEST-08. What does pytest.raises check?

It verifies that a block raises the expected exception type, optionally matching message text. Scope tests use it to require external/ambiguous URLs be rejected. A test that merely catches and ignores any exception could pass for the wrong reason. Choose a specific expected failure tied to the intended validation behavior.

## TEST-09. Why test threshold minus one, exactly threshold and outside the window?

Those cases distinguish no trigger, intended first trigger and event expiry. A large happy-path burst can pass both correct and off-by-one code. The exact-five tests exposed the original greater-than defect, and moving the last event just beyond ten seconds checks that the oldest one is actually removed.

## TEST-10. Why test duplicates and shuffled timestamps?

Duplicates distinguish packet counts from distinct ports/hosts; shuffled input tests the sorting assumption. Either can expose a rule that looks correct on a clean unique chronological sample. The port-scan regression tests repeated port 443, reversed varied ports and SYN-ACK exclusion, each targeting a different semantic requirement.

## TEST-11. Why test two reset destination groups?

The stale-variable bug could be hidden when the only destination happened to equal the leftover variable. Two destinations require each finding to carry its own peer. This targets evidence attribution rather than just total count. Good tests make the mistaken assumption fail, rather than adding more volume without changing the scenario.

## TEST-12. Why inspect a child's return code rather than only its output?

A process can print a banner or partial output before failing. Returncode communicates whether the command completed according to its exit convention. The CAPTRIVEX CLI test also reads/parses the output JSON and checks the capture is unchanged after a rejected collision. Output text alone would be weaker evidence of end-to-end success.

## TEST-13. How does the test choose a free localhost port?

It binds a temporary socket to loopback port zero, reads the OS-assigned number and closes the socket. The real child server then uses that number. There is a small race before rebinding, so this is a practical fixture strategy rather than a permanent reservation or complete proof that no other process can claim it.

## TEST-14. Why wait for server readiness?

Starting a child process does not mean it is already listening. The helper retries a small loopback connection before scanning, reducing startup races. If readiness never occurs it raises a clear failure. This tests process startup availability, not whether every route, cookie or authorization behavior is correct.

## TEST-15. Why use try/finally for test child processes?

Assertions can fail midway, but the server should still terminate. The finally block calls terminate and wait to avoid leaving a test listener behind. This is separate from closing Requests sessions inside run_scan. Resource cleanup is part of reliable tests, not merely cosmetic housekeeping.

## TEST-16. What does the fake Session test establish?

Its request method checks allow_redirects is false and timeout is the expected tuple, then returns a controlled Response. This verifies wrapper arguments without network dependence. It does not establish real TLS behavior, DNS safety or browser semantics. Other tests cover the actual localhost client/server connection.

## TEST-17. Why use an object without a request method in rejection tests?

If invalid POST or exhausted budget is correctly rejected before networking, the placeholder never needs to implement request. Accidentally reaching network dispatch would fail, exposing incorrect guard order. This is stronger than assuming the guard is early because the source looks that way. The assertions expect the intended ValueError message.

## TEST-18. How is HTML escaping tested?

A script-looking string is inserted as untrusted report text. The output must not contain it as raw active markup and should contain the escaped form. This tests the saved-report boundary. It does not prove all HTML/template use is safe if future code adds unescaped filters or new contexts.

## TEST-19. How is secret omission different from HTML escaping in tests?

Omission tests require a value not appear at all; escaping tests require text remain inert even when displayed. An escaped password would still be readable, so escaping cannot replace omission. The integration checks exclude selected fictional tokens/email, while the report test checks markup behavior. Each covers a different responsibility.

## TEST-20. Why compare vulnerable and secured modes?

A detector should match an intended bad example and stop matching when the corresponding control is applied. This positive/negative pairing reduces the risk of a checker that always alerts or never alerts. It still tests the controlled fixture and profile, not every possible implementation of authentication, CORS or authorization.

## TEST-21. Do forty-three passing tests mean forty-three vulnerabilities were fixed?

No. Tests are behavioral checks, including normal paths, rejections and resource/report behavior. Multiple tests can cover one bug and a parameterized function can generate several cases. Vulnerability count, test count, code coverage and detection accuracy are different measurements. The documentation states the actual corrected defects separately.

## TEST-22. What is code coverage, and was a percentage measured?

Coverage measures which code regions or branches executed under a test run, depending on the tool/mode. A passing count does not imply every line or branch ran, and high coverage does not prove correct assertions. No coverage percentage was measured for this review, so I would not invent one in a viva.

## TEST-23. What is precision versus recall for a detector?

Precision concerns how many reported positives are correct; recall concerns how many actual positives are found. Measuring them needs labeled cases and defined evaluation scope. A deliberately triggering synthetic capture does not provide representative rates. These concepts are useful design goals, not metrics already established by the project.

## TEST-24. What is a false positive in each project?

CAPTRIVEX can flag authorized diagnostic traffic that crosses a threshold. WebSentry can misinterpret a public/constant protected field as private-data evidence under a wrong profile. The remedy depends on the cause: context/tuning and better policy/evidence selection respectively. No single threshold or label eliminates all false positives.

## TEST-25. What is a false negative in each project?

A slow scan may never cross the packet rule's time-window minimum. WebSentry can miss an unconfigured endpoint or a protected body returned with a denial status in authorization. State the concrete missing condition. An absence of matches means only that the implemented conditions did not establish a finding under that run's inputs.

## TEST-26. How would you debug a wrong summary count?

Reduce to a few records and inspect their normalized fields before examining presentation. Manually compute the expected Counter updates, compare the returned summary, then check formatting only if the data is correct. This isolates parser/schema, aggregation and display as separate stages. Add a regression for the precise mismatch.

## TEST-27. How would you debug an unexpected authorization finding?

Check the profile's intended policy and protected field first, then verify each session identity and the positive control. Inspect status/type/selected values in a controlled private setting without publishing secrets. Determine whether equality is meaningful. A wrong profile or public field is not fixed by merely suppressing the finding label.

## TEST-28. Why keep production code changes separate from documentation expansion?

The viva manual should describe the actual reviewed snapshot. Changing behavior while writing explanations can invalidate expected outputs and source line references. If a new defect is discovered, document it accurately and handle a focused change with tests rather than silently claiming it is fixed. This turn expands documentation without adding scanner features.

## TEST-29. Why separate runtime and development requirements?

Normal execution needs application libraries; tests need pytest in addition. A development requirements file can include the runtime file and add test tooling. This avoids pretending pytest is necessary for every end user and removed unused runtime dependencies. Version ranges still allow future resolution changes, so installed versions must be recorded honestly.

## TEST-30. What does Git ignore do and not do?

It excludes matching untracked paths from ordinary add/status behavior, helping keep real reports/profiles/captures out of commits. It does not remove already-tracked secrets, inspect content, prevent force-add, or encrypt files. A final staged-file review is still needed. The bundled fictional fixture/profile are deliberate exceptions.

## TEST-31. What is a commit and what is a push?

A commit records a local repository snapshot and history entry. Push transfers reachable commits to a remote branch subject to access rules. The two projects are separate private repositories with main branches tracking origin/main. Git does not automatically make private data safe merely because a repository currently has private visibility.

## TEST-32. What does CI verify here?

The workflow installs development dependencies and runs pytest under two Python versions on Ubuntu and Windows. It catches behavior/environment regressions in that matrix. It does not run an external-target penetration test, measure all real-world accuracy or audit every dependency. Workflow success must be tied to the actual uploaded commit, not assumed from a local run.

## TEST-33. Why use read-only workflow permissions?

Running tests normally requires reading source, not writing repository content or publishing packages. Read-only contents permission and disabled persisted checkout credentials reduce unnecessary authority for that job. They do not make arbitrary test code trustworthy or replace dependency review. This is repository hygiene consistent with the limited workflow purpose.

## TEST-34. What is an invariant, with an example from each project?

In the detector, every retained window event must be within the allowed age relative to the current event and counters must match that queue. In authorization, a positive control must establish the expected resource before a prohibited response is interpreted. Invariants describe conditions the algorithm relies on and make targeted tests easier to design.

## TEST-35. What would be required before production deployment?

Define operational requirements, validate schemas, bound resources, broaden fixtures and evaluate security/accuracy under representative conditions. CAPTRIVEX needs scalable state/evidence handling; a hosted WebSentry service would need much stronger egress/isolation than its local scope guard. A passing educational demo is useful evidence of functionality, not a deployment approval.

## TEST-36. What is the difference between a design limitation and a bug?

A bug violates intended behavior, such as “at least five” requiring six. A limitation is a deliberately narrow or unfinished capability, such as one first-window finding per group or no browser execution. Both matter, but they need different responses: focused correction versus clarified requirements/redesign. Document the current behavior before arguing terminology.

## TEST-37. How would you add a feature responsibly?

Define its exact input, result, error behavior and interaction with existing limits. Write a small meaningful fixture for normal, boundary and misleading cases, then implement and update relevant docs. For example, a DNS display filter should not silently change detector input. Scope clarity prevents a small option from producing confusing report semantics.

## TEST-38. Why preserve code evidence when preparing viva answers?

An examiner may ask about actual statement order, defaults or untested cases. A generic textbook answer can be correct in isolation but wrong for this implementation. Source-line references and reproducible fixtures let you verify claims. Explain both the general concept and the precise version implemented here.

## TEST-39. How should you describe assisted code or earlier contributions?

State your real role: implementation, integration, debugging, review, test design or study, including assistance where relevant. Then demonstrate understanding through a trace and a modification. Do not claim independent authorship of every line if that is inaccurate. Defensible technical understanding is more valuable than an inflated origin story.

## TEST-40. What is a strong answer when asked why a tool missed an issue?

Identify which required condition was absent: selected scope, field, method, transport feature, interval or supported parser branch. Explain the resulting limit and propose a controlled test or extension. Do not assert the issue is impossible because the tool produced no finding. The boundary between evidence and uncertainty is a central security-engineering skill.


# Viva question bank E: code tracing and examiner challenges

## TRACE-01. Predict `filter_packets([{'protocol':'UDP'},{'protocol':'TCP'}], 'TCP')`.

It returns a one-element list containing the second original dictionary. The first iteration does not append; the second does; return occurs after the loop. The returned outer list is new, while the dictionary is shared by reference. The old inside-loop return would have incorrectly returned an empty list after UDP.

## TRACE-02. Predict `filter_packets([], 'TCP')` and explain why its type matters.

It returns `[]`. The loop executes zero times and the final return still runs. Returning None would break callers that use len or iterate the result. This case tests more than the nonmatching first-packet scenario: it verifies a consistent function contract even when there is no input data.

## TRACE-03. If `ports = Counter({80:1})`, then `ports[80] -= 1`, what are `len(ports)` and its active meaning?

The length is still one because the zero-count key remains stored. It no longer represents an active packet occurrence. The detector therefore deletes the key at zero before using len to count distinct active ports. If that deletion were removed, expired ports could falsely help meet the threshold.

## TRACE-04. Five events arrive at 0, 2.5, 5, 7.5 and 10 seconds. Do count-based minimum-five/window-ten rules trigger?

Yes for relevant records in one group. The oldest is exactly ten seconds older, and expiry removes only differences greater than ten. Moving the last event to 10.001 removes time zero, leaving four and no trigger. The test explicitly exercises this boundary rather than relying on a six-event burst.

## TRACE-05. Active ports are 80 at t=0, 80 at t=1, 443 at t=2 and 22 at t=10.5. What survives a ten-second window?

The t=0 event expires; t=1, t=2 and t=10.5 remain. Port counts become 80:1, 443:1 and 22:1, so there are three distinct ports. This demonstrates why duplicate counts must be maintained: expiring one of two port-80 events must not erase the still-active port.

## TRACE-06. What do default port-scan evidence numbers contain on the sample, and why not packet six?

Packets 1–5. Their five distinct destination ports satisfy the default minimum, and break stops further scanning for that pair. Packet six exists in the full capture and summary but not that first trigger's evidence. With minimum six and a sufficient window, the evidence includes the sixth event instead.

## TRACE-07. What happens to summary totals when the user asks for `--protocol TCP --json reports/x.json`?

The displayed subset contains 64 sample TCP records, but the summary remains 200 total and JSON contains all normalized records. Analysis/detection occur on the full list before the display filter is used. If an examiner expects TCP-only analysis, point to the actual call order and distinguish a proposed alternative behavior.

## TRACE-08. What is packet 101 in the supplied fixture?

It begins the ICMPv4 block and is an echo request with type eight. Five six-packet anomaly blocks total 30, then 30 TCP-handshake packets and 40 DNS packets bring the total to 100. Packet 101 therefore starts the next block. Use the exact block arithmetic, not a guess from protocol totals.

## TRACE-09. What percentage does the TCP bar represent, and how many positions are filled?

The sample has 64 TCP out of 200: 32 percent. `round(32/5)` gives six filled positions under normal Python rounding for 6.4, leaving fourteen dots in the twenty-position bar. This approximation is display logic. It does not reduce the exact 64 count or become a confidence score for a finding.

## TRACE-10. If a capture has one packet, what is duration and is analysis necessarily wrong?

Duration is zero because maximum and minimum timestamp are identical. That is a valid span for one event, not an error or proof no data exists. A time rate based on duration would need a zero-duration policy, but the current summary does not calculate such rates. Packet count and byte count still exist.

## TRACE-11. If request count is 49 and maximum is 50, what happens across two valid fetch calls?

The first passes the guard, delays if needed, increments to 50 and attempts the request. The next is rejected at `>= maximum` before delay/increment/network. If the first times out, its count still remains 50 because increment preceded sending. The budget is attempted valid dispatches, not successful 200 responses.

## TRACE-12. What does a missing environment cookie do to the scan?

Session construction raises ValueError before run_scan reaches its scan-stage cleanup try. The CLI handles selected value errors, but already-created partial sessions have a cleanup gap. No full scan report is guaranteed. A correct answer distinguishes early configuration failure, external request behavior and resource cleanup rather than saying every error becomes a report entry.

## TRACE-13. Compare origins for `http://127.0.0.1` and `http://127.0.0.1:80/x`.

They have the same normalized origin tuple because absent HTTP port defaults to 80 and the path is excluded. A different path is not an origin change, though it can violate allowed-path scope. Port 8765 or HTTPS would make the origin different. Explicit zero remains different after the reviewed correction.

## TRACE-14. What happens to `resolve('http://127.0.0.1:8765', '//example.org/x')`?

Urljoin produces an HTTP URL on example.org, then the origin comparison rejects it with ValueError before network dispatch. A protocol-relative reference can change authority even without an explicit scheme. This is why joined results require validation and why merely checking the original approved target is insufficient.

## TRACE-15. Resolve `details` and `/details` from `http://127.0.0.1/docs/index.html`.

The first becomes `/docs/details` on that origin; the second becomes `/details`. Urljoin uses the document directory for a relative reference and root for a root-relative reference. Scope checks still follow. The crawler's reviewed current-document base fixes incorrect resolution from nested pages without skipping origin/path validation.

## TRACE-16. What happens to `/api/%2e%2e/admin` under approved prefix `/api`?

The reviewed path check decodes it to a path containing a dot-dot segment and rejects it before sending. Testing prefix text alone could be misleading if a later layer normalized it. A twice-encoded residual percent is also rejected. These restrictions deliberately narrow supported paths rather than emulate every server's parser.

## TRACE-17. Does display redaction hide a token embedded in `/reset/secret-value`?

No. The function preserves the path and hides only a nonempty query plus drops the fragment. That path string can remain in output. The report should therefore not be called universally sanitized. A path-sensitive redaction design would need explicit rules that preserve useful endpoint identity without accidentally leaking selected segments.

## TRACE-18. Why might `?q=&page=2` inventory only page?

Default parse_qs drops blank-value fields, so q with an empty value can be absent from its keys. WebSentry stores those keys, not a full raw parameter inventory. Setting keep_blank_values=True would be one deliberate change if blank-name coverage is desired, with tests confirming values still are not written into reports.

## TRACE-19. A page is fetched at max_depth and contains a form. Is that form recorded?

No under the current flow. The endpoint is recorded, then the depth guard continues before BeautifulSoup parsing and form extraction. The limit therefore controls more than link expansion. A change allowing boundary-page forms would move or separate that condition and require an explicit regression to preserve no-submission behavior.

## TRACE-20. Authenticated response is 200 with email X; guest is 401 with the same email X. What does authentication report?

It can emit a finding because guest status is not a required 200 condition when matching non-None protected data appears in the guest body. Evidence records the statuses while hiding the value. An error status does not make an actual protected body disappear. The configured field must still truly represent private data.

## TRACE-21. Allowed response is 200 with owner Alice; prohibited response is 403 but contains owner Alice. What does authorization report?

The current early-denial branch accepts 403 and adds no finding for that case. This is a known body-leak blind spot, unlike the authentication comparison. An accurate viva answer describes the implementation and then proposes inspecting meaningful protected data across statuses, with tests distinguishing generic error text from resource evidence.

## TRACE-22. Authenticated and guest JSON both lack the protected field. Is equality of None enough?

No in the authentication function, because it explicitly requires the authenticated secret be not None. The positive control becomes inconclusive. In authorization, expected None and missing-key semantics create a separate malformed-policy ambiguity, showing why similar helpers still need their own condition analysis and a full profile validator.

## TRACE-23. What if authenticated field is zero and guest field is false?

The non-None requirement passes, and normal Python equality considers zero and False equal. That can satisfy the current authentication comparison if the positive status also qualifies. The demo uses meaningful text fields, but generalized evidence comparison should consider expected types. Do not replace careful analysis with “all falsy values are rejected,” because they are not.

## TRACE-24. A direct call uses `save_reports(report, 'csv', folder)`. What happens?

It creates the destination folder and returns an empty created-path list because neither format branch matches. Argparse prevents this format through the normal CLI, but the helper itself does not raise for it. This illustrates the difference between a public helper's direct-call behavior and validation applied only by its usual caller.

## TRACE-25. What findings result from wildcard CORS with credentials versus exact reflected Origin?

Wildcard plus credentials does not trigger this specific potential finding. A 200 response echoing the exact configured Origin with credentials normalized to true does. Neither case is executed in a browser by the scanner. The test checks intended string-interpretation behavior and does not independently prove browser-level private-data exposure.

## TRACE-26. A plain-HTTP response sets `sessionid=x; Path=/` with no flags. How many cookie observations?

Two: missing HttpOnly and missing explicit SameSite. The Secure warning is conditional on HTTPS and does not run for this URL. If the URL were HTTPS, absence of Secure would add a third. This is attribute presence on a heuristic session-like name, not entropy or complete session-policy validation.

## TRACE-27. An HTTP HTML response has no checked headers. How many header observations, and why?

Three: nosniff missing/invalid, no enforced CSP and no explicit Referrer-Policy. HSTS is skipped because the URL is HTTP. If content type were non-HTML, the two HTML-specific checks would not run. These are selected contextual observations, so the count is not equivalent to three demonstrated exploitable vulnerabilities.

## TRACE-28. Why does YAML `"false"` fail even though it is truthy?

The reviewed acknowledgement checks identity with actual True, not generic truthiness. A quoted value is a string and is rejected before sessions are created. The integer one is also rejected despite comparing equal to True. This is a deliberate explicit-configuration rule, not YAML text being interpreted as an English instruction.

## TRACE-29. If `new` contains two findings, compare `findings.append(new)` with `findings.extend(new)`.

Append inserts one nested list; extend inserts two finding dictionaries. Later code expects each element to support keys such as id/title/severity, so the nested list would violate the data contract. Main correctly uses extend for lists returned by check modules, while individual checks append one newly created dictionary at a time.

## TRACE-30. The examiner changes a condition you have never tested. How do you reason through it?

Identify input types/defaults, follow branch order, track mutated containers and stop at return/break/continue boundaries. Separate network/file effects from returned data and name the missing evidence. Propose a minimal fixture that makes competing interpretations differ. You can derive a defensible answer from the code without memorizing an impossible list of every future question.


# Viva question bank F: networking and security theory follow-ups

These questions explain concepts an examiner may connect to the projects. A concept being explained here does not mean the project implements a detector or defense for it.

## THEORY-01. Where do the projects fit in the TCP/IP model?

CAPTRIVEX extracts selected link, network, transport and application metadata from recorded packets. WebSentry primarily works at HTTP application level through a client library. The categories overlap because a DNS message can be carried by UDP/IP/Ethernet. A layer model helps locate fields; it is not a list of complete implemented protocol coverage.

## THEORY-02. What is encapsulation?

Higher-level data is carried inside lower-level protocol structures. A DNS query may be inside UDP, inside IP, inside Ethernet. Scapy's layer construction expresses this nesting with `/`. Reading a transport header does not imply the application decoded all payload content or reconstructed all conversations.

## THEORY-03. What is a MAC address versus an IP address?

A MAC address identifies a link-layer interface/address context, while an IP address is used for network-layer addressing/routing. The fixture uses fictional MACs and example IPs. Neither alone proves a human identity. ARP connects these address forms on ordinary IPv4 local networks, but the analyzer does not validate ownership.

## THEORY-04. What is a port number?

It is a transport-layer field used to distinguish endpoints/services within a host context. TCP and UDP have separate port spaces, though the current summary combines numeric destination-port counts. A familiar port is a hint about service conventions, not proof of the actual application running or the intent behind a packet.

## THEORY-05. What is an ephemeral port?

A client commonly uses a temporary source port for a connection. The sample varies such ports while targeting stable service ports. The repeated-SYN grouping deliberately omits source port so new client ports still contribute to one service-target pattern. Actual ephemeral ranges depend on system configuration and are not hardcoded as a detector assumption here.

## THEORY-06. What is a socket?

It is an operating-system communication endpoint exposed through APIs. Tests create loopback sockets to choose/probe a port, while Requests and the HTTP server use sockets underneath. A URL is not itself a socket, and obtaining an available port number is not a permanent reservation once the temporary socket closes.

## THEORY-07. What is loopback?

It is local-host networking used to communicate with services on the same machine. The lab binds to 127.0.0.1, avoiding ordinary public-interface exposure. The test still exercises a real client/server connection, so environments must permit those sockets. Loopback testing does not simulate every proxy, TLS or production network condition.

## THEORY-08. Why use documentation addresses in fixtures?

They make example data clearly fictional and avoid implying real targets or private captured traffic. The generator writes only a file, so these addresses are metadata in constructed packets rather than contacted hosts. Fictional addressing improves demonstration hygiene; it does not by itself prevent a later developer from adding a transmission call.

## THEORY-09. What is the difference between routing and switching?

Switching commonly forwards frames within a link/network segment based on link-layer information, while routing forwards packets between networks using network-layer decisions. CAPTRIVEX reads recorded fields but does not act as either device. Explaining the distinction helps identify why Ethernet MAC and IP destination fields are different.

## THEORY-10. What is a subnet?

It is an address-range/prefix organization used for network allocation and routing. A host sweep can target several addresses, but the implemented rule counts distinct destination strings without determining subnet membership or asset ownership. Calling its output subnet discovery would claim more interpretation than the code performs.

## THEORY-11. What is TCP's reliability mechanism at a high level?

TCP uses sequence/acknowledgement information, retransmission and flow/congestion mechanisms to provide an ordered byte-stream abstraction. CAPTRIVEX extracts flags and ports but does not reconstruct that full state. Repeated SYN observation is therefore not a reliable measure of completed streams or application requests.

## THEORY-12. Why is the handshake three-way?

The SYN, SYN-ACK and ACK exchange establishes connection state and acknowledges each side's initial sequence context. The sample includes those flag patterns for illustration. The analyzer counts flags rather than validating every sequence/acknowledgement relationship, so it does not prove each constructed triplet is a fully analyzed successful connection.

## THEORY-13. How does FIN differ from RST?

FIN participates in an orderly TCP close, while RST aborts/resets a connection context. The parser can represent flag text, but the project has a reset-burst rule and no dedicated FIN-state analysis. A FIN-heavy capture would not automatically trigger a reset detector unless the relevant R flag were present.

## THEORY-14. What is retransmission, and why does it matter to false positives?

A sender may repeat data or connection attempts when expected acknowledgement is absent. Repeated SYNs can therefore reflect packet loss, filtering or a down destination rather than malicious activity. The current rule does not correlate TCP sequence history or responses enough to separate all such causes.

## THEORY-15. How does UDP differ from TCP?

UDP provides datagrams without TCP's connection-state and reliable ordered-stream mechanisms. Applications can add their own reliability behavior. The sample uses UDP for DNS and arbitrary payloads, but a UDP packet is not automatically DNS. The parser checks actual DNS layer presence separately rather than assuming every UDP port means one application.

## THEORY-16. Why can DNS use both UDP and TCP?

DNS supports multiple transport situations, including ordinary datagram exchanges and cases requiring stream transport. The important project distinction is that DNS metadata is separate from a packet's selected TCP/UDP category. Full DNS-over-TCP stream reconstruction is not implemented, so library layer recognition should not be confused with complete transaction support.

## THEORY-17. What is a DNS A record?

It associates a name with an IPv4 address in DNS data. The fixture creates questions of type A and example answers using DNSRR rdata. It does not contact a real resolver. Other record types exist, but creating one sample A answer is not a general DNS-zone or resolver implementation.

## THEORY-18. What is DNS caching or TTL?

Resolvers/clients can retain DNS data for a time governed in part by record TTL behavior. The sample answer has a TTL field, but the analyzer does not simulate a cache or measure cache correctness. A fixture field can teach protocol structure without becoming an implemented performance/security feature.

## THEORY-19. Does NXDOMAIN mean the DNS server is down?

No. It is a response indicating a non-existent name. A timeout or unreachable resolver is a different observation. The detector requires parsed NXDOMAIN replies, so missing responses do not count toward that rule. This distinction prevents a vague “DNS failure” explanation from misdescribing the actual evidence.

## THEORY-20. What does ICMP do beyond ping?

It carries control/error information as well as echo request/reply messages. The inspector names selected ICMPv4 types, while the summary separately counts only echoes. The project does not analyze every ICMP error relationship or ICMPv6 behavior. Naming a familiar ping example should not be mistaken for complete ICMP support.

## THEORY-21. Why can captures miss part of a conversation?

Capture location, filtering, packet loss, asymmetric routing or collection limits can omit packets. The analyzer sees only available records and cannot infer all missing events. This affects conclusions about scans, resets and completed sessions. Evidence should be interpreted in light of how and where the capture was collected.

## THEORY-22. What is packet truncation?

Collection can save only part of each original packet. A decoded length or absent payload field then may not reflect complete wire content. The tool does not reconstruct bytes never captured. Malformed/truncated fixtures are useful future tests, and a summary should avoid claiming full payload visibility from metadata extraction alone.

## THEORY-23. What is IP fragmentation, and does this tool reassemble it?

IP data can be split into fragments under protocol rules. Recovering transport/application content may require reassembly. This implementation does not perform a general fragmentation-reassembly pipeline, so selected layer extraction can miss details in fragmented traffic. Complete protocol analysis would need explicit reassembly behavior and carefully chosen fixtures.

## THEORY-24. What is TCP stream reconstruction?

It combines segments using sequence/order information into an application byte stream, handling retransmissions and gaps according to a policy. CAPTRIVEX does not do this. Extracting TCP flags/ports or reading individual DNS-like layers is narrower. Do not claim reconstructed HTTP sessions or decrypted application conversations from this code.

## THEORY-25. Why can encrypted traffic still reveal useful metadata?

Encryption can protect application content while addresses, ports, packet lengths and timing remain available at the capture point. CAPTRIVEX uses selected metadata without decrypting payloads. That permits some traffic-pattern observations, but cannot establish protected message contents or every application action inside a TLS connection.

## THEORY-26. How does HTTPS relate to HTTP and TLS?

HTTPS carries HTTP over a TLS-protected connection. Requests can make HTTPS calls, but the provided lab uses plain HTTP on loopback. Therefore header-check fixtures can simulate an HTTPS URL without proving live certificate/handshake behavior. A real HTTPS integration test needs an appropriate controlled TLS environment.

## THEORY-27. Is a certificate the same as encryption?

A certificate participates in authentication/trust binding within TLS; encryption protects data using negotiated cryptographic mechanisms. Seeing an HTTPS URL or certificate does not prove the application has correct authorization. The projects address selected different layers, and neither implements a full certificate-auditing tool.

## THEORY-28. What is chain of custody?

It is the documented handling/history of evidence, including collection, transfers and integrity controls. A SHA-256 fingerprint supports one integrity check but does not establish that history on its own. CAPTRIVEX's export is a useful educational evidence artifact, not a complete forensic case-management or legal admissibility workflow.

## THEORY-29. What is the difference between integrity and confidentiality?

Integrity concerns whether data has changed or is trustworthy under a defined context; confidentiality concerns who can learn it. Hash comparison can support integrity checking without hiding content. Private GitHub visibility and omission of credential values address some confidentiality exposure, but neither guarantees all evidence handling requirements.

## THEORY-30. Can two captures have the same summary but different hashes?

Yes. The summary retains selected aggregates, so many different byte sequences can produce identical counts. SHA-256 hashes the file bytes rather than those aggregates. This explains why a fingerprint and a summary answer different questions. Matching a few totals cannot establish file identity or complete evidence equivalence.

## THEORY-31. What is an API endpoint?

It is an addressable interface path/operation through which an application exposes behavior or data. The lab's profile/invoice/admin paths are examples. A URL path alone does not reveal the intended authorization policy. WebSentry therefore needs configured identities and meaningful expected fields to assess the specific comparison.

## THEORY-32. What is REST, and does the lab implement a complete REST design?

REST is an architectural style involving resource/interface constraints; it is not simply “a URL returns JSON.” The lab uses small JSON routes to demonstrate checks without claiming full REST compliance. The scanner can read these responses, but it does not evaluate an API's overall architectural conformance.

## THEORY-33. What is Content-Type?

It declares the representation media type, often with parameters such as charset. WebSentry uses it to decide whether to apply HTML-specific header observations and whether to parse crawler HTML. A server can label content incorrectly, so that field guides this limited logic rather than proving content is safe.

## THEORY-34. Why can a server return a login page with status 200?

Status conventions are not always strictly implemented, and some applications serve a successful page containing a login prompt. Therefore status 200 does not prove the protected resource was returned. The access checker uses JSON field evidence and a positive control to reduce that specific misinterpretation.

## THEORY-35. What is an HTTP header versus a query parameter?

A header is metadata in the request/response header section, while a query parameter is part of the URL query component. Origin and Cookie are request headers; a help topic is a query parameter. They have different roles and handling. Hiding a query does not hide credentials accidentally placed in headers or paths elsewhere.

## THEORY-36. What is stateless HTTP versus session state?

HTTP requests can be processed independently, while applications associate them with ongoing identity/state using tokens, cookies or other mechanisms. Requests Sessions retain client-side state and connection reuse; the lab maps one cookie value to an identity. It does not implement a full persistent production session store.

## THEORY-37. What is a bearer token conceptually?

Possession of the token authorizes its use under the application's policy, so exposure can let another party act with that credential. The lab's fictional cookie token is a simple example of identity lookup. The scanner does not generate, sign, rotate or validate real production tokens beyond observing the target's responses.

## THEORY-38. Is JWT the same as a session cookie?

A JWT is a token format; a cookie is one browser storage/transmission mechanism. A cookie could carry many kinds of token, and a JWT can be sent elsewhere such as an Authorization header. These projects do not implement JWT signing/claim validation, so do not claim JWT security assessment from generic cookie handling.

## THEORY-39. What is OAuth versus authentication in this code?

OAuth concerns delegated authorization flows and related token use; it is not the fictional cookie lookup implemented by the lab. WebSentry accepts preconfigured test credentials and does not perform an OAuth flow. If asked about such integration, describe it as a proposed credential-acquisition/setup feature requiring separate design.

## THEORY-40. What is RBAC?

Role-based access control grants permissions based on roles such as admin. The lab's vertical case uses a simple hardcoded admin check in secure mode. The scanner verifies an explicit expected role-related response, not a complete RBAC matrix or role-management implementation. Ownership checks are a separate policy dimension.

## THEORY-41. What is ABAC or attribute-based policy?

It evaluates attributes of identities, resources, actions or context. Alice owning invoice 1042 is an ownership-style attribute expectation in the demonstration, but the lab is not a general ABAC engine. WebSentry's comparison tests a supplied case rather than inferring all policy attributes or evaluating an organization's authorization model.

## THEORY-42. What is least privilege?

Grant only the access needed for the intended task. It applies to users reading resources and to CI jobs receiving repository permissions. The projects demonstrate selected checks and read-only workflow access, but least privilege is broader than one header or configuration line and needs policy/context to assess correctly.

## THEORY-43. What is deny by default?

Unspecified access is refused unless a rule explicitly permits it. The secure lab adds explicit ownership/admin checks on selected routes, while the scanner itself restricts methods/origin under its profile. This does not establish that every route or malformed configuration implements a universal deny-by-default policy.

## THEORY-44. Why check permissions on the server for every resource request?

Hiding a button or link does not stop a client from requesting a known path. The lab's admin path is unlinked yet configured directly in the scan. Correct server-side policy must enforce identity/resource permission independently of navigation. The crawler's inventory is therefore not an authorization mechanism.

## THEORY-45. What is an access-control matrix?

It maps identities/roles and resources/actions to allowed/denied expectations. The demo profile encodes two small rows of such expectations. A fuller evaluation would require more resources, methods and identities, with verified positive controls. Two cases cannot demonstrate complete access coverage across an application.

## THEORY-46. What is XSS, and does WebSentry find it?

Cross-site scripting involves attacker-controlled content executing in a victim's web context. The scanner does not submit XSS payloads or execute a browser. It checks selected header presence and protects its own report with escaping. Missing CSP is not proof of XSS, and report escaping is a defense at a different output boundary.

## THEORY-47. What is SQL injection, and is a form inventory a test for it?

SQL injection occurs when untrusted input changes intended database query interpretation. Merely finding a form/input does not test that behavior. WebSentry neither submits values nor interacts with a database engine here. Parameterized-query defense can be explained conceptually, but it is not a demonstrated scanner feature or lab implementation in this repository.

## THEORY-48. What is CSRF, and how is it different from CORS?

CSRF concerns unintended authenticated actions induced across contexts; CORS concerns browser permission to read selected cross-origin responses. A request may be sent even when its response cannot be read, depending on the situation. This scanner does not submit action forms or fully validate either browser flow, so distinguish its limited CORS observations from a CSRF audit.

## THEORY-49. What is SSRF, and why does a scanner need boundaries?

Server-side request forgery involves a server being induced to access unintended destinations. A hosted scanner accepting arbitrary URLs could become such a request proxy. WebSentry's local scope checks are useful but not complete service isolation. Egress/address policy and controlled DNS behavior would be needed before exposing it as a network service.

## THEORY-50. What is path traversal in the context of the resolver?

Path components can represent movement outside an intended logical directory, especially when decoding/normalization differs across layers. The resolver rejects ambiguous encoded dot segments and checks final approved prefixes. It does not test filesystem traversal vulnerabilities on the target. Client-side request-boundary validation and target vulnerability testing are different tasks.

## THEORY-51. What is an open redirect, and does the scanner exploit it?

An application redirects clients to an attacker-selected destination without appropriate policy. The scanner disables automatic redirect following and does not prove/exploit every redirect flaw. That protects its own request flow from unvalidated subsequent calls, while leaving redirect behavior as a limited/unfollowed response observation rather than a complete vulnerability test.

## THEORY-52. What is clickjacking, and is it checked here?

It involves misleading user interaction through embedded/framed content. Frame-related policies can help, but the current selected header checks do not implement a full clickjacking assessment. Do not list X-Frame-Options or CSP frame-ancestor validation as completed features just because those are common web-security topics.

## THEORY-53. What is rate limiting versus request budgeting?

Rate limiting controls how fast operations occur; a budget caps how many occur. WebSentry has sequential delay spacing and an overall attempt count. It does not test the target's own anti-abuse rate limiter and does not provide a synchronized distributed limiter. These distinct uses of the same phrase often cause viva confusion.

## THEORY-54. What is denial of service, and do these projects launch it?

Denial of service reduces availability by overwhelming or disrupting resources. Neither implemented workflow is designed to launch such an attack: one reads offline data, the other makes capped selected requests. Its repeated-SYN rule is an observation, not attack transmission. Poor resource handling in any program still deserves careful limits and testing.

## THEORY-55. Why can “read-only” be an imperfect label for GET?

HTTP semantics intend safe retrieval, but target applications can violate those semantics and change state on a GET route. WebSentry only restricts method names and chosen endpoints; it cannot prove target implementation purity. Describe the methods and operator selection accurately rather than promising no possible state change on every server.

## THEORY-56. What is defense in depth?

It uses multiple independent or complementary controls rather than treating one layer as sufficient. Authentication, authorization, cookie attributes, CSP, request scope and output escaping address different failure paths. A missing layer can be worth noting without proving an exploit, and a present layer does not prove the others are correct.

## THEORY-57. What is input validation versus output encoding?

Validation checks whether input fits an expected type/meaning/policy, such as approved paths or literal True. Output encoding makes data safe for a particular representation context, such as escaped HTML text. They are not interchangeable. Jinja escaping does not validate access policy, and profile validation does not automatically protect every HTML output context.

## THEORY-58. What is a security boundary in each project?

For CAPTRIVEX, file access/evidence handling and the parser-to-normalized-schema contract are important boundaries. For WebSentry, selected-origin/path networking, identity isolation and report-output handling are boundaries. Naming a boundary helps ask what can cross it and what is validated. A boundary can be incomplete and should not be declared absolute without evidence.

## THEORY-59. What is a threat model?

It states assets, actors, trust assumptions and failure scenarios relevant to a system. An educational local scanner and a public multi-tenant scanning service have very different threat models. The current projects assume controlled inputs/targets and a supervising operator. Production claims would require revisiting those assumptions rather than merely deploying the same scripts.

## THEORY-60. What is attack surface?

It is the set of exposed interactions through which behavior/data can be affected. WebSentry inventories some paths/forms/parameters, which is a partial view of a web surface. CAPTRIVEX analyzes captured activity rather than enumerating all reachable services. A discovered list is useful context, not proof that every interface or vulnerability was assessed.

## THEORY-61. How does a vulnerability differ from an observation?

An observation states measured behavior, while a vulnerability conclusion needs a violated security property and relevant conditions. Missing a header can be an observation; Bob receiving a protected resource under an explicit policy supports a narrower demonstrated failure. Clear wording avoids both exaggerated findings and hidden uncertainty.

## THEORY-62. What is exploitability?

It concerns whether an issue can be used under practical conditions to cause a defined impact. CORS header reflection alone leaves browser credentials, preflight and data sensitivity unresolved. The scanner labels that potential. A confirmed configured comparison is stronger in its narrow policy scope, but still not an assessment of every real-world impact path.

## THEORY-63. What is a baseline, and does CAPTRIVEX learn one?

A baseline describes expected behavior for an environment/time period. The current detectors use fixed thresholds rather than learning normal traffic. That keeps them explainable but can produce environment-dependent errors. Learning/adaptive thresholds would require representative data, explicit evaluation and safeguards rather than simply calling the existing rules artificial intelligence.

## THEORY-64. What is anomaly detection versus signature detection?

Anomaly methods identify deviation from expected patterns, while signatures match specified known characteristics; practical tools can mix approaches. CAPTRIVEX uses explicit heuristic pattern thresholds, not trained behavioral baselines or a comprehensive signature database. Use the concrete rule descriptions rather than arguing a broad label implies capabilities the code lacks.

## THEORY-65. What is correlation in an investigation?

It connects evidence from different sources or events to strengthen interpretation. A port-scan lead could be compared with authorized scanning schedules or host logs; an access finding with intended policy and server logs. These projects emit selected evidence but do not implement a full multi-source correlation engine or automatically determine intent.

## THEORY-66. Why is evidence minimization useful?

Keeping only necessary fields can reduce accidental exposure and improve readability. WebSentry omits raw protected values in normal findings, while CAPTRIVEX's optional full metadata has different needs/risks. Minimization must preserve enough evidence to verify the claim. It is not the same as universal anonymization or deletion of all sensitive context.

## THEORY-67. What is reproducibility?

Another person can run defined steps on the same controlled inputs and obtain the stated behavior, accounting for environment differences. Fixed synthetic packet times, a supplied lab/profile and documented commands support it. Dependency ranges and platform behavior can still change, so recorded versions and commit references matter.

## THEORY-68. Why should event time and processing time be separated?

Capture timestamps describe events represented in data; processing time describes when/how long the program analyzes them. The synthetic 612.1-second span does not mean the tool ran that long. Future streaming rules would also need to define how late/out-of-order events are handled rather than substituting the current clock indiscriminately.

## THEORY-69. What is a resource-exhaustion risk in the analyzer?

Retaining every normalized packet and separate grouped lists can consume substantial memory as captures grow. JSON output can be large too. The reader's iteration and chunked hash do not remove those costs. A bounded-state redesign and actual measurements would be needed before claiming large-scale operation.

## THEORY-70. What is a resource-exhaustion risk in the web scanner?

Request count is bounded, but one response can be large or slow. Requests loads normal bodies and BeautifulSoup parses HTML, so memory/time are not bounded merely by forty-five calls. Add byte-size and broader duration controls where needed, and test partial/error behavior instead of assuming timeout arguments solve every resource risk.

## THEORY-71. What is the difference between confidentiality and privacy in reports?

Confidentiality controls who can access data; privacy also concerns information about people and appropriate handling/use. A private repository restricts visibility but does not make captured personal data harmless or necessary to retain. The bundled fixtures are fictional, and real assessment outputs should remain appropriately controlled even when queries are hidden.

## THEORY-72. Why not publish real packet captures with the portfolio?

Captures can contain internal addressing, credentials, content or identifying relationships. The synthetic fixture demonstrates functionality without needing those exposures. Additional capture files are ignored by default, but Git rules do not inspect content or prevent deliberate force-add. Publication hygiene must include checking what is actually staged.

## THEORY-73. Why not show real session tokens in a viva?

They may grant access to an account and can leak through recordings, screenshots or uploaded reports. Fictional lab tokens are sufficient to explain session behavior. Environment-variable loading reduces profile-file exposure for approved real work, but it does not justify printing the value. Explain identity setup without revealing working credentials.

## THEORY-74. Is a private GitHub repository a backup and security strategy by itself?

It provides versioned remote storage with access controls, but still depends on account/repository permissions and proper content handling. It does not validate source, rotate leaked credentials or guarantee recovery from every error. The task's private visibility was verified, while code/test/data hygiene remains a separate responsibility.

## THEORY-75. What is version control useful for during review?

It records exact snapshots, makes changes reviewable and ties validation to a revision. A source-line reference without a commit can drift as code changes. The expanded manual records its source snapshot so an examiner can locate what was explained. A commit hash is not a correctness certificate.

## THEORY-76. What is separation of concerns?

Each module has a focused responsibility: parse, interpret or report. This helps locate defects and test pieces independently. Putting every operation in main would make it harder to tell whether wrong output came from decoding, counting or presentation. Small coordination functions are still useful even if they only call other helpers.

## THEORY-77. What is a data contract?

It defines expected fields, types and meanings between components. Packet dictionaries assume keys such as tcp_flags exist; finding dictionaries assume severity/status fields. The code relies partly on conventions rather than enforced schemas. Tests and documentation help, while explicit validation would strengthen direct-call and malformed-input behavior.

## THEORY-78. What is determinism in these demonstrations?

Defined synthetic inputs produce expected rule/comparison behavior under the checked environment. Some artifacts still vary, such as report creation timestamps and temporary test ports. Deterministic finding logic does not imply byte-for-byte identical reports. Identify which values are expected to remain fixed when discussing reproducibility.

## THEORY-79. What is modularity's tradeoff?

Separate modules improve clarity/testability but require clear interfaces and coordinated configuration. A shared request wrapper is useful only if checks actually use it, and normalized records help only if their schema is respected. Excessive abstraction can make a beginner project harder to follow. The current division is small and concrete.

## THEORY-80. What does robustness mean beyond a successful demo?

It includes clear behavior on malformed input, unexpected types/statuses, resource limits, partial output and cleanup failures. The reviews identify several such gaps. A happy-path demo establishes functionality for that path; robustness requires deliberately varied tests and explicit failure policies. Do not equate the two when asked about real deployment.

## THEORY-81. Why can repeated code be a maintenance problem?

The detector functions share grouping/window patterns, so a future correction may need consistent changes across several places. A shared helper might reduce duplication, but must preserve different keys, counts and evidence. Refactoring without clear tests can obscure behavior or create accidental coupling. The current readable repetition is a tradeoff, not proof of optimal design.

## THEORY-82. Why not add threads immediately to make scanning faster?

Parallelism changes request-budget synchronization, rate spacing, Session ownership, result ordering and server load. It could invalidate current sequential assumptions. First define the intended concurrency model and limits, then test it. Speed is not worth an unmeasured change to scope/evidence behavior, and no performance requirement was established here.

## THEORY-83. When would a database be useful?

Persistent historical reports, indexed evidence, multiple users or correlation could justify one. The current projects can operate with files and in-memory data, so a database would add setup and schema complexity without a demonstrated requirement. Explain it as a possible architecture change, not an existing component hidden behind JSON.

## THEORY-84. When would a web frontend be useful?

It could improve browsing historical results or interactive exploration, but would introduce server authentication, permissions and deployment concerns. The current HTML report already gives a readable static artifact without that service. Adding a frontend is a product decision, not a prerequisite for the CLI's core analysis correctness.

## THEORY-85. Why are logs useful and risky?

They help explain failures and request activity, but can also expose URLs, headers or credentials if overly detailed. WebSentry's error messages often use exception classes rather than raw bodies. A better logging design would support useful private diagnostics and redacted shared output separately, with tests for sensitive values.

## THEORY-86. What is fail-open versus fail-closed behavior?

Fail-open allows an operation after an uncertainty/error, while fail-closed refuses it. A scanner must also distinguish incomplete assessment from safe output. Method/origin rejection prevents a send, while an inconclusive check records uncertainty. Different failure points need explicit policy; the project should not be labeled universally fail-closed without analyzing each path.

## THEORY-87. Why is type validation relevant to security?

Truthiness, implicit conversions and equality can change intended policy decisions. Quoted false passing a truthiness acknowledgement and False equaling zero are concrete examples. A complete schema should check types and permitted values before execution. This is more precise than assuming all syntactically valid JSON/YAML is safe to use.

## THEORY-88. What is canonicalization?

It transforms representations into a defined common form for comparison. Lowercased hostnames, normalized domain text and decoded path checks are examples. If different components canonicalize differently, a boundary can be bypassed or misinterpreted. The resolver narrows ambiguous inputs, but does not establish universal agreement with every downstream server.

## THEORY-89. Why can status-based early returns be dangerous?

A response can contain protected data despite an error status. The authorization module currently treats selected denial statuses as enough to skip body interpretation, creating a documented blind spot. Early returns are not inherently wrong; their safety depends on whether the skipped evidence matters to the security property being tested.

## THEORY-90. Why distinguish a count from a rate?

A count is a number of events; a rate relates events to time under a defined interval. CAPTRIVEX reports counts and a capture span, while detector thresholds are counts within windows. It does not report a benchmarked packet-processing throughput or a complete traffic-rate time series. Avoid converting them casually without zero-span and window semantics.

## THEORY-91. How would you defend a fixed threshold choice?

State that the default is a transparent educational heuristic selected for the fixture, then explain the false-positive/false-negative tradeoff. Real tuning requires environment data and an evaluation goal. Do not invent a statistically optimal or industry-certified reason for five events if no such evaluation was performed.

## THEORY-92. What is the difference between confidence and severity?

Confidence concerns how strongly evidence supports a conclusion; severity concerns potential impact/priority. A low-confidence severe hypothesis and a high-confidence low-impact observation are possible. WebSentry represents evidence type through status and priority through severity, but it does not calculate a calibrated numerical confidence score.

## THEORY-93. What does “confirmed” require you to explain in a viva?

Name the exact expectation and evidence that matched, and the assumptions behind them. For the invoice case, the allowed control verified owner Alice and the prohibited account received that value in the qualifying response. This is stronger than a missing header, but still depends on the profile's intended policy being correct.

## THEORY-94. What is a minimal reproducible example?

It contains the smallest controlled input that demonstrates a specific behavior. Three protocol records expose the filter bug; two destinations expose stale attribution; one fake response can expose an HSTS parsing limit. Smaller cases make cause/effect clearer than a huge capture or uncontrolled external site with many changing variables.

## THEORY-95. How do you distinguish implementation, test and documentation defects?

Implementation can produce the wrong behavior, a test can assert the wrong expectation or fail to cover an edge, and docs can describe behavior inaccurately. The capture/captures path mismatch was a documentation issue, while the filter return was code. Fix the right layer and update related evidence so they remain consistent.

## THEORY-96. What can an examiner learn by asking you to remove a library?

They can assess whether you understand its responsibility and the work it saves. Replacing Scapy would require packet-format decoding; replacing Requests would require lower-level HTTP/client handling; replacing Counter would require manual counting. Explain the behavior to preserve and tradeoffs rather than claiming a library is magical or irreplaceable.

## THEORY-97. What can an examiner learn by changing a default?

Whether you understand call sites and configuration propagation. Changing the port detector's default has no effect when main passes an explicit CLI value, while the other rules currently use their own defaults. A default is not necessarily the active value at every call. Trace definition, caller and actual argument in order.

## THEORY-98. What can an examiner learn by asking for a diagram?

Whether you know data ownership, boundaries and sequence rather than only isolated syntax. Show raw input, normalization/request engine, interpretation and reporting, marking which objects are shared and where errors are handled. A diagram should correspond to actual modules, not invented databases/frontends or planned features presented as completed work.

## THEORY-99. What is the most important honest limitation to mention for each project?

CAPTRIVEX's thresholds are heuristic and its records remain in memory; the sample cannot establish real attack accuracy. WebSentry covers selected configured HTTP comparisons and lacks full browser/network isolation semantics. Choose a limitation relevant to the examiner's question and explain a concrete improvement/test rather than reciting a vague “future scope” list.

## THEORY-100. How do these projects show learning even with limited scope?

They connect data representation, control flow, libraries, algorithms, evidence and tests in working end-to-end examples. A strong defense traces one event/request, explains a corrected bug and identifies uncertainty. That demonstrates transferable reasoning. Inflating features or memorizing unsupported claims would weaken the same portfolio even if the output looks impressive.

## Concept references

Use the [Python documentation](https://docs.python.org/3.13/), [Scapy documentation](https://scapy.readthedocs.io/en/stable/), [Requests documentation](https://requests.readthedocs.io/en/stable/), [MDN HTTP overview](https://developer.mozilla.org/en-US/docs/Web/HTTP/Overview), and [OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org/) when revising general concepts. Statements about implemented features above are tied to the reviewed source, not inferred from a library's full capabilities.


# Coverage and revision record

The main question bank contains 400 unique labeled questions with answers. Counts are category identifiers, not a claim that no examiner can invent a further question.

| Category | Answered questions |
| --- | --- |
| Python/libraries | 60 |
| CAPTRIVEX | 70 |
| WebSentry | 100 |
| Testing/design | 40 |
| Code tracing | 30 |
| Networking/security theory | 100 |

## CAPTRIVEX

Source revision `eb335506d5e120a6355d2083093ede8445552474`; 6 Python files, 30 function/method definitions and 56 import bindings are indexed in the companion. This includes test/helper definitions as well as production code.

## WebSentry V1

Source revision `11c887cbb39e4dd6c791a059efaa6252c21ddd30`; 20 Python files, 58 function/method definitions and 89 import bindings are indexed in the companion. This includes test/helper definitions as well as production code.

## Verified behavior versus proposed changes

The manual describes the reviewed implementation. It explicitly marks limits such as HSTS value validation, protected-body/denial-status handling, schema completeness, bounded resource use and import-side-effect cleanup as current limitations or proposed work. Writing this manual does not implement those proposed changes.

## Study route

Start with the library/Python reference, then one project deep dive and its bank. Use the source companion when an examiner points to a particular statement. Finish with tracing/theory questions and practise the seven-minute live demonstration. Rehearse concise oral answers, then expand only when the examiner asks why/how/what-if.
