# CAPTRIVEX code review

Review date: 13 December 2026. Scope: all five Python source files, the sample capture, dependencies, CLI behavior and regression tests. This is a source review and controlled functional check, not a certification or a real-world accuracy assessment.

## Overall assessment

The project has a clear educational pipeline: normalize packets, count traffic, detect configured patterns, and present evidence. It is suitable for a portfolio when described with its actual limits. The original code had correctness bugs that could hide packets, delay rule triggers or misattribute a reset finding. The reviewed version corrects them and has executable regression coverage.

## Findings corrected in this review

| ID | Priority | Location | Before and impact | Correction and evidence |
| --- | --- | --- | --- | --- |
| CAP-01 | High correctness | `main.py:filter_packets` | Return inside the loop inspected one record; empty input returned `None` | Return after the loop; test includes a nonmatching first packet, multiple later matches, no filter and empty input |
| CAP-02 | Medium correctness | `detections.py:detect_rst_bursts` | `>` contradicted “at least 5”; five resets were missed | `>=`; boundary test checks four, five, exactly ten seconds and a just-expired event |
| CAP-03 | Medium correctness | `detections.py:detect_repeated_syn` | Same off-by-one behavior for repeated SYNs | Same correction and parametrized boundary test |
| CAP-04 | High evidence integrity | `detections.py:detect_rst_bursts` | Misspelled tuple variable allowed a stale destination into a finding | Bind and report the current group's destination; regression uses two destination groups |
| CAP-05 | Low usability | README sample commands | Used `capture/` but the directory is `captures/` | Replaced quick start and examples with the actual path |
| CAP-06 | Low maintenance | Dependencies and sample description | Unused Jinja2 runtime dependency; pytest mixed with runtime; old PacketLens name | Runtime/dev requirements separated, unused dependency removed and sample description corrected |

Priority here measures the effect on this project. CAP-01 is not a claim of remote code execution; CAP-04 matters because forensic output must identify the correct peer.

## Remaining limitations and improvement choices

### CAP-07: all records and per-rule groups stay in memory

`PcapReader` iterates packets, but `read_packets` appends every normalized dictionary. Each detector also builds group lists. Large captures can exhaust memory, and JSON repeats all normalized records. A streaming redesign should expire event state, bound active keys and separate aggregate output from optional full records. This is a material design change and remains future work.

### CAP-08: heuristic results are not measured attack accuracy

The sample deliberately crosses all thresholds. It verifies mechanics but does not cover real traffic diversity, slow probing, NAT attribution, packet loss, retransmission interpretation or labeled benign workloads. Build a labeled evaluation set before claiming precision, recall or detection accuracy.

### CAP-09: one finding per group can omit later episodes

Every detector breaks after the first qualifying window for a group. Later bursts from that group are not individually reported, and the first window is not a full session timeline. A future design could merge overlapping windows into episodes and issue additional findings for separate intervals.

### CAP-10: threshold configuration is inconsistent across rules

The CLI exposes only the port-scan minimum and window. The other four detectors use defaults even if `--window` changes. A profile or per-rule CLI flags would make this clearer and easier to tune. Current docs state the exact behavior instead of implying one flag configures everything.

### CAP-11: forensic integrity needs a stronger workflow

The export hash is computed after analysis and is not tied to an immutable open-file snapshot. The input/output equality guard does not cover every alias or hard link. For stronger evidence handling, work on a controlled copy, record metadata, compare hashes before/after processing and avoid overwriting through aliases. SHA-256 alone is not chain of custody.

### CAP-12: CLI presentation and validation can improve

Without display/export flags the program prints a banner but no summary. Handled processing errors print developer tracebacks. NaN/infinite window values are not explicitly rejected, and some direct detector argument types can raise unexpected exceptions. A follow-up can use finite numeric validation and concise errors, with a debug option for tracebacks.

### CAP-13: parser and schema are deliberately narrow

Only selected metadata is extracted. ICMPv6, stream reconstruction, encrypted payloads, fragmentation edge cases and multiple DNS questions are not fully analyzed. Packet dictionaries have an implicit schema, so misspelled keys/types can fail at runtime. Add fixture diversity first; consider a small explicit model once it improves clarity.

### CAP-14: sample generation has import side effects

Importing `create_sample.py` executes generation and writes the fixture. Moving construction into functions with a main guard would make it easier to reuse in tests. The current test suite reads the existing sample and does not import this module.

## Good decisions worth defending

- Packet numbering, UTC timestamps and per-finding evidence support verification.
- Rules exclude SYN-ACKs where initial attempts are intended.
- Sorting makes the time-window assumptions explicit.
- Counters correctly maintain distinct values as duplicate events expire.
- Sample creation writes local packets and does not transmit them.
- Runtime reports and additional capture files are excluded from version control by default.

## How to discuss the review in an interview

“I checked whether code behavior matched its rule descriptions. I reproduced a first-record-only filtering bug and exact-threshold misses, then added tests that would fail with the old logic. I also checked evidence attribution across multiple groups. I separated those fixes from larger design limits such as memory use and heuristic accuracy, because passing a synthetic demo does not solve those problems.”

See [the validation record](VALIDATION.md) for actual commands and results. Test counts are not a coverage percentage, a vulnerability count, or a performance measurement.
