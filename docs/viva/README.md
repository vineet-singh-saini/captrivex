# Complete viva preparation pack

Use this pack when preparing to explain CAPTRIVEX and WebSentry to an examiner who asks about particular libraries, functions, statements, outputs, edge cases or design choices.

## Main manual

The main manual is **94 pages with 400 answered questions**, approximately 35,300 words, plus detailed project/function explanations before the question banks. The Word/PDF table of contents is populated, and the PDF was rendered from the actual Word document and reviewed page by page. All 400 question IDs were verified in the PDF text.

- [Read the PDF](MASTER_VIVA_MANUAL.pdf)
- [Edit or study in Word](MASTER_VIVA_MANUAL.docx)
- [Read the offline HTML edition](MASTER_VIVA_MANUAL.html)
- [Read the GitHub/Markdown edition](MASTER_VIVA_MANUAL.md)

## Exact-source execution companion

The companion contains the reviewed numbered source and statement-by-statement notes for **26 Python files, 88 function/method definitions and 145 import bindings**, including test/helper code. It also includes dependency, ignore, CI, profile and HTML-template files. Source links are pinned to the reviewed commits so later documentation changes do not move the evidence.

- [Read the offline source companion](SOURCE_EXECUTION_COMPANION.html)
- [Read the Markdown companion](SOURCE_EXECUTION_COMPANION.md)
- [Coverage and source revisions](COVERAGE_AND_REVISIONS.md)

GitHub displays HTML source rather than necessarily opening the designed reader. Open the local HTML file in a browser for the reading layout; use Ctrl+F to find a function, library or question ID. No remote scripts or assets are required.

## Page guide for the main PDF

| Pages | Study material |
| --- | --- |
| 3–10 | Python syntax and every imported library/API group used by these projects |
| 11–20 | CAPTRIVEX function parameters, records, execution order, algorithms, sample blocks and tests |
| 21–32 | WebSentry profile, requests, comparisons, crawler, reporting, lab methods and tests |
| 33–41 | 60 Python/library viva answers |
| 42–52 | 70 CAPTRIVEX viva answers |
| 53–67 | 100 WebSentry viva answers |
| 68–73 | 40 testing, debugging and design answers |
| 74–78 | 30 worked code/output tracing answers |
| 79–93 | 100 wider networking and security-theory answers |
| 94 | Coverage and source revision record |

## What the explanations cover

Every production function's purpose, caller, input, output, important variables, branch order, side effects, errors and relevant limits are explained. Examples trace exact detector windows, duplicate counting, source attribution, the 12 HTTP calls, permitted/prohibited identities, request-budget boundaries and value/type traps. The question bank also covers hypothetical modifications, false positives/negatives, library alternatives and honest project-defense answers.

Study the main manual first. When an answer refers to a particular statement, open the companion and follow its original line numbers and execution notes. Practise saying the answer concisely, then expand with the example when asked why/how/what-if. The bank is broad; no finite document can predict every wording or combination an examiner may invent.

The application behavior was not changed during this documentation expansion. Current limitations and proposed improvements remain labeled accurately. The original projects' local results are nine and thirty-four passing tests; those counts are not accuracy percentages or a claim of production readiness.
