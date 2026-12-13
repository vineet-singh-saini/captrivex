# Contributing

Use a branch such as `codex/fix-description` or another descriptive feature branch. Explain the observed problem, the resulting behavior and any important limit of the change.

Install with `python -m pip install -r requirements-dev.txt` and run `python -m pytest -q` from the repository root. Add a focused regression when correcting a behavior bug. Keep synthetic fixtures small and document why each expected result should occur.

Do not add real secrets, private reports, production session profiles or packet captures. Keep experimental generated files outside tracked source. Submit proposed changes through a draft pull request when appropriate. A repository license has not yet been selected; do not assume unrestricted redistribution rights.
