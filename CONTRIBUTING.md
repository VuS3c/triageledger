# Contributing

TriageLedger is a small early-stage project. Useful contributions include SARIF compatibility fixtures, documentation, interoperability improvements and accessibility feedback on reports.

1. Open an issue describing the problem or enhancement, including minimal, synthetic input if relevant.
2. Fork the repository and create a focused branch.
3. Add a regression test for behavior changes. Run `python -m unittest discover -s tests -v`.
4. Update README usage or limitations if needed. Keep runtime dependencies at zero unless a design discussion establishes a clear need.
5. Open a pull request explaining the change and how it was verified.

Do not include confidential reports, tokens, personal information or exploit payloads in fixtures or issues. Use entirely synthetic examples. Be respectful and specific when giving feedback.

## Review checklist

- Does it work on Python 3.10 and later?
- Is output deterministic and appropriately escaped?
- Could the change combine unrelated findings, or incorrectly treat a missing result as remediated?
- Are the limitations clear?
