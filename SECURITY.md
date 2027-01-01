# Security policy

## Supported version

The current development line (0.2.x) is the only maintained line at this early stage. No long-term support commitment is made.

## Reporting a vulnerability

Use the repository's private vulnerability reporting feature on GitHub when it is enabled. If private reporting is unavailable, open a minimal public issue asking the maintainer for a private contact method; do not post the vulnerability details or confidential files in that issue.

Include the affected version, impact, minimal synthetic reproduction and proposed mitigation if available. Please avoid submitting real customer scan results. There is no guaranteed response time at present.

## Scope

TriageLedger processes local report files; it is not a scanner and does not execute findings. The dashboard listens only on 127.0.0.1 and rejects unexpected Host and Origin values. Do not expose it through a reverse proxy or public tunnel. Security-relevant concerns include untrusted content rendering, unexpected file handling and identity/triage integrity. Running a report generator does not establish that a target system is safe.
