# v0.7.0 Maintainer Release Decision

Candidate run: 46373150205
Artifact ID: 15355282464
Commit: 48dba20c5b5e61d2a17ad8566c105e1bf7362ce0

Completed:
- All five CI jobs passed.
- Artifact checksums verified.
- Six-server functional outcome parity.
- JSON/SARIF format validation.
- Baseline-check outcome parity.
- Repeated Desktop Commander comparison.
- SQLite/JSONL consistency checks.

Known limitations:
- Native telemetry backpressure.
- Incomplete shutdown telemetry.
- Desktop Commander strict-enforcement limitations.
- Unstable behavioral baselines on four servers.

Independent review and remaining positive regression
validation have not been completed.

Decision: Maintainer-authorized release exception.
This is not independent security certification.
