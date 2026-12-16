# Architecture and tradeoffs

## Data flow

1. `Policy.from_file` parses and validates a TOML trust boundary.
2. The CLI parses a local JSON component manifest.
3. `scan_document` applies stable, independent rules and sorts findings.
4. The CLI renders text or JSON and maps severity to a build exit code.
5. The evaluation harness compares case/rule pairs with labeled expectations.

The core scanner accepts parsed objects and returns immutable findings, keeping file I/O and presentation outside the detection layer. This makes rules deterministic and easy to exercise through unit tests.

## Security properties

- Offline by default, so the manifest is not disclosed to a third party.
- Standard-library runtime, reducing the scanner's own dependency surface.
- Explicit registry and builder allowlists establish fail-closed trust boundaries.
- Stable rule codes support CI gates and downstream tooling.
- Invalid schema produces findings or input errors instead of silently passing.

## Deliberate limits

- Integrity metadata is format-validated, not checked against downloaded bytes.
- `provenance.signed` is an asserted field, not a Sigstore verification result.
- License strings are compared exactly; SPDX expression parsing is future work.
- The manifest format is purpose-built and is not yet a full CycloneDX/SPDX reader.
- No network advisory feed means this tool does not claim CVE freshness.

These boundaries keep the first milestone reproducible and honest. Cryptographic verification and standard SBOM adapters should be added as isolated layers rather than weakening the deterministic policy core.
