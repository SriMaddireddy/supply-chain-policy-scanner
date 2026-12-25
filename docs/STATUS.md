# Status

## Initial milestone

- [x] TOML trust-policy validation
- [x] Seven stable supply-chain rules plus schema findings
- [x] Text and JSON CLI output with severity thresholds
- [x] Clean and multi-failure example manifests
- [x] Synthetic labeled evaluation and version-only baseline
- [x] Unit, CLI, malformed-input, and failure-path tests
- [x] Python 3.11 to 3.13 GitHub Actions workflow
- [x] Architecture, limitations, usage, and AI-attribution documentation

## Bounded next steps

1. Add a CycloneDX JSON adapter with fixture-based compatibility tests.
2. Verify artifact bytes against declared hashes without implicit network access.
3. Add cryptographic provenance verification behind an explicit optional dependency.
4. Evaluate with a separately sourced, versioned real-world SBOM sample before making external detection claims.

The current project is a demonstrable offline policy lab, not a production vulnerability or malware scanner.


## 2026-12-16 registry URL hardening

AI-assisted fix: registry sources require HTTPS, no embedded credentials, and the
default HTTPS port (implicit or explicit 443). Malformed IPv6/port inputs produce
SC004 rather than escaping as parser exceptions. Twelve scanner regression functions
passed directly in cloud Python; pytest is unavailable in this execution environment,
so the complete pytest suite must be verified in hosted CI. Synthetic evaluation was
rerun unchanged. Existing work was read through the GitHub connector because shell
clone encountered a certificate-chain error; certificate verification stayed enabled.


## 2026-12-18 local artifact verification

AI-assisted milestone adds an explicit local-file SHA-256 verifier with streaming,
a byte budget, regular-file and final-symlink checks, metadata-change detection,
JSON results and 0/1/2 exit contract. Six unittest checks passed in cloud Python,
covering matching/tampered data, chunking, exact/over-budget files, invalid input,
missing files, symlinks, FIFOs and CLI integration. Synthetic evaluation rerun:
14 TP, zero FP/FN on ten constructed cases; no external detection claim.
Full pytest suite remains a hosted-CI check. README records platform and integrity
limits. Artifact verification does not authenticate provenance. Remaining bounded
work includes format compatibility and a separately sourced evaluation sample;
cryptographic provenance should remain optional until its trust model is defined.


## 2026-12-21 strict manifest input

AI-assisted CLI hardening rejects duplicate keys, non-finite JSON constants,
invalid UTF-8, oversized manifests and excessive nesting as exit-code-2 input
errors. Reads stop at 4 MiB plus one byte. Three input tests (including six failure
subcases), six artifact tests and the synthetic evaluation passed in cloud Python.
Exact byte-limit Unicode input and the existing clean CLI behavior are covered.
Full pytest remains verified through hosted CI. Limits apply to manifest CLI input;
Policy and direct scan_document API behavior are unchanged.


## 2026-12-23 CycloneDX compatibility milestone

AI-assisted adapter supports explicit CycloneDX 1.6 input selection and nested
component inventory. Four adapter tests passed, covering field mapping, no fabricated
provenance, ambiguous metadata and malformed structures. Input/artifact regressions
and synthetic evaluation were rerun. Full pytest is checked in hosted CI.
README records the supported subset and exclusions. Existing native format remains
the default. External real-world SBOM evaluation and final bounded audit remain;
no new production detection or provenance-authentication claim is made.


## 2026-12-25 primary SBOM component coverage

AI-assisted compatibility fix includes metadata.component and its nested inventory,
including SBOMs with no top-level components array. Malformed metadata is rejected.
Seven adapter tests passed, including a metadata-only CLI failure regression;
three input and six artifact tests also passed in cloud Python. This prevents a
primary application's policy violations from being omitted. Metadata does not
establish authenticated provenance. External SBOM evaluation and final audit remain.
