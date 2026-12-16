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
