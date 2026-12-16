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
