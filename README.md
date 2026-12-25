# Supply Chain Policy Scanner

An offline Python CLI that evaluates software component manifests against a TOML trust policy. It produces deterministic, machine-readable findings without uploading dependency metadata or requiring a vulnerability-service account.

## What it detects

| Code | Policy violation |
| --- | --- |
| `SC001` | Floating or ranged dependency version |
| `SC002` | Missing or explicitly denied license |
| `SC003` | Missing or malformed SHA-256 integrity metadata |
| `SC004` | Component fetched from an untrusted registry |
| `SC005` | Missing signed provenance assertion |
| `SC006` | Untrusted build identity |
| `SC007` | Duplicate component identity |
| `SCHEMA*` | Malformed manifest structure |

This is a policy engine, not a vulnerability scanner. It intentionally makes no CVE or malware claims without an external, time-versioned advisory dataset.

## Quick start

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -e .

chain-policy examples/clean-manifest.json --policy examples/policy.toml
chain-policy examples/risky-manifest.json --policy examples/policy.toml --format json
```

The command exits `0` when no finding meets the configured threshold, `1` when policy fails, and `2` for unreadable or invalid input. Use `--threshold high` to report medium findings without failing a build.

## Manifest contract

```json
{
  "components": [
    {
      "name": "requests",
      "version": "2.32.3",
      "source": "https://pypi.org/project/requests/2.32.3",
      "license": "Apache-2.0",
      "integrity": {"algorithm": "sha256", "digest": "<64 hex characters>"},
      "provenance": {"signed": true, "builder": "github-actions"}
    }
  ]
}
```

The scanner validates policy assertions supplied by the manifest. It does not cryptographically download packages or independently verify signatures in this initial milestone.

## Verification

```bash
python -m pip install -e . pytest
python -m pytest -q
python -m chainpolicy.evaluation \
  --policy examples/policy.toml \
  --corpus evaluation/corpus.json
```

The evaluation compares all detected case/rule pairs with labeled expectations and a deliberately narrow version-pin baseline. The included corpus is synthetic and designed for rule coverage, so its metrics must not be interpreted as real-world detection rates. See [results](docs/RESULTS.md), [architecture](docs/ARCHITECTURE.md), and [current status](docs/STATUS.md).

## Responsible development

The initial implementation and validation were AI-assisted with OpenAI ChatGPT/Codex. All published measurements are reproducible from repository inputs and the CI workflow.


## Verify local artifact bytes

```sh
PYTHONPATH=src python -m chainpolicy.artifact ./artifact.whl --sha256 EXPECTED_64_HEX_DIGEST
```

Exit codes: 0 match, 1 mismatch, 2 invalid input/read failure. Default byte budget:
64 MiB, adjustable with `--max-bytes`. This command hashes one explicitly selected
regular local file without fetching URLs or interpreting paths from a manifest.
Requires OS support for O_NOFOLLOW (Linux/macOS). Symlinks and special files are
rejected. A digest match proves consistency with the supplied digest, not publisher
identity, provenance authenticity, or absence of malicious code. Supply a trusted
digest independently. Intermediate directory symlinks are not forbidden; choose
paths in a trusted local directory. Metadata checks detect ordinary concurrent
changes, not all adversarial mutation. Verify immutable artifact snapshots.


Manifest CLI input is limited to 4 MiB of UTF-8 JSON and 64 nesting levels.
Duplicate object keys and non-finite constants are rejected with input-error exit
code 2. This prevents different parsers silently interpreting ambiguous manifests
differently. The byte cap bounds file reads; it is not a general OS resource sandbox.


## CycloneDX input

Use `--input-format cyclonedx` for a conservative CycloneDX JSON 1.6 adapter.
It flattens metadata.component and top-level/nested component inventory and maps name/version, a single
SPDX license ID, one SHA-256 hash, and one distribution external reference.
Ambiguous/missing values remain absent and trigger policy findings. License
expressions, multiple licenses, purl registry inference,
services, compositions and dependency graphs are outside this adapter's scope.
It is not a full CycloneDX schema validator. SBOM properties/signatures are not
converted to trusted provenance; SC005/SC006 remain until independently established.
Reference: https://cyclonedx.org/docs/1.6/json/

