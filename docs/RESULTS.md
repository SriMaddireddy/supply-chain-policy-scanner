# Reproducible results

Environment used for the initial local run:

- macOS arm64
- Python version recorded with the verification output
- Runtime dependencies: none
- Test dependency: pytest

Run:

```bash
python -m pytest -q
python -m chainpolicy.evaluation --policy examples/policy.toml --corpus evaluation/corpus.json
```

The curated corpus contains 10 synthetic manifests and 14 labeled case/rule pairs. Expected initial result:

| Detector | Precision | Recall | F1 |
| --- | ---: | ---: | ---: |
| Policy scanner | 1.0000 | 1.0000 | 1.0000 |
| Version-only baseline | 1.0000 | 0.1429 | 0.2500 |

The corpus was constructed for deterministic rule and failure-path coverage. It does not estimate malware, policy-violation, or false-positive prevalence in public package ecosystems. Hosted CI reruns tests, evaluation, and both CLI examples on Python 3.11, 3.12, and 3.13.
