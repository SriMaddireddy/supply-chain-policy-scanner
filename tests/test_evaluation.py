import json
from pathlib import Path

from chainpolicy.evaluation import evaluate
from chainpolicy.policy import Policy


def test_evaluation_is_reproducible() -> None:
    corpus = json.loads(Path("evaluation/corpus.json").read_text())
    result = evaluate(corpus, Policy.from_file("examples/policy.toml"))
    assert result["cases"] == 10
    assert result["scanner"] == {
        "true_positive": 14,
        "false_positive": 0,
        "false_negative": 0,
        "precision": 1.0,
        "recall": 1.0,
        "f1": 1.0,
    }
    assert result["version_only_baseline"]["recall"] < 0.5
