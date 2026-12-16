import json
from pathlib import Path

from chainpolicy.cli import main


def test_cli_passes_clean_manifest(capsys) -> None:
    result = main(["examples/clean-manifest.json", "--policy", "examples/policy.toml"])
    assert result == 0
    assert "PASS" in capsys.readouterr().out


def test_cli_fails_risky_manifest(capsys) -> None:
    result = main(["examples/risky-manifest.json", "--policy", "examples/policy.toml"])
    assert result == 1
    assert "6 policy violation" in capsys.readouterr().out


def test_cli_emits_json(capsys) -> None:
    result = main([
        "examples/risky-manifest.json",
        "--policy",
        "examples/policy.toml",
        "--format",
        "json",
    ])
    payload = json.loads(capsys.readouterr().out)
    assert result == 1
    assert payload[0]["code"] == "SC001"


def test_cli_reports_bad_input(tmp_path: Path, capsys) -> None:
    manifest = tmp_path / "bad.json"
    manifest.write_text("{", encoding="utf-8")
    result = main([str(manifest), "--policy", "examples/policy.toml"])
    assert result == 2
    assert "INPUT ERROR" in capsys.readouterr().err


def test_high_threshold_ignores_medium_only(tmp_path: Path) -> None:
    clean = json.loads(Path("examples/clean-manifest.json").read_text())
    clean["components"].append(dict(clean["components"][0]))
    manifest = tmp_path / "duplicate.json"
    manifest.write_text(json.dumps(clean), encoding="utf-8")
    result = main([
        str(manifest),
        "--policy",
        "examples/policy.toml",
        "--threshold",
        "high",
    ])
    assert result == 0
