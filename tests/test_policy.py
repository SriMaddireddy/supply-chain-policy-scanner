from pathlib import Path

import pytest

from chainpolicy.policy import Policy, PolicyError


POLICY = Path("examples/policy.toml")


def test_loads_policy() -> None:
    policy = Policy.from_file(POLICY)
    assert policy.allowed_registries == ("pypi.org", "registry.npmjs.org")
    assert "AGPL-3.0" in policy.denied_licenses


def test_rejects_empty_registry_list(tmp_path: Path) -> None:
    path = tmp_path / "bad.toml"
    path.write_text(
        '[trust]\nallowed_registries=[]\nallowed_builders=["ci"]\n',
        encoding="utf-8",
    )
    with pytest.raises(PolicyError, match="must not be empty"):
        Policy.from_file(path)


def test_rejects_non_boolean_requirement(tmp_path: Path) -> None:
    path = tmp_path / "bad.toml"
    path.write_text(
        '[trust]\nallowed_registries=["pypi.org"]\nallowed_builders=["ci"]\n'
        '[requirements]\nintegrity="yes"\n',
        encoding="utf-8",
    )
    with pytest.raises(PolicyError, match="must be a boolean"):
        Policy.from_file(path)


def test_rejects_non_string_allowlist_entry(tmp_path: Path) -> None:
    path = tmp_path / "bad.toml"
    path.write_text(
        '[trust]\nallowed_registries=["pypi.org", 7]\nallowed_builders=["ci"]\n',
        encoding="utf-8",
    )
    with pytest.raises(PolicyError, match="array of non-empty strings"):
        Policy.from_file(path)
