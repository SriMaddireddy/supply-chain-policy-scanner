"""TOML policy loading and validation."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import tomllib


class PolicyError(ValueError):
    """Raised when a policy is malformed."""


@dataclass(frozen=True)
class Policy:
    """Normalized scanner policy."""

    allowed_registries: tuple[str, ...]
    denied_licenses: frozenset[str]
    allowed_builders: frozenset[str]
    require_exact_versions: bool = True
    require_integrity: bool = True
    require_license: bool = True
    require_signed_provenance: bool = True

    @classmethod
    def from_file(cls, path: str | Path) -> "Policy":
        policy_path = Path(path)
        try:
            with policy_path.open("rb") as policy_file:
                data = tomllib.load(policy_file)
        except (OSError, tomllib.TOMLDecodeError) as error:
            raise PolicyError(f"unable to load policy: {error}") from error

        if not isinstance(data, dict):
            raise PolicyError("policy root must be a TOML table")

        trust = data.get("trust", {})
        requirements = data.get("requirements", {})
        if not isinstance(trust, dict) or not isinstance(requirements, dict):
            raise PolicyError("trust and requirements must be TOML tables")

        registries = cls._string_list(trust, "allowed_registries")
        denied = cls._string_list(trust, "denied_licenses")
        builders = cls._string_list(trust, "allowed_builders")
        if not registries:
            raise PolicyError("trust.allowed_registries must not be empty")
        if not builders:
            raise PolicyError("trust.allowed_builders must not be empty")

        return cls(
            allowed_registries=tuple(value.lower() for value in registries),
            denied_licenses=frozenset(value.upper() for value in denied),
            allowed_builders=frozenset(builders),
            require_exact_versions=cls._boolean(requirements, "exact_versions", True),
            require_integrity=cls._boolean(requirements, "integrity", True),
            require_license=cls._boolean(requirements, "license", True),
            require_signed_provenance=cls._boolean(
                requirements, "signed_provenance", True
            ),
        )

    @staticmethod
    def _string_list(table: dict[str, object], key: str) -> list[str]:
        value = table.get(key, [])
        if not isinstance(value, list) or not all(
            isinstance(item, str) and item.strip() for item in value
        ):
            raise PolicyError(f"{key} must be an array of non-empty strings")
        return [item.strip() for item in value]

    @staticmethod
    def _boolean(table: dict[str, object], key: str, default: bool) -> bool:
        value = table.get(key, default)
        if not isinstance(value, bool):
            raise PolicyError(f"requirements.{key} must be a boolean")
        return value
