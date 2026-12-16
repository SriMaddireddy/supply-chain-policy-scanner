"""Deterministic, offline component-manifest scanning."""

from __future__ import annotations

from dataclasses import asdict, dataclass
import re
from urllib.parse import urlparse

from .policy import Policy


HASH_PATTERN = re.compile(r"^[0-9a-fA-F]{64}$")
RANGE_MARKERS = frozenset("*<>=^~|,")


@dataclass(frozen=True, order=True)
class Finding:
    """One policy violation with a stable machine-readable code."""

    code: str
    severity: str
    component: str
    message: str

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


def _is_exact_version(version: object) -> bool:
    if not isinstance(version, str) or not version.strip():
        return False
    normalized = version.strip().lower()
    if normalized in {"latest", "main", "master", "head"}:
        return False
    return not any(marker in normalized for marker in RANGE_MARKERS)


def _source_host(source: object) -> str:
    if not isinstance(source, str) or not source.strip():
        return ""
    try:
        parsed = urlparse(source)
        # A trusted hostname alone does not establish a secure registry URL.
        if (parsed.scheme != "https" or parsed.username is not None
                or parsed.password is not None or parsed.port not in (None, 443)):
            return ""
        return (parsed.hostname or "").lower()
    except ValueError:
        # Invalid IPv6 brackets and nonnumeric/out-of-range ports are input findings.
        return ""


def scan_document(document: object, policy: Policy) -> list[Finding]:
    """Scan one parsed JSON manifest and return deterministic findings."""

    if not isinstance(document, dict):
        return [Finding("SCHEMA001", "high", "<manifest>", "root must be an object")]

    components = document.get("components")
    if not isinstance(components, list):
        return [
            Finding(
                "SCHEMA001", "high", "<manifest>", "components must be an array"
            )
        ]

    findings: list[Finding] = []
    identities: set[tuple[str, str]] = set()

    for index, component in enumerate(components):
        location = f"component[{index}]"
        if not isinstance(component, dict):
            findings.append(
                Finding("SCHEMA002", "high", location, "component must be an object")
            )
            continue

        name_value = component.get("name")
        name = name_value.strip() if isinstance(name_value, str) else ""
        version_value = component.get("version")
        version = version_value.strip() if isinstance(version_value, str) else ""
        display = name or location

        if not name:
            findings.append(
                Finding("SCHEMA003", "high", location, "component name is required")
            )

        if policy.require_exact_versions and not _is_exact_version(version_value):
            findings.append(
                Finding("SC001", "high", display, "version must be an exact pin")
            )

        license_value = component.get("license")
        license_name = (
            license_value.strip().upper() if isinstance(license_value, str) else ""
        )
        if policy.require_license and not license_name:
            findings.append(
                Finding("SC002", "medium", display, "license declaration is required")
            )
        elif license_name in policy.denied_licenses:
            findings.append(
                Finding(
                    "SC002",
                    "high",
                    display,
                    f"license {license_name} is denied by policy",
                )
            )

        if policy.require_integrity:
            integrity = component.get("integrity")
            digest = integrity.get("digest") if isinstance(integrity, dict) else None
            algorithm = integrity.get("algorithm") if isinstance(integrity, dict) else None
            if algorithm != "sha256" or not isinstance(digest, str) or not HASH_PATTERN.fullmatch(digest):
                findings.append(
                    Finding(
                        "SC003",
                        "high",
                        display,
                        "valid sha256 integrity metadata is required",
                    )
                )

        host = _source_host(component.get("source"))
        if host not in policy.allowed_registries:
            findings.append(
                Finding(
                    "SC004",
                    "high",
                    display,
                    f"source registry is not trusted: {host or '<missing>'}",
                )
            )

        provenance = component.get("provenance")
        signed = provenance.get("signed") if isinstance(provenance, dict) else False
        builder = provenance.get("builder") if isinstance(provenance, dict) else None
        if policy.require_signed_provenance and signed is not True:
            findings.append(
                Finding("SC005", "high", display, "signed provenance is required")
            )
        if not isinstance(builder, str) or builder not in policy.allowed_builders:
            findings.append(
                Finding(
                    "SC006",
                    "medium",
                    display,
                    f"builder is not trusted: {builder or '<missing>'}",
                )
            )

        identity = (name, version)
        if name and version and identity in identities:
            findings.append(
                Finding(
                    "SC007",
                    "medium",
                    display,
                    f"duplicate component identity {name}@{version}",
                )
            )
        identities.add(identity)

    return sorted(findings)

