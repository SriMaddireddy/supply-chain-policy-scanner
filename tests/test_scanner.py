import json
from pathlib import Path

from chainpolicy import Policy, scan_document


POLICY = Policy.from_file("examples/policy.toml")


def _codes(document: object) -> list[str]:
    return [finding.code for finding in scan_document(document, POLICY)]


def test_clean_manifest_passes() -> None:
    document = json.loads(Path("examples/clean-manifest.json").read_text())
    assert scan_document(document, POLICY) == []


def test_risky_manifest_hits_six_rules() -> None:
    document = json.loads(Path("examples/risky-manifest.json").read_text())
    assert _codes(document) == ["SC001", "SC002", "SC003", "SC004", "SC005", "SC006"]


def test_rejects_non_object_root() -> None:
    assert _codes([]) == ["SCHEMA001"]


def test_rejects_non_array_components() -> None:
    assert _codes({"components": "bad"}) == ["SCHEMA001"]


def test_rejects_non_object_component() -> None:
    assert _codes({"components": ["bad"]}) == ["SCHEMA002"]


def test_reports_missing_name() -> None:
    document = json.loads(Path("examples/clean-manifest.json").read_text())
    del document["components"][0]["name"]
    assert "SCHEMA003" in _codes(document)


def test_reports_duplicate_identity() -> None:
    document = json.loads(Path("examples/clean-manifest.json").read_text())
    document["components"].append(dict(document["components"][0]))
    assert _codes(document) == ["SC007"]


def test_reports_missing_license() -> None:
    document = json.loads(Path("examples/clean-manifest.json").read_text())
    del document["components"][0]["license"]
    assert _codes(document) == ["SC002"]


def test_rejects_non_sha256_integrity_algorithm() -> None:
    document = json.loads(Path("examples/clean-manifest.json").read_text())
    document["components"][0]["integrity"]["algorithm"] = "sha1"
    assert _codes(document) == ["SC003"]


def test_findings_are_deterministically_sorted() -> None:
    document = json.loads(Path("examples/risky-manifest.json").read_text())
    findings = scan_document(document, POLICY)
    assert findings == sorted(findings)



def test_rejects_insecure_or_malformed_registry_urls() -> None:
    clean = json.loads(Path('examples/clean-manifest.json').read_text())
    host = clean['components'][0]['source'].split('/')[2]
    for source in [f'http://{host}/pkg', f'ftp://{host}/pkg',
                   f'https://user:secret@{host}/pkg', f'https://{host}:8080/pkg',
                   'https://[broken', f'https://{host}:bad/pkg',
                   f'https://{host}:99999/pkg', f'//{host}/pkg']:
        document = json.loads(json.dumps(clean))
        document['components'][0]['source'] = source
        assert _codes(document) == ['SC004'], source


def test_accepts_explicit_https_default_port() -> None:
    document = json.loads(Path('examples/clean-manifest.json').read_text())
    source = document['components'][0]['source']
    host = source.split('/')[2]
    document['components'][0]['source'] = f'https://{host}:443/pkg'
    assert _codes(document) == []
