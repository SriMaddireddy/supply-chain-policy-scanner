"""Bounded strict JSON input for untrusted manifest files."""
import json

MAX_MANIFEST_BYTES = 4 * 1024 * 1024


def _object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate JSON object key')
        result[key] = value
    return result


def _constant(value):
    raise ValueError('non-finite JSON constant is not allowed')


def load_manifest(path):
    with path.open('rb') as stream:
        data = stream.read(MAX_MANIFEST_BYTES + 1)
    if len(data) > MAX_MANIFEST_BYTES:
        raise ValueError('manifest exceeds 4 MiB byte limit')
    document = json.loads(data.decode('utf-8'), object_pairs_hook=_object,
                          parse_constant=_constant)
    pending = [(document, 0)]
    while pending:
        value, depth = pending.pop()
        if depth > 64:
            raise ValueError('manifest exceeds nesting limit of 64')
        if isinstance(value, dict):
            pending.extend((child, depth + 1) for child in value.values())
        elif isinstance(value, list):
            pending.extend((child, depth + 1) for child in value)
    return document
