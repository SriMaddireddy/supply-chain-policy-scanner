"""Explicit local artifact verification. No fetching or manifest path traversal."""
import argparse
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import stat
import sys


def verify(path, expected, max_bytes=64 * 1024 * 1024):
    """Hash a regular local file through one descriptor with a byte budget."""
    if not isinstance(expected, str) or not re.fullmatch(r'[a-fA-F0-9]{64}', expected):
        raise ValueError('expected digest must be 64 hexadecimal SHA-256 characters')
    if type(max_bytes) is not int or max_bytes <= 0:
        raise ValueError('max_bytes must be a positive integer')
    if not hasattr(os, 'O_NOFOLLOW'):
        raise ValueError('safe artifact opening requires O_NOFOLLOW support')
    flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, 'O_NONBLOCK', 0)
    descriptor = os.open(Path(path), flags)
    with os.fdopen(descriptor, 'rb') as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode):
            raise ValueError('artifact must be a regular file')
        if before.st_size > max_bytes:
            raise ValueError('artifact exceeds byte budget')
        digest = hashlib.sha256()
        count = 0
        while True:
            chunk = stream.read(min(65536, max_bytes - count + 1))
            if not chunk:
                break
            count += len(chunk)
            if count > max_bytes:
                raise ValueError('artifact exceeds byte budget')
            digest.update(chunk)
        after = os.fstat(stream.fileno())
        if (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
                after.st_size, after.st_mtime_ns, after.st_ctime_ns):
            raise ValueError('artifact changed during verification')
    actual = digest.hexdigest()
    return {'matches': hmac.compare_digest(actual, expected.lower()),
            'sha256': actual, 'bytes': count}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('artifact')
    parser.add_argument('--sha256', required=True)
    parser.add_argument('--max-bytes', type=int, default=64 * 1024 * 1024)
    args = parser.parse_args(argv)
    try:
        result = verify(args.artifact, args.sha256, args.max_bytes)
    except (OSError, ValueError) as error:
        print(f'INPUT ERROR: {error}', file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0 if result['matches'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
