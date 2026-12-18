import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from chainpolicy.artifact import verify


class ArtifactTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / 'artifact'
        self.data = b'abc' * 30000
        self.path.write_bytes(self.data)
        self.digest = hashlib.sha256(self.data).hexdigest()

    def tearDown(self):
        self.tmp.cleanup()

    def test_matching_bytes_across_chunks(self):
        self.assertEqual(verify(self.path, self.digest.upper()),
                         {'matches': True, 'bytes': 90000, 'sha256': self.digest})

    def test_tamper_is_mismatch(self):
        self.path.write_bytes(b'tampered')
        self.assertFalse(verify(self.path, self.digest)['matches'])

    def test_exact_budget_and_overflow(self):
        self.assertTrue(verify(self.path, self.digest, len(self.data))['matches'])
        with self.assertRaises(ValueError):
            verify(self.path, self.digest, len(self.data) - 1)

    def test_invalid_input(self):
        for digest in ['bad', None, 'x' * 64]:
            with self.assertRaises(ValueError):
                verify(self.path, digest)
        for size in [0, -1, True]:
            with self.assertRaises(ValueError):
                verify(self.path, self.digest, size)
        with self.assertRaises(OSError):
            verify(self.path.parent / 'missing', self.digest)

    def test_symlink_and_fifo_rejected(self):
        link = self.path.parent / 'link'
        link.symlink_to(self.path)
        with self.assertRaises(OSError):
            verify(link, self.digest)
        fifo = self.path.parent / 'pipe'
        os.mkfifo(fifo)
        with self.assertRaises(ValueError):
            verify(fifo, self.digest)

    def test_cli_exit_contract(self):
        for digest, expected in [(self.digest, 0), ('0' * 64, 1), ('bad', 2)]:
            result = subprocess.run([sys.executable, '-m', 'chainpolicy.artifact',
                                     str(self.path), '--sha256', digest], capture_output=True)
            self.assertEqual(result.returncode, expected, result.stderr)
