import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from chainpolicy.cli import main
from chainpolicy.input import MAX_MANIFEST_BYTES, load_manifest


class InputTests(unittest.TestCase):
    def test_rejects_ambiguous_and_malformed_inputs_with_exit_two(self):
        samples = [b'{"components":[],"components":[]}',
                   b'{"components":[{"name":"a","name":"b"}]}',
                   b'{"components":[],"value":NaN}', b'\xff',
                   b'[' * 2000 + b']' * 2000,
                   b' ' * (MAX_MANIFEST_BYTES + 1)]
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'manifest.json'
            for data in samples:
                with self.subTest(size=len(data), prefix=data[:30]):
                    path.write_bytes(data)
                    stderr = io.StringIO()
                    with contextlib.redirect_stderr(stderr):
                        result = main([str(path), '--policy', 'examples/policy.toml'])
                    self.assertEqual(result, 2)
                    self.assertIn('INPUT ERROR', stderr.getvalue())

    def test_exact_limit_and_unicode(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'manifest.json'
            data = json.dumps({'components': [], 'label': 'café'}, ensure_ascii=False).encode()
            path.write_bytes(data + b' ' * (MAX_MANIFEST_BYTES - len(data)))
            self.assertEqual(load_manifest(path)['label'], 'café')

    def test_clean_cli_still_passes(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(main(['examples/clean-manifest.json', '--policy', 'examples/policy.toml']), 0)
