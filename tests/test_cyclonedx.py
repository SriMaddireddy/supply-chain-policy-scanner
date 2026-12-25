import unittest
from chainpolicy.cyclonedx import adapt
from chainpolicy import Policy, scan_document


class AdapterTests(unittest.TestCase):
    def document(self, components):
        return {'bomFormat': 'CycloneDX', 'specVersion': '1.6', 'components': components}

    def test_mapping_and_no_invented_provenance(self):
        component = {'name': 'example', 'version': '1.0',
                     'licenses': [{'license': {'id': 'MIT'}}],
                     'hashes': [{'alg': 'SHA-256', 'content': 'a' * 64}],
                     'externalReferences': [{'type': 'distribution', 'url': 'https://pypi.org/pkg'}]}
        result = adapt(self.document([component]))
        self.assertEqual(result['components'][0]['integrity']['digest'], 'a' * 64)
        self.assertEqual(result['components'][0]['license'], 'MIT')
        codes = [f.code for f in scan_document(result, Policy.from_file('examples/policy.toml'))]
        self.assertEqual(codes, ['SC005', 'SC006'])

    def test_nested_inventory_not_dropped(self):
        result = adapt(self.document([{'name': 'parent', 'components': [{'name': 'child'}]}]))
        self.assertEqual([c['name'] for c in result['components']], ['parent', 'child'])

    def test_ambiguous_values_fail_closed(self):
        result = adapt(self.document([{'licenses': [{'license': {'id': 'MIT'}}, {'license': {'id': 'GPL'}}],
                                      'hashes': [{'alg': 'SHA-256', 'content': 'a'}, {'alg': 'SHA-256', 'content': 'b'}]}]))
        self.assertNotIn('license', result['components'][0])
        self.assertNotIn('integrity', result['components'][0])

    def test_bad_structures(self):
        for doc in [None, {}, self.document('bad'), self.document([1]),
                    self.document([{'hashes': {}}]), self.document([{'components': None}])]:
            with self.assertRaises(ValueError):
                adapt(doc)


    def test_primary_component_and_children_are_scanned(self):
        document = self.document([{'name': 'dependency', 'version': '1.0'}])
        document['metadata'] = {'component': {'name': 'application', 'version': '*',
                                              'components': [{'name': 'embedded'}]}}
        result = adapt(document)
        self.assertEqual([c['name'] for c in result['components']],
                         ['application', 'embedded', 'dependency'])
        findings = scan_document(result, Policy.from_file('examples/policy.toml'))
        self.assertTrue(any(f.code == 'SC001' and f.component == 'application' for f in findings))

    def test_metadata_only_and_invalid_metadata(self):
        document = {'bomFormat': 'CycloneDX', 'specVersion': '1.6',
                    'metadata': {'component': {'name': 'app'}}}
        self.assertEqual(len(adapt(document)['components']), 1)
        for metadata in [None, [], {'component': None}, {'component': []}]:
            document['metadata'] = metadata
            with self.assertRaises(ValueError):
                adapt(document)

    def test_primary_component_cli_failure_is_not_silently_passed(self):
        import contextlib
        import io
        import json
        from pathlib import Path
        import tempfile
        from chainpolicy.cli import main
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'bom.json'
            path.write_text(json.dumps({'bomFormat': 'CycloneDX', 'specVersion': '1.6',
                                       'metadata': {'component': {'name': 'app', 'version': '*'}}}))
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                code = main([str(path), '--policy', 'examples/policy.toml',
                             '--input-format', 'cyclonedx', '--format', 'json'])
            self.assertEqual(code, 1)
            self.assertTrue(any(f['code'] == 'SC001' for f in json.loads(output.getvalue())))
