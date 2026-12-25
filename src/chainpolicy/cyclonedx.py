"""Conservative CycloneDX 1.6 component adapter, not a full schema validator."""


def adapt(document):
    if not isinstance(document, dict) or document.get('bomFormat') != 'CycloneDX' or document.get('specVersion') != '1.6':
        raise ValueError('expected CycloneDX JSON specVersion 1.6')
    components = document.get('components', [])
    if not isinstance(components, list):
        raise ValueError('CycloneDX components must be an array')
    metadata = document.get('metadata', {})
    if not isinstance(metadata, dict):
        raise ValueError('CycloneDX metadata must be an object')
    inventory = list(components)
    if 'component' in metadata:
        if not isinstance(metadata['component'], dict):
            raise ValueError('metadata.component must be an object')
        inventory.insert(0, metadata['component'])
    result = []
    pending = list(reversed(inventory))
    while pending:
        component = pending.pop()
        if not isinstance(component, dict):
            raise ValueError('CycloneDX component must be an object')
        nested = component.get('components', [])
        if not isinstance(nested, list):
            raise ValueError('nested components must be an array')
        pending.extend(reversed(nested))
        item = {'name': component.get('name'), 'version': component.get('version')}
        for field in ('licenses', 'hashes', 'externalReferences'):
            if not isinstance(component.get(field, []), list):
                raise ValueError(f'{field} must be an array')
        licenses = component.get('licenses', [])
        if len(licenses) == 1 and isinstance(licenses[0], dict):
            license_value = licenses[0].get('license')
            if isinstance(license_value, dict):
                item['license'] = license_value.get('id')
        hashes = [h.get('content') for h in component.get('hashes', [])
                  if isinstance(h, dict) and h.get('alg') == 'SHA-256']
        if len(hashes) == 1:
            item['integrity'] = {'algorithm': 'sha256', 'digest': hashes[0]}
        sources = [r.get('url') for r in component.get('externalReferences', [])
                   if isinstance(r, dict) and r.get('type') == 'distribution']
        if len(sources) == 1:
            item['source'] = sources[0]
        # Neither SBOM authorship nor arbitrary properties authenticate provenance.
        result.append(item)
    return {'components': result}

