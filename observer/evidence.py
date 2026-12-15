"""Offline evidence_item codec. No credentials, socket or live submission path.

A retained operator checkpoint and the observer public key are external
trust inputs. Only a complete sample stream can be accepted. This schema
is separate from a control assessment and never implies a compliance pass.
"""
import hashlib
import json
import verify_observer
from observer import canonical

FORMAT = 'tli.observer.evidence.v1'


def require(ok):
    if not ok:
        raise ValueError("observer evidence inconsistent")


def make_item(line, public_key):
    raw, sig = json.loads(line)
    record = json.loads(raw)
    require(canonical(record).decode('ascii') == raw)
    pk = bytes.fromhex(public_key)
    require(len(pk) == 32 and len(bytes.fromhex(sig)) == 64)
    key_id = hashlib.sha256(pk).hexdigest()
    identity = 'observer:' + key_id[:32]
    require(type(record['seq']) is int and 0 < record['seq'] < 2**63)
    item = {'schema': FORMAT, 'item': 'dashboard_reachability',
            'mapping_status': 'unmapped', 'device': record['observer'],
            'title': 'Dashboard HTTPS reachability',
            'collection_method': 'Anonymous HTTPS HEAD with certificate pin',
            'proves': 'A pinned endpoint responded if its signed state is reachable.',
            'does_not_prove': 'Application health, agent counts or controls.',
            'producer_key_id': key_id, 'sample': record, 'signature': sig}
    body = canonical(item)
    require(len(body) < 8192)
    return {'artifact_type': 'evidence_item', 'session_id': identity,
            'artifact_id': identity + ':' + str(record['seq']),
            'artifact_hash': hashlib.sha256(body).hexdigest(),
            'artifact_content': body.decode('ascii')}


def package(lines, key, config, now, anchor):
    require(anchor and type(anchor['seq']) is int and anchor['seq'] > 0)
    rows = list(lines)
    verify_observer.verify(rows, key, config, now, anchor)
    return [make_item(row, key) for row in rows]


def verify_items(items, key, config, now, anchor):
    require(anchor and type(anchor['seq']) is int and anchor['seq'] > 0)
    lines = []
    for item in items:
        body = json.loads(item['artifact_content'])
        line = json.dumps([canonical(body['sample']).decode('ascii'), body['signature']])
        require(item == make_item(line, key))
        lines.append(line)
    return verify_observer.verify(lines, key, config, now, anchor)
