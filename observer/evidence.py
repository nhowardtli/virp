"""Offline evidence_item codec. No credentials, socket or live submission path.

A retained operator checkpoint and the observer public key are external
trust inputs. Only a complete sample stream can be accepted. This schema
is separate from a control assessment and never implies a compliance pass.
"""
import hashlib
import json
from pathlib import Path
import sys

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))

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


def convert(mode, lines, key, config, anchor, now, archive=False, primary=None):
    """Validate the complete input before returning any output."""
    wall_time = now
    require(primary is None or mode == "verify")
    if archive:
        # Archive verification is bound to the exact, separately retained head.
        now = anchor['at']
        require(type(now) is int)
    if mode == 'pack':
        items = package(lines, key, config, now, anchor)
    else:
        require(mode == 'verify')
        items = [json.loads(line) for line in lines]
    head = verify_items(items, key, config, now, anchor)
    if archive:
        require(head['seq'] == anchor['seq'] and head['at'] == anchor['at'])
    if mode == 'pack':
        return items
    if primary is not None:
        head['comparison'] = verify_observer.compare_export(head, primary, wall_time, archive)
        head['observer_key_id'] = hashlib.sha256(bytes.fromhex(key)).hexdigest()
    return [dict(head, validation='archive' if archive else 'current')]


if __name__ == '__main__':
    import argparse
    import time
    from cryptography.exceptions import InvalidSignature

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=('pack', 'verify'))
    for name in ('source', 'public_key', 'config', 'checkpoint'):
        parser.add_argument(name, type=Path)
    parser.add_argument('--archive', action='store_true',
                        help='require exact historical head instead of current freshness')
    parser.add_argument('--primary', type=Path, help='unsigned Autopilot summary for verify')
    args = parser.parse_args()
    if args.primary and args.mode != 'verify':
        parser.error('--primary requires verify')
    try:
        with args.source.open() as stream:
            output = convert(args.mode, stream, args.public_key.read_text().strip(),
                             json.loads(args.config.read_text()),
                             json.loads(args.checkpoint.read_text()),
                             int(time.time()), args.archive,
                             args.primary.read_bytes() if args.primary else None)
    except (InvalidSignature, ValueError, KeyError, TypeError, AttributeError, OSError) as exc:
        parser.exit(1, f'Observer evidence rejected ({type(exc).__name__}): {exc}\n')
    for row in output:
        print(canonical(row).decode('ascii'))
