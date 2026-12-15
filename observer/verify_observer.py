"""Verify an exported observer log against a separately held public key and checkpoint."""
import argparse
import hashlib
import json
import time
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def check(condition, message):
    if not condition:
        raise ValueError(message)


def verify(lines, key, config, now, checkpoint=None):
    verifier = Ed25519PublicKey.from_public_bytes(bytes.fromhex(key.strip()))
    prev = '0'*64
    seq = 0
    at = 0
    matched = checkpoint is None
    for line in lines:
        raw, signature = json.loads(line)
        body, sig = raw.encode(), bytes.fromhex(signature)
        verifier.verify(sig, body)
        record = json.loads(raw)
        seq += 1
        check(record['schema'] == 'tli.observer.https.v1' and
              record['observer'] == config['observer'], 'wrong source')
        check(record['previous'] == prev and record['seq'] == seq, 'chain discontinuity')
        check(type(record['at']) is int and at <= record['at'] <= now+60, 'invalid clock')
        at = record['at']
        prev = hashlib.sha256(body+sig).hexdigest()
        if checkpoint and seq == checkpoint['seq']:
            check(prev == checkpoint['hash'], 'checkpoint mismatch')
            matched = True
    check(matched and seq > 0, 'missing checkpoint or empty log')
    check(now-at <= 900, 'stale observation')
    results = record['results']
    check(results.keys() == config['targets'].keys(), 'unexpected coverage')
    for label, result in results.items():
        if result['state'] == 'reachable':
            check(result['cert_sha256'] == config['targets'][label]['sha256']
                  and result['status'] in (200, 301, 302, 303, 307, 308), 'pin or response mismatch')
    return {'seq': seq, 'hash': prev, 'at': at,
            'endpoints': {k: v['state'] for k, v in results.items()}}


def compare(head, primary, now):
    # The original published summary is operator-supplied, not a signed attestation.
    check(primary['node'] == 'virp-lab', 'unexpected primary')
    age = now-primary['published_at']
    check(-60 <= now-head['at'] <= 900, 'stale observer')
    return {'observer': head['endpoints'], 'primary_alerts': primary['alerts'],
            'primary_fresh': 0 <= age <= 900,
            'primary_metrics': {name: ('unavailable' if not 0 <= age <= 900 or
                                type(primary['observed'].get(name)) is not int
                                else 'reported') for name in
                                ('wazuh_active', 'wazuh_total', 'librenms_devices')},
            'count_comparison': 'unavailable'}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('log', 'public_key', 'config'):
        parser.add_argument(name, type=Path)
    parser.add_argument('--checkpoint', type=Path)
    parser.add_argument('--primary', type=Path)
    opts = parser.parse_args()
    now = int(time.time())
    anchor = json.loads(opts.checkpoint.read_text()) if opts.checkpoint else None
    with opts.log.open() as stream:
        head = verify(stream, opts.public_key.read_text(),
                      json.loads(opts.config.read_text()), now, anchor)
    if opts.primary:
        head['comparison'] = compare(head, json.loads(opts.primary.read_text()), now)
    print(json.dumps(head, sort_keys=True))
