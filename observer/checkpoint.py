"""Retain operator-carried VIRP session head commitments without donor keys.

Input consists only of hashed session identifiers, sequences and chain hashes.
The observer signs receipt, not source authenticity. A higher sequence alone
does not prove continuity. Compare retained checkpoints to the primary by
checking the exact previously witnessed sequence, not only the latest head.
"""
import hashlib
import json
import re
import sqlite3
import sys
import time
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

STATE = Path('/var/lib/virp-observer')
ETC = Path('/etc/virp-observer')
HASH = re.compile('[a-f0-9]{64}')


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode()


def validate(data, now):
    if (not isinstance(data, dict) or set(data) != {'heads', 'observed', 'source'} or data['source'] != 'colo211'
            or type(data['observed']) is not int or data['observed'] <= 0
            or type(now) is not int or now <= 0 or not -30 <= now-data['observed'] <= 900
            or not isinstance(data['heads'], dict) or not 0 < len(data['heads']) <= 20000):
        raise ValueError("unexpected or stale snapshot")
    for key, row in data['heads'].items():
        if (not isinstance(key, str) or not HASH.fullmatch(key) or not isinstance(row, list) or len(row) != 2
                or type(row[0]) is not int or not 0 <= row[0] < 2**63
                or not isinstance(row[1], str) or not HASH.fullmatch(row[1])):
            raise ValueError("invalid commitment")


def deltas(previous, current):
    counts = dict(missing=0, regressed=0, changed=0, advanced=0, unchanged=0)
    for name, (seq, digest) in previous.items():
        if name not in current:
            counts['missing'] += 1
            continue
        new_seq, new_digest = current[name]
        if new_seq > seq:
            counts['advanced'] += 1
        elif new_seq < seq:
            counts['regressed'] += 1
        elif digest != new_digest:
            counts['changed'] += 1
        else:
            counts['unchanged'] += 1
    counts['added'] = len(current.keys()-previous.keys())
    return counts


def register(db, data, key, now):
    validate(data, now)
    snapshot = encode(data)
    digest = hashlib.sha256(snapshot).hexdigest()
    db.execute('CREATE TABLE IF NOT EXISTS checkpoints('
               'seq INTEGER PRIMARY KEY, digest TEXT UNIQUE, payload BLOB, body BLOB, signature BLOB)')
    # Take ownership only after BEGIN succeeds. A caller's pre-existing
    # transaction must never be committed or rolled back by this operation.
    db.execute('BEGIN IMMEDIATE')
    with db:
        return _register_locked(db, data, key, now, snapshot, digest)


def _register_locked(db, data, key, now, snapshot, digest):
    prior = db.execute('SELECT * FROM checkpoints ORDER BY seq DESC LIMIT 1').fetchone()
    seq, link, heads = 1, '0'*64, {}
    if prior:
        index, old, payload, body, signature = prior
        key.public_key().verify(signature, body)
        info = json.loads(body)
        last = json.loads(payload)
        if (hashlib.sha256(payload).hexdigest() != info['digest'] or old != info['digest']
                or index != info['seq'] or data['observed'] <= last['observed']):
            raise ValueError('stored state mismatch or replay')
        if any(info['delta'][k] for k in ('missing', 'regressed', 'changed')):
            raise ValueError('previous conflict must be reconciled')
        seq, link = index+1, hashlib.sha256(body+signature).hexdigest()
        heads = last['heads']
    result = dict(schema='tli.virp.checkpoint.v1', source=data['source'], at=now,
                  observed=data['observed'], digest=digest, previous=link,
                  seq=seq, count=len(data['heads']), delta=deltas(heads, data['heads']))
    body = encode(result)
    signature = key.sign(body)
    db.execute('INSERT INTO checkpoints VALUES(?,?,?,?,?)',
               (seq, digest, snapshot, body, signature))
    return [body.decode(), signature.hex()]


if __name__ == '__main__':
    key = Ed25519PrivateKey.from_private_bytes((ETC/'key').read_bytes())
    raw = sys.stdin.buffer.read(4000001)
    if len(raw) > 4000000:
        raise ValueError('checkpoint input too large')
    data = json.loads(raw)
    with sqlite3.connect(STATE/'checkpoints.db') as db:
        receipt = register(db, data, key, int(time.time()))
    print(json.dumps(receipt))
