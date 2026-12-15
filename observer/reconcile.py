"""Look up one uncertain submission in a local copy of the observer receipt log.

Requires the original reduced snapshot, pinned public key and a previously
retained checkpoint. Never sends a request or opens the signing key.
"""
import argparse
from contextlib import closing
import hashlib
import json
from pathlib import Path
import sqlite3
import sys

from cryptography.exceptions import InvalidSignature

if __name__ == '__main__':
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from checkpoint import encode, validate
from reduce_primary import unique_object
from verify_checkpoint import verify


def reconcile(path, public, anchor, submitted):
    if not isinstance(anchor, dict) or type(anchor.get('seq')) is not int or anchor['seq'] <= 0:
        raise ValueError('independent anchor required')
    # This is a historical lookup. Only signed receipts determine acceptance.
    validate(submitted, submitted['observed'])
    wanted = encode(submitted)
    target = hashlib.sha256(wanted).hexdigest()
    found = None

    def pairs(db):
        nonlocal found
        for pos, row in enumerate(db.execute(
                'SELECT seq,digest,payload,body,signature FROM checkpoints ORDER BY seq'), 1):
            seq, digest, payload, body, signature = row
            snapshot = json.loads(payload, object_pairs_hook=unique_object)
            if (seq != pos or encode(snapshot) != payload or
                    hashlib.sha256(payload).hexdigest() != digest):
                raise ValueError('stored checkpoint mismatch')
            receipt = [body.decode('ascii'), signature.hex()]
            if digest == target:
                if found is not None or payload != wanted:
                    raise ValueError('ambiguous receipt')
                found = dict(seq=seq, receipt=receipt)
            yield snapshot, receipt

    uri = Path(path).resolve().as_uri() + '?mode=ro'
    with closing(sqlite3.connect(uri, uri=True, timeout=5)) as db:
        db.execute('PRAGMA query_only=ON')
        db.execute('PRAGMA trusted_schema=OFF')
        db.execute('BEGIN')
        head = verify(public, pairs(db), anchor)
    return dict(status='recorded' if found else 'unconfirmed', digest=target,
                matched=found, verified_head=head)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ('database', 'public_key', 'anchor', 'submitted'):
        parser.add_argument(arg, type=Path)
    args = parser.parse_args()
    try:
        result = reconcile(args.database, args.public_key.read_text(),
                           json.loads(args.anchor.read_bytes(), object_pairs_hook=unique_object),
                           json.loads(args.submitted.read_bytes(), object_pairs_hook=unique_object))
    except (InvalidSignature, ValueError, OSError, KeyError, TypeError, AttributeError,
            RecursionError, sqlite3.Error):
        parser.exit(2, 'Receipt verification failed. Preserve the evidence and do not replay.\n')
    print(json.dumps(result, sort_keys=True))
    raise SystemExit(0 if result['matched'] else 1)
