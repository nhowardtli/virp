"""Compare signed observer checkpoints against a local, read-only VIRP chain copy.

Checks entry hashes and links, never HMACs, command execution or artifact bodies.
Prints aggregate findings only. No checkpoint submission or key material needed.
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
    here = Path(__file__).resolve().parent
    sys.path[:0] = [str(here), str(here.parent/'report')]

import verify
import verify_checkpoint
from checkpoint import HASH
from reduce_primary import unique_object


class ContinuityError(ValueError):
    pass


def require(ok, message):
    if not ok:
        raise ContinuityError(message)


def inspect_chain(db, checkpoints):
    """Use only inside one read transaction, after authenticating checkpoints."""
    heads = {}
    for name, seq, digest in db.execute(
            'SELECT session_id,last_sequence,last_entry_hash FROM chain_heads'):
        require(isinstance(name, str) and name and name not in heads and
                type(seq) is int and seq >= 0 and isinstance(digest, str) and HASH.fullmatch(digest),
                'invalid or duplicate session head')
        heads[name] = (seq, digest)
    require(heads, 'empty primary')
    remaining = set(checkpoints)
    rows = advanced = added = 0
    columns = [k for k in verify.ENTRY_COLUMNS if k != 'chain_hmac']
    query = 'SELECT ' + ','.join(columns) + ' FROM chain_entries ORDER BY session_id, sequence'
    current = None
    for entry in db.execute(query):
        name = entry['session_id']
        if name != current:
            if current is not None:
                require((seq-1, previous) == expected, 'session tail differs from head')
            require(name in heads, 'unheaded session')
            current = name
            expected = heads.pop(name)
            tag = hashlib.sha256(name.encode()).hexdigest()
            targets = checkpoints.get(tag, {})
            if targets:
                remaining.remove(tag)
                latest = max(targets)
                require(expected[0] >= latest, 'session regressed')
                advanced += int(expected[0] > latest)
            else:
                added += 1
            seq, previous = 0, verify.genesis_hash(name)
        require(current is not None and type(entry['sequence']) is int and
                entry['sequence'] == seq and entry['previous_entry_hash'] == previous,
                'sequence or link mismatch')
        digest = hashlib.sha256(verify.canonical_json(entry).encode()).hexdigest()
        require(digest == entry['chain_entry_hash'], 'entry hash mismatch')
        if seq in targets:
            require(targets[seq] == digest, 'historical checkpoint mismatch')
        seq += 1
        rows += 1
        previous = digest
    require(current is not None and (seq-1, previous) == expected, 'missing or inconsistent tail')
    require(not heads and not remaining, 'missing entries or retained sessions')
    return dict(entries=rows, retained_sessions=len(checkpoints), added=added, advanced=advanced,
                unchanged=len(checkpoints)-advanced, historical_rows=sum(map(len, checkpoints.values())),
                entry_hashes='consistent', primary_hmac='unchecked', artifact_bodies='unchecked')


def check(path, key, records, anchor):
    require(isinstance(anchor, dict) and type(anchor.get('seq')) is int and anchor['seq'] > 0,
            'external checkpoint required')
    checkpoints = {}

    def history():
        for snapshot, receipt in records:
            yield snapshot, receipt
            for tag, (seq, digest) in snapshot['heads'].items():
                checkpoints.setdefault(tag, {})[seq] = digest

    receipt = verify_checkpoint.verify(key, history(), anchor)
    require(receipt['seq'] == anchor['seq'], 'latest retained receipt required')
    uri = Path(path).resolve().as_uri() + '?mode=ro'
    with closing(sqlite3.connect(uri, uri=True, timeout=5)) as db:
        db.row_factory = sqlite3.Row
        db.execute('PRAGMA query_only=ON')
        db.execute('PRAGMA trusted_schema=OFF')
        db.execute('BEGIN')
        result = inspect_chain(db, checkpoints)
    return dict(result, observer_receipts=receipt['seq'], observed=receipt['observed'])


def load(path):
    return json.loads(path.read_bytes(), object_pairs_hook=unique_object)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ('database', 'public_key', 'anchor'):
        parser.add_argument(arg, type=Path)
    parser.add_argument('stems', nargs='+', help='ordered prefixes of .json and .receipt pairs')
    args = parser.parse_args()
    try:
        pairs = ((load(Path(s+'.json')), load(Path(s+'.receipt'))) for s in args.stems)
        result = check(args.database, args.public_key.read_text(), pairs, load(args.anchor))
    except (InvalidSignature, ValueError, TypeError, KeyError, AttributeError, OSError,
            RecursionError, sqlite3.Error) as exc:
        message = str(exc) if isinstance(exc, ContinuityError) else type(exc).__name__
        parser.exit(1, f'Continuity check failed ({message}).\n')
    print(json.dumps(result, sort_keys=True))
