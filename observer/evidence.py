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
import status_report
from observer import canonical
from reduce_primary import unique_object

FORMAT = 'tli.observer.evidence.v1'


def require(ok):
    if not ok:
        raise ValueError("observer evidence inconsistent")


def make_item(line, public_key):
    pair = json.loads(line)
    require(isinstance(pair, list) and len(pair) == 2)
    raw, sig = pair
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


def _signed_lines(items, key):
    for item in items:
        body = json.loads(item['artifact_content'])
        line = json.dumps([canonical(body['sample']).decode('ascii'), body['signature']])
        require(item == make_item(line, key))
        yield line


def verify_items(items, key, config, now, anchor, *, history=None):
    require(anchor and type(anchor['seq']) is int and anchor['seq'] > 0)
    return verify_observer.verify(_signed_lines(items, key), key, config, now, anchor, history=history)


def _stage(lines, key, emit):
    # The destination must be private until the entire stream passes.
    for line in lines:
        item = make_item(line, key)
        emit(item)
        yield item


def _process(mode, lines, key, config, anchor, now, archive, primary, emit, history=None, clock=None):
    wall_time = now
    require(primary is None or mode == "verify")
    if archive:
        now = anchor['at']
        require(type(now) is int)
    if mode == 'pack':
        items = _stage(lines, key, emit)
    else:
        require(mode == 'verify')
        items = (json.loads(line, object_pairs_hook=unique_object) for line in lines)
    head = verify_items(items, key, config, now, anchor, history=history)
    if archive:
        require(head['seq'] == anchor['seq'] and head['at'] == anchor['at'])
    elif clock is not None:
        wall_time = int(clock())
        verify_observer.check_fresh(head['at'], wall_time)
    if mode == 'pack':
        return
    if primary is not None:
        head['comparison'] = verify_observer.compare_export(head, primary, wall_time, archive)
        head['observer_key_id'] = hashlib.sha256(bytes.fromhex(key)).hexdigest()
    emit(dict(head, validation='archive' if archive else 'current'))


def convert(mode, lines, key, config, anchor, now, archive=False, primary=None):
    """In-memory helper for small exports."""
    output = []
    _process(mode, lines, key, config, anchor, now, archive, primary, output.append)
    return output


def write_export(destination, mode, lines, key, config, anchor, now, archive=False, primary=None,
                 *, text=False, clock=None):
    """Verify a stream once, releasing no bytes before the final checkpoint check."""
    import shutil
    import tempfile
    require(not text or mode == 'verify')
    history = status_report.History() if text else None
    with tempfile.SpooledTemporaryFile(max_size=1024*1024) as staged:
        def emit(row):
            if text:
                staged.write(status_report.render(row, history).encode())
            else:
                staged.write(canonical(row) + b'\n')
        _process(mode, lines, key, config, anchor, now, archive, primary, emit, history, clock)
        staged.seek(0)
        shutil.copyfileobj(staged, destination)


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
    parser.add_argument('--text', action='store_true', help='show signed sample history in verify mode')
    args = parser.parse_args()
    if args.text and args.mode != 'verify':
        parser.error('--text requires verify')
    if args.primary and args.mode != 'verify':
        parser.error('--primary requires verify')
    try:
        with args.source.open() as stream:
            write_export(sys.stdout.buffer, args.mode, stream, args.public_key.read_text().strip(),
                         json.loads(args.config.read_text(), object_pairs_hook=unique_object),
                         json.loads(args.checkpoint.read_text(), object_pairs_hook=unique_object),
                         int(time.time()), args.archive,
                         args.primary.read_bytes() if args.primary else None, text=args.text,
                         clock=time.time)
    except (InvalidSignature, ValueError, KeyError, TypeError, AttributeError,
            RecursionError, OSError) as exc:
        parser.exit(1, f'Observer evidence rejected ({type(exc).__name__}): {exc}\n')
