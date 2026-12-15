"""Validate operator-carried snapshots and the independent VM's receipt chain."""
import hashlib
import json
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from checkpoint import encode, deltas, validate


def verify(key, records, anchor=None):
    public = Ed25519PublicKey.from_public_bytes(bytes.fromhex(key.strip()))
    previous, heads, prior_time = '0'*64, {}, 0
    matched = anchor is None
    last = None
    for seq, (snapshot, receipt) in enumerate(records, 1):
        raw, signature = receipt
        sig = bytes.fromhex(signature)
        public.verify(sig, raw.encode())
        body = json.loads(raw)
        validate(snapshot, body['at'])
        delta = deltas(heads, snapshot['heads'])
        expected = dict(schema='tli.virp.checkpoint.v1', source='colo211',
                        at=body['at'], observed=snapshot['observed'],
                        digest=hashlib.sha256(encode(snapshot)).hexdigest(),
                        previous=previous, seq=seq, count=len(snapshot['heads']), delta=delta)
        if encode(expected) != raw.encode() or snapshot['observed'] <= prior_time:
            raise ValueError('snapshot binding or order mismatch')
        if any(delta[k] for k in ('changed','missing','regressed')):
            raise ValueError('signed receipt reports a continuity conflict')
        prior_time = snapshot['observed']
        previous = hashlib.sha256(raw.encode()+sig).hexdigest()
        if anchor and anchor['seq'] == seq:
            if previous != anchor['hash']:
                raise ValueError('retained checkpoint differs')
            matched = True
        heads = snapshot['heads']
        last = {'seq': seq, 'hash': previous, 'count': len(heads),
                'observed': prior_time, 'delta': delta}
    if last is None or not matched:
        raise ValueError('empty or truncated receipt chain')
    return last


if __name__ == '__main__':
    import argparse
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('key', type=Path)
    p.add_argument('stems', nargs='+', help='ordered file prefixes with .json and .receipt')
    p.add_argument('--anchor', type=Path)
    opts = p.parse_args()
    pairs = ((json.loads(Path(name+'.json').read_text()),
              json.loads(Path(name+'.receipt').read_text())) for name in opts.stems)
    anchor = json.loads(opts.anchor.read_text()) if opts.anchor else None
    print(json.dumps(verify(opts.key.read_text(), pairs, anchor), sort_keys=True))
