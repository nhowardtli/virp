"""Verify an exported observer log against a separately held public key and checkpoint."""
import argparse
import hashlib
import json
import time
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


if __name__ == '__main__':
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from reduce_primary import COLLECTION_ISSUES, METRICS, unique_object


def check(condition, message):
    if not condition:
        raise ValueError(message)


def check_results(results, targets):
    check(isinstance(results, dict) and results and results.keys() == targets.keys(),
          'unexpected coverage')
    for label, result in results.items():
        check(isinstance(result, dict), 'invalid result')
        state = result.get('state')
        if state in ('timeout', 'connection_error', 'certificate_changed', 'not_configured'):
            check(set(result) == {'state'}, 'unexpected failure fields')
            continue
        check(state in ('reachable', 'unexpected_status'), 'invalid endpoint state')
        status = result.get('status')
        check(type(status) is int and 100 <= status <= 999, 'invalid HTTP status')
        expected = status in (200, 301, 302, 303, 307, 308)
        check(result.get('cert_sha256') == targets[label]['sha256']
              and expected == (state == 'reachable'), 'pin or response mismatch')
        elapsed = result.get('elapsed_ms', 0)
        check(type(elapsed) is int and elapsed >= 0, 'invalid duration')


def check_fresh(at, now):
    check(-60 <= now-at <= 900, 'stale observation')


def verify(lines, key, config, now, checkpoint=None, *, history=None):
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
        check(record['previous'] == prev and type(record['seq']) is int and record['seq'] == seq, 'chain discontinuity')
        check(type(record['at']) is int and at <= record['at'] <= now+60, 'invalid clock')
        results = record['results']
        check_results(results, config['targets'])
        if history is not None:
            history.record(record)
        at = record['at']
        prev = hashlib.sha256(body+sig).hexdigest()
        if checkpoint and seq == checkpoint['seq']:
            check(prev == checkpoint['hash'], 'checkpoint mismatch')
            matched = True
    check(matched and seq > 0, 'missing checkpoint or empty log')
    check_fresh(at, now)
    return {'seq': seq, 'hash': prev, 'at': at,
            'endpoints': {k: v['state'] for k, v in results.items()}}


def compare(head, primary, now):
    """Pair signed HTTPS states with an unsigned Autopilot summary."""
    check(isinstance(primary, dict) and primary.get('node') == 'virp-lab',
          'unexpected primary')
    check(type(now) is int and -60 <= now-head['at'] <= 900, 'stale observer')
    published = primary.get('published_at')
    read = primary.get('read_at', now)
    if not all(type(t) is int and t > 0 for t in (published, read)) or not published <= read <= now:
        status = 'invalid_time'
    elif now - published > 900:
        status = 'stale'
    else:
        status = 'fresh'

    observed = primary.get('observed')
    reasons = primary.get('collection_issues', {})
    check(isinstance(reasons, dict), 'invalid collection issues')
    values, issues = {}, {}
    for name in (*METRICS, 'alerts'):
        source = primary if name == 'alerts' else observed
        value = source.get(name) if isinstance(source, dict) else None
        if status != 'fresh':
            issues[name] = status
        elif name in METRICS and name in reasons:
            reason = reasons[name]
            issues[name] = (reason if value is None and reason in COLLECTION_ISSUES
                            else 'invalid_collection_issue')
        elif value is None:
            issues[name] = 'missing'
        elif type(value) is not int or value < 0:
            issues[name] = 'invalid_count'
        values[name] = None if name in issues else value

    active, total = values['wazuh_active'], values['wazuh_total']
    # Match Autopilot's handling of resource-filtered Wazuh summaries.
    if total == 0:
        for name in ('wazuh_active', 'wazuh_total'):
            values[name] = None
            issues[name] = 'zero_total_unverified'
    elif active is not None and total is not None and active > total:
        for name in ('wazuh_active', 'wazuh_total'):
            values[name] = None
            issues[name] = 'inconsistent_counts'

    return {'observer': head['endpoints'], 'primary_alerts': values.pop('alerts'),
            'primary_node': primary['node'], 'primary_provenance': 'unsigned_summary',
            'evaluated_at': now, 'published_at': published if type(published) is int else None,
            'read_at': read if 'read_at' in primary and type(read) is int else None,
            'primary_status': status, 'primary_fresh': status == 'fresh',
            'primary_metrics': {k: 'unavailable' if v is None else 'reported'
                                for k, v in values.items()},
            'primary_values': values, 'primary_issues': issues,
            'count_comparison': 'unavailable',
            'count_comparison_reason': 'observer_measures_https_only'}


def compare_export(head, data, now, archive=False):
    primary = json.loads(data, object_pairs_hook=unique_object)
    if archive:
        # The capture time is supplied by the unsigned export, never used to
        # verify the observer chain or establish current freshness.
        check(isinstance(primary, dict) and type(primary.get('read_at')) is int
              and 0 < primary['read_at'] <= now, 'invalid archive capture time')
        now = primary['read_at']
    result = compare(head, primary, now)
    result['primary_sha256'] = hashlib.sha256(data).hexdigest()
    return result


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
    now = int(time.time())
    check_fresh(head['at'], now)
    if opts.primary:
        head['comparison'] = compare_export(head, opts.primary.read_bytes(), now)
    print(json.dumps(head, sort_keys=True))
