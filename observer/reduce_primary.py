"""Project a local Autopilot publication onto an unsigned monitoring export."""
import argparse
import json
from pathlib import Path
import time

METRICS = ('wazuh_active', 'wazuh_total', 'librenms_devices')
COLLECTION_ISSUES = (
    'reported_policy_refusal', 'gate_error', 'malformed_response', 'transport_error',
    'append_unconfirmed', 'non_green_output', 'unverified', 'not_collected',
    'ambiguous_source', 'http_denied', 'http_error', 'invalid_result', 'unavailable',
)


def unique_object(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError('duplicate JSON key')
    return obj


def reduce_summary(data, now):
    summary = json.loads(data, object_pairs_hook=unique_object)
    if not isinstance(summary, dict) or summary.get('node') != 'virp-lab':
        raise ValueError('unexpected primary')
    published = summary.get('published_at')
    read = summary.get('read_at', now)
    if not (type(published) is int and type(read) is int and 0 < published <= read <= now):
        raise ValueError('inconsistent primary timestamps')
    observed = summary.get('observed')
    issues = summary.get('collection_issues', {})
    if not isinstance(observed, dict) or not isinstance(issues, dict):
        raise ValueError('malformed primary data')
    counters = {name: observed.get(name) for name in METRICS}
    alerts = summary.get('alerts')
    for value in (*counters.values(), alerts):
        if value is not None and (type(value) is not int or value < 0):
            raise ValueError('invalid primary count')
    selected = {k: issues[k] for k in METRICS if k in issues}
    if any(code not in COLLECTION_ISSUES or counters[k] is not None
           for k, code in selected.items()):
        raise ValueError('invalid collection issue')
    return dict(node='virp-lab', published_at=published, read_at=read, alerts=alerts,
                observed=counters, collection_issues=selected)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('publication', type=Path)
    args = parser.parse_args()
    try:
        result = reduce_summary(args.publication.read_bytes(), int(time.time()))
    except (ValueError, OSError, RecursionError):
        parser.exit(1, 'Primary publication could not be reduced.\n')
    print(json.dumps(result, sort_keys=True))
