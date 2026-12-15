"""Plain text from an in-process verification result. No independent trust in saved JSON."""
from collections import Counter
from datetime import datetime, timezone
import json


class History:
    """Count signed records. Do not interpolate downtime between observation times."""
    def __init__(self):
        self.first = None
        self.last = None
        self.longest = 0
        self.gaps = 0
        self.states = {}

    def record(self, sample):
        at = sample['at']
        if self.last is None:
            self.first = at
        else:
            interval = at - self.last
            self.longest = max(self.longest, interval)
            self.gaps += int(interval > 900)
        self.last = at
        for label, result in sample['results'].items():
            self.states.setdefault(label, Counter())[result['state']] += 1


def stamp(seconds):
    try:
        return datetime.fromtimestamp(seconds, timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')
    except (OverflowError, OSError) as exc:
        raise ValueError('timestamp out of range') from exc


def render(head, history):
    """Call only after the complete input and checkpoint have passed."""
    archive = head['validation'] == 'archive'
    lines = [
        'VIRP observer   |   ' + ('ARCHIVE   |   historical results only' if archive else 'CURRENT'),
        f"Verified {head['seq']} signed HTTPS samples through {stamp(head['at'])}",
    ]
    if head['seq'] > 1:
        lines.append(f"First sample {stamp(history.first)}   |   Longest interval {history.longest}s"
                     f"   |   Gaps over 15 minutes {history.gaps}")
    for label, state in sorted(head['endpoints'].items()):
        counts = history.states[label]
        detail = ', '.join(f"{name.replace('_', ' ')}={count}"
                           for name, count in sorted(counts.items()))
        lines.append(f"  {json.dumps(label)}   {state.replace('_', ' ')} at last sample   |   {detail}")

    if 'comparison' in head:
        c = head['comparison']
        timing = c['primary_status'].replace('_', ' ')
        lines.extend(['', f"Unsigned Autopilot summary from virp-lab   |   {timing} at {stamp(c['evaluated_at'])}"])
        if c['primary_fresh']:
            age = c['evaluated_at'] - c['published_at']
            lines.append(f"Published {age}s before evaluation")
        for key, name in (('alerts', 'Alerts'), ('wazuh_active', 'Wazuh active agents'),
                          ('wazuh_total', 'Wazuh total agents'), ('librenms_devices', 'LibreNMS devices')):
            value = c['primary_alerts'] if key == 'alerts' else c['primary_values'][key]
            if value is None:
                reason = c['primary_issues'][key].replace('_', ' ')
                value = f"unavailable ({reason})"
            lines.append(f"  {name}   {value}")
        lines.append('Independent count comparison unavailable. The observer measures HTTPS reachability only.')
    else:
        lines.append('No primary summary supplied. HTTPS reachability alone cannot verify counts.')
    return '\n'.join(lines) + '\n'
