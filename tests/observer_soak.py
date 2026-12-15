"""Finite, offline, real-clock integration run. Uses no daemon or site keys."""
import argparse
import contextlib
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from test_observer_evidence import (Ed25519PrivateKey, Encoding, PublicFormat,
                                    canonical, publisher, round_trip)

CLI = HERE.parent / 'observer' / 'evidence.py'
AP = publisher.ap


def insist(condition, message):
    if not condition:
        raise RuntimeError(message)


def publish(path, scenario):
    def read(device, command):
        if scenario == 'refused':
            return b'', {'error_code': -50}
        if scenario == 'transport' and device == 'w':
            raise TimeoutError('simulated')
        payload = (publisher.wazuh_summary_payload(0 if scenario == 'zero' else 5, 6)
                   if device == 'w' else publisher.librenms_payload('devices', 6))
        return b'fixture', dict(obs_type=AP.OBS_DEVICE_OUTPUT, tier=1, seq=1,
                                tier_name='GREEN', payload=payload)

    probes = [('w', 'read', 'wazuh_summary'), ('l', 'read', 'librenms_devices')]
    with patch.object(AP, 'BATTERY', probes), patch.object(AP, 'NODE', {'node':'virp-lab','baselines':{}}), \
         patch.object(AP, 'PUBLISHED_FILE', str(path)), patch.object(AP, 'execute', side_effect=read) as send, \
         patch.object(AP, 'verify_observation', return_value=True), patch.object(AP, 'emit_alert'), \
         patch.object(AP, 'chain_append', return_value=None if scenario == 'uncertain' else 'fixture'), \
         patch.object(AP, 'chain_head', return_value=None), contextlib.redirect_stdout(io.StringIO()):
        AP.run_cycle()
        insist(send.call_count == 2, 'probe count')


def run(root, minutes):
    signer = Ed25519PrivateKey.generate()
    key = signer.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    config = {'observer':'fixture', 'targets':{k:{'sha256':'a'*64} for k in ('wazuh','librenms')}}
    (root/'pub').write_text(key)
    (root/'config').write_bytes(canonical(config))
    primary = root/'primary'
    log = root/'log'
    anchor = root/'anchor'
    items = root/'items'
    prev, seq = '0'*64, 0
    start = time.monotonic()

    def invoke(mode, path, *flags):
        return subprocess.run([sys.executable, '-IB', str(CLI), mode, str(path),
                               str(root/'pub'), str(root/'config'), str(anchor), *flags],
                              capture_output=True, timeout=20)

    for minute in range(minutes+1):
        time.sleep(max(0, start+minute*60-time.monotonic()))
        phase = minute % 65
        if minute % 5 == 0 and phase not in (10, 15, 20, 25):
            scenario = {0:'healthy', 5:'zero', 30:'refused', 35:'transport',
                        40:'uncertain'}.get(phase, 'healthy')
            publish(primary, scenario)
            reduced = subprocess.run([sys.executable, '-IB', str(CLI.with_name('reduce_primary.py')),
                                      str(primary)], capture_output=True, check=True, timeout=20)
            (root/'reduced').write_bytes(reduced.stdout)
        if minute % 5 == 0 and phase not in (45, 50, 55, 60):
            seq += 1
            state = {'state':'reachable','cert_sha256':'a'*64,'status':302,'elapsed_ms':2}
            results = {'librenms':state, 'wazuh':{'state':'timeout'} if phase == 35 else state}
            at = int(time.time())
            body = canonical(dict(schema='tli.observer.https.v1', seq=seq, previous=prev,
                                  observer='fixture', at=at, results=results))
            sig = signer.sign(body)
            prev = hashlib.sha256(body+sig).hexdigest()
            with log.open('ab') as stream:
                stream.write(canonical([body.decode(),sig.hex()])+b'\n')
            if seq == 1:
                anchor.write_bytes(canonical(dict(seq=seq,hash=prev,at=at)))
        before = int(time.time())
        pack = invoke('pack', log)
        if pack.returncode:
            insist(b'stale observation' in pack.stderr and int(time.time())-at > 900,
                   repr(pack.stderr))
            insist(not pack.stdout, 'partial stale export')
            packed = invoke('pack', log, '--archive')
            insist(packed.returncode == 0, repr(packed.stderr))
            insist(packed.stdout == items.read_bytes(), 'archive replay changed')
            stale = invoke('verify', items, '--primary', str(primary))
            insist(stale.returncode and b'stale observation' in stale.stderr, 'stale accepted')
            print(minute, seq, 'observer expired, archive intact', flush=True)
            continue
        insist(before-at <= 900, 'accepted expired observer')
        items.write_bytes(pack.stdout)
        checked = invoke('verify', items, '--primary', str(primary))
        if checked.returncode and before-at == 900 and b'stale observation' in checked.stderr:
            print(minute, seq, 'observer expired between commands', flush=True)
            continue
        insist(checked.returncode == 0, repr(checked.stderr))
        head = json.loads(checked.stdout)
        insist((head['seq'],head['hash'],head['at']) == (seq,prev,at), 'unexpected head')
        c = head['comparison']
        insist(c['count_comparison'] == 'unavailable', 'invented comparison')
        summary = json.loads(primary.read_bytes())
        fresh = c['evaluated_at'] - summary['published_at'] <= 900
        insist(c['primary_fresh'] == fresh, 'primary expiry')
        expected = {'healthy':(5,6,6), 'zero':(0,6,6), 'refused':(None,None,None),
                    'transport':(None,None,6), 'uncertain':(None,None,None)}[scenario]
        values = tuple(c['primary_values'][k] for k in ('wazuh_active','wazuh_total','librenms_devices'))
        insist(values == (expected if fresh else (None,None,None)), 'counter mismatch')
        reasons = {'refused':'reported_policy_refusal','transport':'transport_error',
                   'uncertain':'append_unconfirmed'}
        if fresh and scenario in reasons:
            insist(set(c['primary_issues'].values()) == {reasons[scenario]}, 'wrong reason')
        if minute % 5 == 0:
            text = invoke('verify', items, '--primary', str(root/'reduced'), '--text')
            if text.returncode and before-at == 900 and b'stale observation' in text.stderr:
                print(minute, seq, 'observer expired before text report', flush=True)
                continue
            insist(text.returncode == 0 and b'Unsigned Autopilot' in text.stdout,
                   repr(text.stderr))
            if scenario in reasons and fresh:
                insist(reasons[scenario].replace('_', ' ').encode() in text.stdout, 'lost reason')
            saved = round_trip([json.loads(line) for line in pack.stdout.splitlines()], key,
                               config, before, json.loads(anchor.read_bytes()))
            insist(saved['hash'] == prev, 'chain mismatch')
        anchor.write_bytes(canonical(dict(seq=seq,hash=prev,at=at)))
        print(minute, seq, scenario, c['primary_status'], head['endpoints']['wazuh'], flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--minutes', type=int, choices=range(0, 181), metavar='0..180', default=0)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        run(Path(directory), args.minutes)
