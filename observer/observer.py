"""Independent observer. No credentials, redirects, DNS or control operations."""
import hashlib
import http.client
import json
import socket
import ssl
import sqlite3
import sys
import time
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

ROOT = Path('/var/lib/virp-observer')
CONFIG = Path('/etc/virp-observer')
SCHEMA = 'tli.observer.https.v1'


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def measure(target):
    if target.get('enabled', True) is not True:
        return {'state': 'not_configured'}
    ip = target['address']
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # Authenticate pinned DER before sending any HTTP.
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    t = time.monotonic()
    try:
        with socket.create_connection((ip, 443), timeout=4) as tcp:
            with ctx.wrap_socket(tcp, server_hostname=ip) as conn:
                fingerprint = hashlib.sha256(conn.getpeercert(True)).hexdigest()
                if fingerprint != target['sha256']:
                    return {'state': 'certificate_changed'}
                conn.sendall(('HEAD / HTTP/1.1\r\nHost: ' + ip +
                              '\r\nConnection: close\r\n\r\n').encode('ascii'))
                with http.client.HTTPResponse(conn, method='HEAD') as resp:
                    resp.begin()
                    return {'state': 'reachable' if resp.status in (200, 301, 302, 303, 307, 308)
                            else 'unexpected_status', 'status': resp.status,
                            'cert_sha256': fingerprint,
                            'elapsed_ms': round(1000*(time.monotonic()-t))}
    except TimeoutError:
        return {'state': 'timeout'}
    except (OSError, http.client.HTTPException):
        return {'state': 'connection_error'}


def connect():
    c = sqlite3.connect(ROOT/'observations.db')
    c.execute('CREATE TABLE IF NOT EXISTS records(seq INTEGER PRIMARY KEY, body BLOB NOT NULL, sig BLOB NOT NULL)')
    return c


def sample():
    config = json.loads((CONFIG/'targets.json').read_text())
    signer = Ed25519PrivateKey.from_private_bytes((CONFIG/'key').read_bytes())
    pub = signer.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    if pub.hex() != (CONFIG/'public').read_text().strip():
        raise ValueError('key mismatch')
    results = {k: measure(v) for k, v in config['targets'].items()}
    with connect() as c:
        c.execute('BEGIN IMMEDIATE')
        row = c.execute('SELECT seq,body,sig FROM records ORDER BY seq DESC LIMIT 1').fetchone()
        seq, prior = 1, '0'*64
        if row:
            signer.public_key().verify(row[2], row[1])
            if json.loads(row[1])['seq'] != row[0]:
                raise ValueError('sequence mismatch')
            seq, prior = row[0]+1, hashlib.sha256(row[1]+row[2]).hexdigest()
        record = {'schema': SCHEMA, 'observer': config['observer'], 'seq': seq,
                  'previous': prior, 'at': int(time.time()), 'results': results}
        body = canonical(record)
        c.execute('INSERT INTO records VALUES(?,?,?)', (seq, body, signer.sign(body)))
    print('sequence', seq, {k: v['state'] for k, v in results.items()})


if __name__ == '__main__':
    if sys.argv[1:] == ['sample']:
        sample()
    elif sys.argv[1:] == ['export']:
        with sqlite3.connect('file:/var/lib/virp-observer/observations.db?mode=ro', uri=True) as db:
            for body, sig in db.execute('SELECT body,sig FROM records ORDER BY seq'):
                print(json.dumps([body.decode(), sig.hex()]))
    else:
        raise SystemExit(2)
