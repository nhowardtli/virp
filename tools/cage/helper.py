"""Public-key-only execute-v3 consumer. No device, HMAC or signing secrets.

EVIDENCE CONTRACT (owner-policy profile). This helper does not write to the
chain. Under an owner policy an agent identity may not chain_append, and a
consumer that mints its own "observation" entries would be writing its own
evidence. Instead every execute asks the daemon for an execution receipt
("evidence_receipt": true): the daemon binds the exact frame it returns in
a daemon-reserved `gate_frame` record and says so in a second, public-key
signed frame. The helper keeps the frame bytes and verifies, with the
public key alone, that the receipt is bound to the same session, device and
command and commits to exactly the bytes received. Requires a daemon that
implements the receipt; an older daemon returns one frame and the attempt
is left unresolved for reconciliation rather than reported as complete.
"""
import base64
import hashlib
import json
import os
import re
import socket
import struct
import time
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def _verified_v3(raw, *, public_key, session_id, node_id, device_id, command,
                 after_sequence, now_ns=None):
    """Authenticate one v3 frame and its bindings. Returns (tier, seq, sid,
    payload). Says nothing about what the payload means."""
    if len(raw) > 65536:
        raise ValueError('oversized_v3_frame')
    if len(raw) < 196:
        raise ValueError('short_v3_frame')
    v, channel, tier, reserved, node, timestamp, seq, sid, device, digest, size = struct.unpack('!BBBBQQQ16sQ32sI', raw[:88])
    if (v, channel, reserved) != (3, 1, 0) or tier not in (0, 1, 2, 3, 4):
        raise ValueError('invalid_v3_header')
    if len(raw) != 184 + size:
        raise ValueError('invalid_v3_length')
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(raw[-64:], raw[:-64])
    except (InvalidSignature, ValueError) as e:
        raise ValueError('invalid_public_signature') from e
    if (sid, node, device) != (session_id, node_id, device_id):
        raise ValueError('binding_mismatch')
    if digest != hashlib.sha256(command.encode('utf-8')).digest():
        raise ValueError('command_mismatch')
    if seq <= after_sequence:
        raise ValueError('sequence_reused')
    now_ns = time.time_ns() if now_ns is None else now_ns
    if abs(now_ns - timestamp) > 120_000_000_000:
        raise ValueError('stale_observation')
    return tier, seq, sid, raw[88:88+size]


UNCLASSIFIED_REFUSALS = ('ERROR: multi-command / illegal separator rejected ',
                         'ERROR: owner policy refused ')


def decode(raw, *, public_key, session_id, node_id, device_id, command,
           after_sequence, now_ns=None):
    tier, seq, sid, payload = _verified_v3(
        raw, public_key=public_key, session_id=session_id, node_id=node_id,
        device_id=device_id, command=command, after_sequence=after_sequence,
        now_ns=now_ns)
    if len(payload) < 12 or payload[:8] != b'VIRP-XO1':
        raise ValueError('untyped_execute')
    subtype, scope, length = struct.unpack('!BBH', payload[8:12])
    if subtype not in (7, 15) or scope != 1 or length != len(payload)-12:
        raise ValueError('invalid_execute_type_or_length')
    try:
        output = payload[12:].decode('utf-8', errors='strict')
    except UnicodeDecodeError as e:
        raise ValueError('invalid_output_encoding') from e
    # Tier 0 (UNCLASSIFIED) is legitimate only on a refusal that happened
    # BEFORE any classifier ran: a separator rejection, or the owner
    # policy turning the request away (security review M9 / issue #32 —
    # that refusal is now a signed ERROR observation, not a bare code).
    if tier == 0 and (subtype != 15 or not output.startswith(UNCLASSIFIED_REFUSALS)):
        raise ValueError('unsupported_unclassified_observation')
    return dict(version=3, subtype=subtype, output=output, sequence=seq,
                session_id=sid.hex(), public_signature_verified=True,
                frame_sha256=hashlib.sha256(raw).hexdigest())


def durable_write(path, data):
    with open(path, 'xb') as f:
        os.chmod(path, 0o600)
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    fd = os.open(str(path.parent), os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


_HEX64 = re.compile('[0-9a-f]{64}')


def decode_receipt(raw, *, public_key, session_id, node_id, device_id, command,
                   after_sequence, now_ns=None):
    """Authenticate an execution receipt (v3 frame, payload tag VIRP-XR1).

    The receipt is bound, by the same signature scheme and header as the
    observation, to the same session, node, device and command, and must
    follow the observation in the session's sequence.
    """
    _tier, seq, _sid, payload = _verified_v3(
        raw, public_key=public_key, session_id=session_id, node_id=node_id,
        device_id=device_id, command=command, after_sequence=after_sequence,
        now_ns=now_ns)
    if len(payload) < 9 or payload[:8] != b'VIRP-XR1':
        raise ValueError('not_an_execution_receipt')
    try:
        doc = json.loads(payload[8:].decode('utf-8', errors='strict'))
    except (UnicodeDecodeError, ValueError) as e:
        raise ValueError('invalid_receipt_encoding') from e
    if (not isinstance(doc, dict) or type(doc.get('recorded')) is not bool
            or not isinstance(doc.get('observation'), dict)):
        raise ValueError('invalid_receipt_shape')
    doc['receipt_sequence'] = seq
    return doc


def _entry(d, artifact_type):
    """A well-formed chain entry reference of the expected daemon type."""
    if (d.get('artifact_type') != artifact_type
            or not isinstance(d.get('session_id'), str)
            or not d['session_id'].startswith('gate-enforce:')
            or type(d.get('sequence')) is not int or d['sequence'] < 0
            or not _HEX64.fullmatch(str(d.get('artifact_hash', '')))
            or not _HEX64.fullmatch(str(d.get('chain_entry_hash', '')))):
        raise ValueError('invalid_receipt_entry')
    return {k: d[k] for k in ('session_id', 'sequence', 'artifact_type',
                              'artifact_hash', 'chain_entry_hash')}


def bind_receipt(raw, receipt):
    """Check an authenticated receipt commits to EXACTLY these frame bytes.

    Returns the daemon's gate_frame entry reference (and, when the request
    recorded an execution, its gate_execution reference). Raises if the
    daemon did not bind the frame, bound a different one, or the receipt
    is malformed: none of those is a completed, evidenced exchange.
    """
    obs = receipt['observation']
    if obs.get('bound') is not True:
        raise ValueError('observation_not_bound_by_daemon')
    if (obs.get('frame_sha256') != hashlib.sha256(raw).hexdigest()
            or obs.get('frame_len') != len(raw)):
        raise ValueError('receipt_binds_different_frame')
    entry = _entry(obs, 'gate_frame')
    entry['frame_sha256'] = obs['frame_sha256']
    execution = _entry(receipt, 'gate_execution') if receipt['recorded'] else None
    return entry, execution


class Socket:
    """Trusted local socket only; management replies are not execute evidence."""
    def __init__(self, path):
        self.path = path

    def frames(self, request, count):
        """One request, exactly `count` framed replies on one connection.

        A 4-byte FIRST frame is a daemon error and raises. A 4-byte later
        frame is returned as-is for the caller to interpret: the first
        frame may already be a signed observation of an operation that
        ran, and must not be discarded because a later frame failed.
        """
        with socket.socket(socket.AF_UNIX) as s:
            s.settimeout(45)
            s.connect(self.path)
            b = b'\x02' + json.dumps(request).encode()
            s.sendall(struct.pack('!I', len(b)) + b)
            def read(n):
                chunks = b''
                while len(chunks) < n:
                    part = s.recv(n-len(chunks))
                    if not part:
                        raise ValueError('short_socket_reply')
                    chunks += part
                return chunks
            out = []
            for i in range(count):
                size = struct.unpack('!I', read(4))[0]
                if not 0 < size <= 65536:
                    raise ValueError('socket_reply_limit')
                raw = read(size)
                if i == 0 and len(raw) == 4:
                    raise ValueError('daemon_error:' + str(struct.unpack('!i', raw)[0]))
                out.append(raw)
            return out

    def raw(self, request):
        return self.frames(request, 1)[0]

    def management(self, request):
        raw = self.raw(request)
        if raw.startswith(b'{'):
            return json.loads(raw)
        if len(raw) >= 60 and raw[0] == 1 and struct.unpack_from('!H', raw, 2)[0] == len(raw):
            result = json.loads(raw[60:])
            if raw[56] == 15:
                raise ValueError('management_rejected')
            return result
        raise ValueError('invalid_management_reply')


def bind(transport, client_id):
    nonce = os.urandom(8).hex()
    hello = transport.management(dict(action='session_hello', client_id=client_id,
                                      client_nonce=nonce, versions='2,1', algorithms='1'))
    if hello.get('client_nonce') != nonce:
        raise ValueError('hello_nonce_mismatch')
    sid = bytes.fromhex(hello['session_id'])
    if len(sid) != 16:
        raise ValueError('invalid_session_id')
    ack = transport.management(dict(action='session_bind', client_id=client_id,
                                   session_id=hello['session_id'], client_nonce=nonce,
                                   server_nonce=hello['server_nonce']))
    if ack.get('active') is not True or ack.get('status') != 'bound':
        raise ValueError('session_not_bound')
    return sid


def execute_observed(transport, request, *, public_key, node_id, device_id,
                     path, chain_session, artifact_id, recovery_dir=None):
    """One durable attempt, fresh binding and exact observation; never retry.

    Evidence is persisted by the DAEMON and proven by its receipt (see the
    module docstring). A missing, unauthentic or mismatched receipt raises
    AFTER the frame has been saved locally, and leaves the attempt
    pending: an operation that may have run is never reported complete
    without bound evidence, and is never re-sent to find out.

    Caller holds its lease lock and pins policy/target/binary. A reused path
    is refused BEFORE dispatch, including after a crash. With recovery_dir,
    any unresolved attempt blocks the entire scope until trusted reconciliation.
    A successful exchange is not proof that a write reached its desired state:
    the caller must still obtain and compare a fresh verification observation.
    """
    from pathlib import Path
    path = Path(path)
    intent_path = Path(str(path)+'.intent.json')
    if path.exists() or intent_path.exists():
        raise ValueError('attempt_already_exists')
    intent = json.dumps(dict(artifact_id=artifact_id, chain_session=chain_session,
                            request_sha256=hashlib.sha256(json.dumps(request,
                                sort_keys=True,separators=(',', ':')).encode()).hexdigest(),
                            time_ns=time.time_ns()),sort_keys=True).encode()
    pending = None
    if recovery_dir is not None:
        recovery_dir = Path(recovery_dir)
        recovery_dir.mkdir(mode=0o700, exist_ok=True)
        pending = recovery_dir/'pending.json'
        try:
            durable_write(pending, intent)
        except FileExistsError as e:
            raise ValueError('unresolved_attempt_requires_reconciliation') from e
    # O_EXCL plus fsync reserves this request across processes/restarts. A
    # failure here also retains the scope marker; never guess it is safe.
    durable_write(intent_path, intent)
    bound = False
    error = None
    try:
        sid = bind(transport, 'cage-v3-helper')
        bound = True
        frames = transport.frames(
            dict(request, obs_version=3, evidence_receipt=True), 2)
        if not frames:
            raise ValueError('no_execute_reply')
        raw = frames[0]
        try:
            result = decode(raw, public_key=public_key, session_id=sid,
                            node_id=node_id, device_id=device_id,
                            command=request['command'], after_sequence=-1)
        except Exception:
            # Forensics only: never label this frame verified or bound.
            durable_write(Path(str(path)+'.unverified.frame'), raw)
            raise
        # Preserve the exact authenticated bytes BEFORE the receipt is
        # examined: whatever happens next, the observation of an operation
        # that may have run is on disk.
        durable_write(path, raw)
        if len(frames) != 2:
            raise ValueError('execution_receipt_missing')
        if len(frames[1]) == 4:
            raise ValueError('daemon_error_receipt:' +
                             str(struct.unpack('!i', frames[1])[0]))
        receipt = decode_receipt(frames[1], public_key=public_key,
                                 session_id=sid, node_id=node_id,
                                 device_id=device_id,
                                 command=request['command'],
                                 after_sequence=result['sequence'])
        durable_write(Path(str(path)+'.receipt.frame'), frames[1])
        entry, execution = bind_receipt(raw, receipt)
        # The daemon's own record of this frame. chain_session/artifact_id
        # are this helper's local attempt labels only; the chain session
        # and id are the daemon's.
        result['chain_entry'] = entry
        result['execution_entry'] = execution
    except BaseException as e:
        error = e
        raise
    finally:
        if bound:
            try:
                transport.management(dict(action='session_close'))
            except Exception as close_error:
                if error is None:
                    raise
                if hasattr(error, 'add_note'):
                    error.add_note('session_close also failed: '+type(close_error).__name__)
    # Signature validity is not execution certainty. Only these native,
    # authenticated pre-dispatch refusal families are known safe to release.
    # Unknown/new error vocabulary remains pending until reconciliation.
    refusal_prefixes = ('ERROR: tier gate blocked ', 'ERROR: apply rejected ',
                        'ERROR: multi-command / illegal separator rejected ',
                        'ERROR: owner policy refused ')
    result['recovery_required'] = (result['subtype'] == 15 and
                                  not result['output'].startswith(refusal_prefixes))
    if pending is not None and not result['recovery_required']:
        pending.unlink()
        fd = os.open(str(pending.parent), os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    return raw, result


def public_error(error):
    """Expose only fixed recovery reasons, never arbitrary exception detail."""
    allowed = {'unresolved_attempt_requires_reconciliation', 'attempt_already_exists'}
    if isinstance(error, ValueError) and str(error) in allowed:
        return str(error)
    return type(error).__name__
