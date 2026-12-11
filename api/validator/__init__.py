"""
Response validator client — CT 210 side.

===========================================================================
EXPERIMENTAL — NOT FOR PRODUCTION ENFORCEMENT (M2).

validate_turn() RETURNS A DECISION EVEN WHEN THE SIGNED OBSERVATION IS
UNVERIFIED — when no verification bridge is supplied, or when the bridge's
HMAC check fails or raises. In that case ValidationResult.verified is
False and a WARNING is logged on the returning call. A caller MUST NOT
treat an unverified decision as authoritative: verify the observation
(bridge with the O-Key) or re-verify it against the chain before acting.

Making verification MANDATORY — a pinned verifier, raising on absent or
failed verification, and a key-rotation trust policy — is a roadmap item;
see the design-proposals doc (M2). Until then this module is an advisory
client, not an enforcement point.
===========================================================================


Talks to virp-onode over the Unix socket (or the virp-socat TCP proxy at
10.0.0.211:9999) and invokes the validate_turn action implemented in
src/virp_onode.c. The validator itself (src/virp_validator.c) runs on
CT 211 alongside the O-Node and the chain.db — that's the trust
boundary CT 210 cannot cross.

Wire contract matches ONODE_ACTION_VALIDATE_TURN (= 13):

  Request (framed JSON, same envelope as every other onode action):
    {
      "action": "validate_turn",
      "session_id": "<fallback, used if the embedded manifest.session_id
                     is missing/unparseable>",
      "prose": "<the exact prose bytes the AI layer is about to emit>",
      "manifest": {<sidecar — see docs/VALIDATOR-MANIFEST-CONTRACT.md>}
    }

  Response: a signed VIRP OBSERVATION (type=0x01, tier=GREEN) whose
  obs_type == VIRP_OBS_VALIDATION_DECISION (0x10). The observation
  payload is UTF-8 JSON:
    {
      "decision": "pass" | "warn" | "block",
      "turn_violation": <int, see Violation enum below>,
      "chain_sequence": <int>,
      "chain_entry_hash": "<64-hex>",
      "artifact_hash": "<64-hex>",
      "assertions": [{"decision": "...", "violation": <int>}, ...]
    }

A missing, empty, or malformed manifest does NOT return an error frame —
the dispatcher commits a MANIFEST_MISSING / MANIFEST_MALFORMED BLOCK to
chain.db and returns the signed decision anyway. There is no fail-open
path by design.

Copyright 2026 Third Level IT LLC.
"""

# ---------------------------------------------------------------------------
# TODO — mandatory O-Key signature verification
#
# validate_turn() currently accepts bridge= as an optional parameter for
# HMAC verification of the signed observation response. This means a
# caller that forgets to pass bridge= will trust whatever CT 211 claims,
# unverified.
#
# Target state: the O-Key's public fingerprint is pinned on CT 210 (see
# server.py:key_info()), validate_turn rejects any response whose
# signature does not verify against the pinned fingerprint, and the
# bridge= parameter becomes non-optional.
#
# Not done now because it requires deciding where O-Key fingerprint
# material lives on CT 210 and how it's rotated. Revisit before the
# validator moves to production-enforcing mode (i.e. before CT 210's AI
# layer is required to emit manifests).
# ---------------------------------------------------------------------------

import hashlib
import json
import logging
import os
import socket
import struct

_log = logging.getLogger(__name__)
from dataclasses import dataclass
from enum import IntEnum
from typing import Optional


# Defaults mirror api/server.py so the same env overrides apply.
VIRP_SOCKET = os.environ.get("VIRP_SOCKET", "/run/virp/onode.sock")
VIRP_FRAME_VERSION = 0x02
ONODE_MAX_REQUEST_SIZE = 24576
VIRP_HEADER_SIZE = 56
VIRP_OBS_VALIDATION_DECISION = 0x10
VIRP_OBS_EXECUTION_RECEIPT = 0x13


# -- Enums mirroring include/virp_validator.h ------------------------------

class Decision(IntEnum):
    PASS = 0
    WARN = 1
    BLOCK = 2


class Violation(IntEnum):
    NONE = 0
    NO_EVIDENCE_STATE_READ = 1
    NO_EVIDENCE_STATE_CHANGE = 2
    EVIDENCE_NOT_IN_TURN = 3
    EVIDENCE_NOT_IN_CHAIN = 4
    UNKNOWN_CLAIM_TYPE = 5
    PROSE_HASH_MISMATCH = 6
    MANIFEST_MALFORMED = 7
    MANIFEST_TOO_LARGE = 8
    MANIFEST_MISSING = 9
    # Evidence binding (issue #31): evidence_ref is in the chain but is
    # not a usable record of an execution on the claimed device.
    EVIDENCE_NOT_EXECUTION = 10
    EVIDENCE_WRONG_DEVICE = 11
    EVIDENCE_NOT_EXECUTED = 12
    EVIDENCE_BAD_SIGNATURE = 13
    EVIDENCE_STALE = 14
    EVIDENCE_TIER = 15
    # Verdict semantics v2.
    EVIDENCE_KIND_MISMATCH = 16     # a read cited for a change, or reverse
    EVIDENCE_COMMAND_FAILED = 17    # the command ran and the device failed it
    NO_CLAIMS_CHECKED = 18          # turn-level WARN: manifest asserted nothing
    VERIFIER_ERROR = 19             # the validator could not complete


class Verdict:
    """What a decision ESTABLISHED (verdict semantics version 2).

    `Decision` says what to do with the prose; `Verdict` says what was
    actually checked. No verdict is a statement that the prose is true:
    the validator never reads prose beyond re-hashing it. EVIDENCE_BOUND,
    the strongest, means only that every claim the manifest declared
    cites an authenticated, fresh, successful execution record of the
    appropriate kind on the claimed device.
    """
    INVALID_TURN = "invalid_turn"
    NO_CLAIMS_CHECKED = "no_claims_checked"
    EVIDENCE_BOUND = "evidence_bound"
    UNEVIDENCED_CLAIMS = "unevidenced_claims"
    UNSUPPORTED_CLAIMS = "unsupported_claims"
    VERIFIER_FAILED = "verifier_failed"
    # Client-side only, never sent by the daemon:
    LEGACY_UNVERSIONED = "legacy_unversioned"   # pre-v2 daemon: no verdict
    UNVERIFIED_RESPONSE = "unverified_response" # signature was not checked

    KNOWN = (INVALID_TURN, NO_CLAIMS_CHECKED, EVIDENCE_BOUND,
             UNEVIDENCED_CLAIMS, UNSUPPORTED_CLAIMS, VERIFIER_FAILED)

SUPPORTED_VERDICT_VERSION = 2


# -- Manifest construction helpers -----------------------------------------

@dataclass
class Assertion:
    """One per device-state claim the AI makes in this turn's prose.

    `evidence_ref` is the `artifact_hash` of the gate_execution record
    the O-Node wrote for a command it ran on `device` this turn — the
    value `execute_with_receipt()` returns. Nothing else is accepted as
    evidence. Set to None for explicit "no evidence"; the
    contract requires either a real ref OR an explicit None, never a
    missing field (though the C parser is lenient and accepts both).
    """
    device: str
    claim_type: str  # "state_read" | "state_change" | "config_change"
    evidence_ref: Optional[str] = None

    def to_manifest(self) -> dict:
        return {
            "device": self.device,
            "claim_type": self.claim_type,
            "evidence_ref": self.evidence_ref,
        }


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def build_manifest(session_id: str,
                   prose: str,
                   tool_call_refs: list,
                   assertions: list) -> dict:
    """Construct the manifest sidecar dict in the exact shape the C
    parser expects. `tool_call_refs` must be a list of 64-hex strings;
    `assertions` is a list of Assertion."""
    return {
        "session_id": session_id,
        "prose_hash": sha256_hex(prose.encode("utf-8")),
        "tool_call_refs": list(tool_call_refs),
        "assertions": [a.to_manifest() for a in assertions],
    }


# -- Socket framing (matches api/server.py) --------------------------------

def _recv_exact(sock, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("socket closed prematurely")
        buf += chunk
    return buf


def _send_framed(sock, obj: dict) -> None:
    payload = json.dumps(obj).encode("utf-8")
    frame_len = 1 + len(payload)
    if frame_len > ONODE_MAX_REQUEST_SIZE:
        raise ValueError(
            f"request frame {frame_len} exceeds "
            f"ONODE_MAX_REQUEST_SIZE ({ONODE_MAX_REQUEST_SIZE})"
        )
    header = struct.pack("!I", frame_len) + bytes([VIRP_FRAME_VERSION])
    sock.sendall(header + payload)


def _recv_framed(sock) -> bytes:
    raw = _recv_exact(sock, 4)
    length = struct.unpack("!I", raw)[0]
    if length == 0:
        return b""
    return _recv_exact(sock, length)


def _parse_observation(msg: bytes):
    """Minimal VIRP observation parser — validates length fields,
    extracts obs_type, JSON body, and HMAC. Returns a tuple of
    (obs_type, body_bytes, hmac_hex)."""
    if len(msg) < VIRP_HEADER_SIZE + 4:
        raise ValueError(f"response too short: {len(msg)} bytes")
    (_ver, _msg_type, length, _nid, _channel, _tier, _rsv, _seq, _ts
     ) = struct.unpack_from("!BBHI BBHI Q", msg, 0)
    if length != len(msg):
        raise ValueError(
            f"declared length {length} does not match received {len(msg)}"
        )
    hmac_hex = msg[24:56].hex()
    payload = msg[VIRP_HEADER_SIZE:]
    if len(payload) < 4:
        raise ValueError("observation payload too short")
    obs_type = payload[0]
    obs_length = struct.unpack_from("!H", payload, 2)[0]
    body = payload[4:4 + obs_length]
    return obs_type, body, hmac_hex


# -- Result --------------------------------------------------------------

@dataclass
class ValidationResult:
    decision: Decision
    turn_violation: Violation
    chain_sequence: int
    chain_entry_hash: str
    artifact_hash: str
    per_assertion: list   # [(Decision, Violation), ...]
    signature_hex: str
    verified: bool        # True only if an HMAC-capable bridge was supplied
    # Verdict semantics v2. `verdict` is what the DAEMON reported
    # (Verdict.LEGACY_UNVERSIONED from a pre-v2 daemon). Use
    # `effective_verdict` to decide anything: it also accounts for whether
    # this response's signature was checked.
    verdict: str = Verdict.LEGACY_UNVERSIONED
    verdict_version: int = 0
    claims_checked: int = 0
    claims_bound: int = 0

    @property
    def effective_verdict(self) -> str:
        """The verdict a consumer may act on.

        A response whose signature was not verified establishes nothing,
        whatever it says: an unavailable or failed verifier must never
        read as a verified result.
        """
        if not self.verified:
            return Verdict.UNVERIFIED_RESPONSE
        return self.verdict

    @property
    def evidence_bound(self) -> bool:
        """True only for a signature-checked EVIDENCE_BOUND verdict. This
        is the ONLY condition under which a caller may describe the
        turn's declared claims as backed by evidence — and it still says
        nothing about prose the manifest did not declare."""
        return self.effective_verdict == Verdict.EVIDENCE_BOUND

    def banner(self) -> Optional[str]:
        """Return a short banner string, or None when nothing needs saying.

        None is returned ONLY for a signature-checked EVIDENCE_BOUND
        verdict. Every other outcome is labelled, and the labels stay
        distinct: unverified response, no claims checked, unevidenced
        claims, verifier failure, and blocked.
        """
        seq = f"(chain seq {self.chain_sequence})"
        if self.decision != Decision.BLOCK and not self.verified:
            return (
                "[VIRP VALIDATOR UNVERIFIED] the validator's response "
                f"signature was not checked; this text is not validated {seq}"
            )
        if self.verdict == Verdict.VERIFIER_FAILED:
            return (
                "[VIRP VALIDATOR ERROR] the validator could not complete "
                f"its check; this is not a finding about the evidence {seq}"
            )
        if self.verdict == Verdict.NO_CLAIMS_CHECKED or (
                self.turn_violation == Violation.NO_CLAIMS_CHECKED):
            return (
                "[VIRP VALIDATOR UNCHECKED] no device claims were declared, "
                f"so none were checked; this text is not verified {seq}"
            )
        if self.decision == Decision.PASS:
            if self.verdict == Verdict.LEGACY_UNVERSIONED:
                return (
                    "[VIRP VALIDATOR LEGACY] decision from a daemon without "
                    "verdict semantics v2; what it checked is unspecified "
                    f"{seq}"
                )
            return None
        if self.decision == Decision.WARN:
            return (
                f"[VIRP VALIDATOR WARN] one or more claims lack evidence "
                f"{seq}"
            )
        reason = self.turn_violation.name
        if reason == "NONE":
            # Turn-wide was clean, so the BLOCK came from an assertion.
            # Surface the first offender.
            for d, v in self.per_assertion:
                if d == Decision.BLOCK:
                    reason = v.name
                    break
        return (
            f"[VIRP VALIDATOR BLOCK] {reason} "
            f"(chain seq {self.chain_sequence})"
        )


# -- Execution receipt ---------------------------------------------------

@dataclass
class ExecutionReceipt:
    """What an execute request with `evidence_receipt` returned.

    `observation` is the first frame, exactly what a plain execute
    returns (a signed observation, or a 4-byte error). When `recorded`
    is True, `artifact_hash` is the gate_execution record this request
    wrote: the only value a manifest may cite as `evidence_ref` for a
    claim about `device`. `recorded` False means no execution record was
    written (the command was refused, failed before dispatch, or was an
    approved apply) and there is nothing to cite.
    """
    observation: bytes
    recorded: bool
    artifact_hash: Optional[str]
    chain_entry_hash: Optional[str]
    session_id: Optional[str]
    sequence: Optional[int]
    signature_hex: str
    verified: bool        # True only if a bridge verified the receipt
    # Daemon-owned observation binding: True when the daemon committed
    # the exact bytes of `observation` in a gate_frame record. Checked
    # here against the bytes actually received.
    observation_bound: bool = False
    frame_sha256: Optional[str] = None


def execute_with_receipt(device: str,
                         command: str,
                         socket_path: str = VIRP_SOCKET,
                         timeout: float = 60.0,
                         bridge=None) -> ExecutionReceipt:
    """Execute `command` on `device` and learn which chain record to cite.

    Sends an ordinary `execute` with `"evidence_receipt": true`. The
    O-Node replies with its usual response frame followed by a second,
    signed EXECUTION_RECEIPT frame. As with validate_turn, the receipt is
    only authoritative when `bridge` verified it (`.verified`); the
    validator re-checks the cited record itself either way, so a forged
    receipt can at worst produce a BLOCK.
    """
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect(socket_path)
        _send_framed(sock, {
            "action": "execute",
            "device": device,
            "command": command,
            "evidence_receipt": True,
        })
        observation = _recv_framed(sock)
        raw = _recv_framed(sock)
    finally:
        sock.close()

    if len(raw) == 0:
        raise ConnectionError("no execution receipt frame from onode")
    if len(raw) == 4:
        err_code = struct.unpack("!I", raw)[0]
        raise ConnectionError(f"onode error code for receipt: {err_code}")

    obs_type, body, hmac_hex = _parse_observation(raw)
    if obs_type != VIRP_OBS_EXECUTION_RECEIPT:
        raise ValueError(
            f"unexpected obs_type 0x{obs_type:02x}; "
            f"expected 0x{VIRP_OBS_EXECUTION_RECEIPT:02x}"
        )
    doc = json.loads(body.decode("utf-8"))
    if not isinstance(doc.get("recorded"), bool):
        raise ValueError("execution receipt has no boolean 'recorded'")

    verified = False
    if bridge is not None:
        try:
            verified = bool(bridge.verify_observation(raw))
        except Exception:
            verified = False

    recorded = doc["recorded"]
    if recorded and doc.get("artifact_type") != "gate_execution":
        raise ValueError("execution receipt names a non-execution record")
    obs = doc.get("observation") or {}
    bound = obs.get("bound") is True
    if bound and (obs.get("frame_sha256") != sha256_hex(observation)
                  or obs.get("frame_len") != len(observation)):
        # The daemon says it bound a frame, but not the one we were sent.
        raise ValueError("execution receipt binds a different observation")
    return ExecutionReceipt(
        observation_bound=bound,
        frame_sha256=obs.get("frame_sha256") if bound else None,
        observation=observation,
        recorded=recorded,
        artifact_hash=doc.get("artifact_hash") if recorded else None,
        chain_entry_hash=doc.get("chain_entry_hash") if recorded else None,
        session_id=doc.get("session_id") if recorded else None,
        sequence=int(doc["sequence"]) if recorded else None,
        signature_hex=hmac_hex,
        verified=verified,
    )


# -- Main entry point ----------------------------------------------------

def validate_turn(session_id: str,
                  prose: str,
                  manifest: dict,
                  socket_path: str = VIRP_SOCKET,
                  timeout: float = 15.0,
                  bridge=None) -> ValidationResult:
    """Call the O-Node's validate_turn action and return the decision.

    `bridge`: optional object implementing `.verify_observation(msg) -> bool`
    (e.g. an api.virp_bridge.VIRPBridge with the O-Key loaded). When
    provided, ValidationResult.verified reflects the HMAC check. Without
    a bridge, .verified is False and the caller must rely on the chain
    commit (chain_sequence / chain_entry_hash) for durability.
    """
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect(socket_path)
        _send_framed(sock, {
            "action": "validate_turn",
            "session_id": session_id,
            "prose": prose,
            "manifest": manifest,
        })
        raw = _recv_framed(sock)
    finally:
        sock.close()

    if len(raw) == 0:
        raise ConnectionError("empty response from onode")
    if len(raw) == 4:
        err_code = struct.unpack("!I", raw)[0]
        raise ConnectionError(f"onode error code: {err_code}")

    obs_type, body, hmac_hex = _parse_observation(raw)
    if obs_type != VIRP_OBS_VALIDATION_DECISION:
        raise ValueError(
            f"unexpected obs_type 0x{obs_type:02x}; "
            f"expected 0x{VIRP_OBS_VALIDATION_DECISION:02x}"
        )

    decision = json.loads(body.decode("utf-8"))

    verified = False
    if bridge is not None:
        try:
            verified = bool(bridge.verify_observation(raw))
        except Exception:
            verified = False

    per = [
        (Decision[a["decision"].upper()], Violation(int(a["violation"])))
        for a in decision.get("assertions", [])
    ]

    if verified is not True:
        # M2: a decision is being returned WITHOUT a good signature check.
        # Log loudly so an unverified decision can never be mistaken for an
        # authoritative one. verified stays False on the result too.
        _log.warning(
            "validate_turn: returning an UNVERIFIED decision=%s "
            "(verification bridge %s, verified=%s) — EXPERIMENTAL, NOT for "
            "enforcement; the caller MUST NOT treat this as authoritative "
            "(verify the observation or re-check it against the chain)",
            decision.get("decision"),
            "absent" if bridge is None else "present/failed", verified)

    # Verdict semantics. A daemon that predates v2 sends none of these
    # fields: that is LEGACY_UNVERSIONED, never silently treated as v2.
    # A daemon that sends a NEWER version, or a verdict this client does
    # not know, is refused rather than guessed at.
    verdict = Verdict.LEGACY_UNVERSIONED
    verdict_version = 0
    if "verdict_version" in decision or "verdict" in decision:
        verdict_version = int(decision.get("verdict_version", 0))
        if verdict_version != SUPPORTED_VERDICT_VERSION:
            raise ValueError(
                f"unsupported validator verdict_version {verdict_version}; "
                f"this client supports {SUPPORTED_VERDICT_VERSION}")
        verdict = decision.get("verdict")
        if verdict not in Verdict.KNOWN:
            raise ValueError(f"unknown validator verdict {verdict!r}")
        if decision.get("prose_verified") is not False:
            raise ValueError("validator response must state prose_verified=false")

    return ValidationResult(
        verdict=verdict,
        verdict_version=verdict_version,
        claims_checked=int(decision.get("claims_checked", len(per))),
        claims_bound=int(decision.get("claims_bound", 0)),
        decision=Decision[decision["decision"].upper()],
        turn_violation=Violation(int(decision["turn_violation"])),
        chain_sequence=int(decision["chain_sequence"]),
        chain_entry_hash=decision["chain_entry_hash"],
        artifact_hash=decision["artifact_hash"],
        per_assertion=per,
        signature_hex=hmac_hex,
        verified=verified,
    )


def attach_banner(prose: str,
                  result: ValidationResult,
                  allow_blocked_prose: bool = False) -> str:
    """Apply the validator's decision to the outbound prose.

    - Signature-checked EVIDENCE_BOUND: prose returned unchanged, no
      banner. This is the only unbannered outcome.
    - Any other non-BLOCK outcome (unverified response, no claims
      checked, unevidenced claims, legacy daemon): banner prepended,
      prose retained.
    - BLOCK: banner only. Prose is suppressed at the library level so
      that a caller who forgets to check result.decision still fails
      closed rather than leaking a fabrication.
    - BLOCK with allow_blocked_prose=True: banner + prose. Use only for
      audit or debugging contexts where seeing what was blocked is the
      point.
    """
    banner = result.banner()
    if banner is None:
        return prose
    if result.decision == Decision.BLOCK and not allow_blocked_prose:
        return banner
    return f"{banner}\n\n{prose}"


__all__ = [
    "Decision",
    "Violation",
    "Verdict",
    "SUPPORTED_VERDICT_VERSION",
    "Assertion",
    "ValidationResult",
    "sha256_hex",
    "build_manifest",
    "validate_turn",
    "ExecutionReceipt",
    "execute_with_receipt",
    "attach_banner",
    "VIRP_OBS_VALIDATION_DECISION",
    "VIRP_OBS_EXECUTION_RECEIPT",
]
