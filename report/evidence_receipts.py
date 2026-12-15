"""Check a local v1 evidence record against a complete stored session.

Run in the independent verifier, never in the keyless collection process.
Keys and snapshots are provided by the caller. No network, key lookup or writes.
An authentic session head alone cannot establish freshness against full rollback.
"""
import base64
import hashlib
import json
import struct

import verify


class EvidenceMismatch(ValueError):
    """The record cannot be verified. Never include device output in errors."""


def require(condition, label):
    if not condition:
        raise EvidenceMismatch(label)


def frame(encoded, okey, kind):
    require(isinstance(encoded, str), "missing frame")
    try:
        raw = base64.b64decode(encoded, validate=True)
    except ValueError:
        raise EvidenceMismatch("invalid frame encoding") from None
    require(len(raw) >= 60 and raw[:2] == b"\x01\x01" and raw[8] == 1,
            "unexpected frame")
    require(verify.verify_observation_hmac(raw, okey)[0] == verify.PASS,
            "frame authentication")
    actual, scope, size = struct.unpack_from("!BBH", raw, 56)
    require(actual == kind and scope == 1 and size == len(raw)-60,
            "unexpected payload")
    return raw


def unique_fields(pairs):
    fields = dict(pairs)
    require(len(fields) == len(pairs), "ambiguous receipt")
    return fields


def match_receipt(encoded, okey, entry):
    raw = frame(encoded, okey, 0x0A)
    try:
        receipt = json.loads(raw[60:].decode(), object_pairs_hook=unique_fields)
    except (ValueError, RecursionError):
        raise EvidenceMismatch("invalid receipt") from None
    require(isinstance(receipt, dict), "invalid receipt type")
    for field in ("session_id", "sequence", "chain_entry_hash", "previous_entry_hash",
                  "signer_node_id", "signer_org_id"):
        value = receipt.get(field)
        require(type(value) is type(entry[field]) and value == entry[field],
                "receipt does not match entry")
    require(int.from_bytes(raw[4:8], "big") == entry["signer_node_id"],
            "receipt signer mismatch")


LOCAL_FIELDS = frozenset(("session_id", "registration_confirmed", "evidence_artifact_id",
                          "signed_observation_b64", "chain_receipt_b64",
                          "evidence_receipt_b64", "output"))


def load_session(reader, session):
    """Load one complete session through a read-only chain_read snapshot."""
    entries = [dict(row) for row in reader.conn.execute(
        "SELECT " + ",".join(verify.ENTRY_COLUMNS) +
        " FROM chain_entries WHERE session_id=? ORDER BY sequence", (session,))]
    artifacts = {}
    for row in reader.conn.execute(
            "SELECT DISTINCT a.artifact_id, a.artifact_hash, a.artifact_content "
            "FROM artifacts a JOIN chain_entries e "
            "ON e.artifact_id=a.artifact_id AND e.artifact_hash=a.artifact_hash "
            "WHERE e.session_id=?", (session,)):
        pair = (row["artifact_id"], row["artifact_hash"])
        require(pair not in artifacts, "ambiguous artifact")
        artifacts[pair] = row["artifact_content"]
    heads = list(reader.conn.execute(
        "SELECT session_id,last_sequence,last_entry_hash,head_hmac "
        "FROM chain_heads WHERE session_id=?", (session,)))
    require(len(heads) == 1, "missing or ambiguous head")
    return entries, artifacts, dict(heads[0])


def verify_record(record, entries, artifacts, head, *, session, artifact_id,
                  okey, chain_key):
    """Return the verified record's entry hash or raise EvidenceMismatch.

    Pin session and evidence artifact ID independently of the local record.
    Only complete, retained, single-session v1 pairs are supported.
    """
    require(all(isinstance(k, bytes) and len(k) == 32 for k in (okey, chain_key)),
            "verification keys required")
    require(isinstance(record, dict) and session and artifact_id
            and record.get("session_id") == session
            and record.get("evidence_artifact_id") == artifact_id
            and record.get("schema") == "evidence_item/1", "record identity")
    require(isinstance(head, dict) and head.get("session_id") == session,
            "missing session head")
    require(entries and all(e["session_id"] == session and e["sequence"] == i
                            for i, e in enumerate(entries)), "incomplete session")
    verified, summary = verify.verify_chain(
        entries, artifacts, okey=okey, chain_key=chain_key, heads={session: head},
        selection_complete=True)
    require(summary["heads"]["per_session"][session][0] == verify.PASS
            and not summary["failed_entries"], "session integrity")

    def resolve(kind, identifier, field):
        matches = [v for v in verified if v.entry["artifact_type"] == kind
                   and v.entry["artifact_id"] == identifier]
        require(len(matches) == 1 and matches[0].rollup == verify.PASS,
                "missing, ambiguous or unverified artifact")
        item = matches[0]
        match_receipt(record.get(field), okey, item.entry)
        return item

    obs = resolve("observation", record.get("observation"), "chain_receipt_b64")
    item = resolve("evidence_item", artifact_id, "evidence_receipt_b64")
    require(obs.entry["sequence"] < item.entry["sequence"], "observation order")
    body = {k: v for k, v in record.items() if k not in LOCAL_FIELDS}
    require(json.dumps(body, sort_keys=True).encode() == item.artifact_raw,
            "local metadata differs from retained evidence")
    raw = frame(record.get("signed_observation_b64"), okey, 0x07)
    require(raw == obs.artifact_raw and raw[9] == 1 and body.get("tier") == "GREEN",
            "observation mismatch")
    output = record.get("output")
    require(isinstance(output, str) and hashlib.sha256(output.encode()).hexdigest()
            == body.get("output_sha256"), "output digest")
    expected = "%s$ %s\n%s" % (body.get("device"), body.get("collection_method"), output)
    require(raw[60:] == expected.encode(), "observation context")
    return item.entry["chain_entry_hash"]
