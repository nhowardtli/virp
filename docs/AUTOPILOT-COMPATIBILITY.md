# Legacy Autopilot compatibility

Run the checker with Python 3 from the repository root. It needs no credentials, daemon or network access.

    python3 -IB autopilot/check_compatibility.py snapshot.json
    python3 -IB autopilot/check_compatibility.py snapshot.json deploy/autopilot-node.virp-lab.template.json

Use a private reduced snapshot. Never pass a device inventory, credential file or owner policy directly. The JSON object must contain these fields.

- `observed_at` is a Unix timestamp in seconds, no more than 24 hours old.
- `node` matches the `node` in `identity`. The identity contains a list of `frr_nodes` and either both peer fields or neither.
- `registered` lists registered hostnames in the union of both configurations under review. Missing names indicate unknown inventory or unregistered devices. Confirm retirement separately.
- `owner_policy` is a boolean indicating the policy mode observed for the running daemon.
- `jobs` maps each name in JOBS to a boolean `principal` for current unexpired principal membership and an `append` list of declared trusted artifact types.

The checker models the source version in this checkout. Check the installed daemon version independently. It cannot prove exact authorization, successful dispatch, execution, signature authenticity, artifact inclusion or device health. An empty conflict list is marked unchecked. Comparison without a configured observer is unavailable. Exit 1 means a known conflict. Exit 2 means the input needs attention.

The lab candidate drops peer probes only. Keep comparison marked unavailable until a dedicated observer is qualified. Do not use a different host with a similar name. Test with `make test-autopilot`. Run backup and evidence suites separately. A structural chain receipt in the keyless collectors must still be verified independently.

## Independent evidence readback

Run `python3 -IB tests/test_evidence_receipts.py` from the development tree. This disposable simulation uses synthetic keys, the real collector, a simulated daemon and a fresh SQLite session. It requires no live credentials or PDF dependencies.

For offline v1 verification in an independent verifier process, use `evidence_receipts.load_session(reader, session)` on a read-only chain snapshot and pass its entries, artifact map and signed head to `verify_record`. Pin both the expected session and artifact ID from independent records. Supply the verification keys only inside the existing key-holding verifier boundary. Do not copy keys into collectors. Treat missing data, exceptions and unverified checks as inconclusive or failed. The return value identifies the verified entry. It does not certify the compliance of its contents.

An authenticated receipt from another entry in the same session can pass a collector's structural check. The offline verifier checks each receipt against the corresponding entry, verifies the complete session and head, and compares local metadata and output to the retained record and signed observation. This path requires retained bodies and a matching device and command echo. It does not cover later protocol versions, prove independent execution, or detect rollback of a complete authentic snapshot without a separately retained checkpoint.

For this FRR lab the backup reader expects a GREEN v1 device observation containing an FRR version line and a final end marker. Other formats are held as invalid captures before drift evaluation. Confirm compatibility with actual platform output before rollout.

## Shared monitoring counters

The optional `collection_issues` field in published.json maps unavailable shared counters to fixed reason codes. Old exports without this field remain usable. To preserve the distinction between a missing measurement and a refused request, carry the field alongside `observed` in a reduced export. Never include command output or exception messages. The reader only accepts known codes for null counters.

A reported policy refusal comes from a four-byte error reply. This is diagnostic information and cannot authenticate the decision or identify the exact rule. A transport failure or uncertain append does not authorize another attempt. A valid signed envelope can still contain an unusable HTTP response. Failed probes produce no measurements. Other probes in the same cycle continue. See observer/README.md for offline comparison.
