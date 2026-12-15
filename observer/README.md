# Independent VIRP observer

The observer has two separate functions. The scheduled service makes anonymous HTTPS requests to explicitly enabled, certificate-pinned endpoints. The checkpoint intake signs a receipt for a reduced snapshot carried from a primary by the operator. Neither function needs a primary secret, a control-plane credential or a public listener. No primary policy grants are changed.

The checked-in unit intentionally denies all IP traffic. Install site-specific IPAddressAllow values, a dedicated service account and the approved target pins before use. The reference timer is independent of the laptop.

## What the data means

A successful TLS handshake with a pinned certificate and an expected HEAD response establishes dashboard reachability at the sample time. It does not establish device health, agent counts or agreement between observers. No redirects are followed. A certificate change requires independent reconciliation. An endpoint marked not_configured is skipped.

The first accepted record in each stream is anchored by the operator. Keep the Ed25519 public key and checkpoints off the VM. Check signatures, links and ordering using verify_observer.py and verify_checkpoint.py. Retain failed observations. An older log with valid signatures can only be distinguished from a restored snapshot using separately held checkpoints. A same-host guest shares the hypervisor failure and trust domain.

The operator checks the primary database in a single read transaction. Before carrying a new snapshot, compare every previously retained sequence and hash to the exact historical row on the primary, including sessions whose heads advanced. Check each current head against the latest entry. Carry only SHA-256 hashed session names, sequences, head hashes, source label and time. Never transfer the database, session names, authentication keys or raw event content. The snapshot format is local to the observer. Its receipt is not a native VIRP authorization, an independent account of command execution, or proof that the primary supplied truthful data.

## Recovery and qualification

A snapshot must be fresh within 15 minutes and advance the previous source timestamp. A missing session, switch at the same sequence, or regression yields a signed conflict and holds further intake until the stored evidence has been reconciled. Never automatically resend after a timeout. Inspect the retained digest first. If the signer is lost, preserve the old public key and original logs. An unverified replacement key must not silently continue the stream.

Run the offline tests with Python 3 and cryptography installed.

    python3 -IB observer/test_observer.py

The deployment-specific trust pins, addresses, private scripts, recovery steps and custody record belong outside the source repository.

## Offline VIRP evidence compatibility

The evidence module packages a complete validated sample stream as unsubmitted evidence_item artifacts. Each contains the signed observation, pinned producer key ID and a distinct sequence-based artifact ID. Its session namespace is separate from the control reports. Treat these records as unmapped. No live registration is implemented or implied. The independent receipt log and prior checkpoint remain essential.

Run python3 -IB tests/test_observer_evidence.py to write synthetic samples to a temporary SQLite database, authenticate the session head and read the retained bodies through the VIRP verifier. The tests demonstrate that a new internally consistent chain cannot legitimize an altered producer sample or a truncated stream. The trusted key and expected checkpoint must originate outside the artifact store.

### Export and check local JSON Lines

Use a separately retained checkpoint and public key. Keep the output private and use a new output path. From the repository root run

    umask 077
    set -C
    python3 -IB observer/evidence.py pack log.jsonl observer.pub targets.json latest.head > items.jsonl
    python3 -IB observer/evidence.py verify items.jsonl observer.pub targets.json latest.head

Both commands check every sample before emitting output. A current stream must include the checkpoint and end within the freshness window. For historical replay add `--archive` to both commands. This requires the exact final sequence, hash and timestamp from the external checkpoint. The resulting summary says `archive`. The item format stays the same and carries no freshness verdict.

The target labels and pins must cover the whole stream. Pauses and failed checks are retained as signed states. The verifier cannot establish whether an operator intended a pause. A change of pins or target labels requires separate historical configuration support.

### Compare with the Autopilot publication

    python3 -IB observer/evidence.py verify items.jsonl observer.pub targets.json latest.head --primary published.json

Supply the virp-lab publication or its reduced export. The observer key ID identifies the signing key for HTTPS samples only. The primary digest identifies the exact unsigned input bytes, including whitespace. Neither the primary metrics nor the combined report are signed by the observer. No input is sent to a peer or written to the chain.

For archive replay, add `--archive` and use the reduced export with its original integer `read_at`. Freshness then describes conditions at that capture time. The capture must fall within the observer window (60 seconds before to 900 seconds after the signed sample). Current mode always evaluates against the local clock.

Read `primary_status` for timing, `primary_values` for usable counts and `primary_issues` for missing or rejected values. Old or invalid timestamps suppress alert and inventory counts. Zero active agents with a positive total is reportable. A zero Wazuh total may indicate access filtering. HTTPS reachability provides no independent counts, so count comparison remains unavailable even with a complete primary report. This path leaves the native peer comparator unchanged.

### Real-clock integration test

Run `python3 -IB tests/observer_soak.py --minutes 130` for two 65-minute cycles. Omit the duration for a single smoke check. Each minute a new CLI process validates synthetic observations and reads a local publication. Five-minute steps simulate zero active agents, halted primary publication, refused reads, timeouts, uncertain receipts and a paused observer. The test checks expiry and recovery against the real 15-minute window and replays retained artifacts through disposable SQLite. It creates no schedule or live requests. Synthetic probe verification and append responses exercise the publisher only.

### Reduce a primary publication before transfer

Run `python3 -IB observer/reduce_primary.py published.json` locally on the source copy. Save standard output privately as primary.json and use it with `--primary`. The exporter retains the node label, publication and read times, alert count, three shared counters and their fixed collection issue codes. It omits chain identifiers and other fields. Capturing an old publication does not refresh its publication time. Reprocessing an existing export preserves its read time. This projection cannot establish source authenticity. For a historical comparison keep the original export from the time of observation.

The CLI verifies each sample once and stages output in a private temporary file after the first MiB. Allocate temporary disk space for the full export. A bad final checkpoint discards the staged bytes. Use a new output path and check exit status before promoting the file. A downstream write failure can still interrupt the final copy. The Python `convert` helper keeps results in memory for small tests.

For an operator summary add `--text` to the verify command. The output shows the last signed state separately from totals for all records, the largest interval and the number of intervals over 15 minutes. Gaps describe missing observations and cannot establish outage duration. Times are UTC. The archive heading applies to the whole report, including the primary's freshness at capture. The text report is a derived view. Retain the signed originals and checkpoint separately.

### Check retained session history without a live submission

On a system already holding an authorized local chain copy, run the following with the independently retained observer key and latest receipt anchor. Supply all snapshot prefixes in order, each with a .json and .receipt file.

    python3 -IB observer/check_continuity.py chain.db observer.pub second.anchor first second

The checker opens SQLite read-only in one transaction. It verifies the observer receipts and requires their final digest to match the external anchor. It then recalculates the entry hashes, walks each session from its genesis, checks every previously witnessed sequence against the exact historical row and verifies that each current head matches its tail. It reports counts only. A missing session, inconsistent record or unverified receipt blocks a successful result. Retain the original evidence for reconciliation.

This is a history consistency check. The primary HMACs and artifact bodies remain unchecked. A new or extended sequence has no independent proof of execution. The tool cannot establish that the database copy is current. It does not send a checkpoint, make a policy decision, read the artifact table or require a primary key.

### Reconcile an uncertain checkpoint submission

Use a local copy of the observer checkpoint database, pinned public key, separately held anchor and the original reduced snapshot. No signing key or live connection is involved.

    python3 -IB observer/reconcile.py checkpoints.db observer.pub retained.anchor submitted.json

Exit 0 returns the exact signed receipt after checking the whole available log, including later receipts. Keep the returned receipt with the original snapshot. Exit 1 means the submitted digest was absent in this copy. An older valid copy may lack a later entry, so absence cannot prove a failed write. Exit 2 covers malformed input, signature failures, rollback before the anchor and signed conflicts. Preserve evidence and do not resend on either nonzero result. A receipt establishes that the observer recorded the supplied snapshot. It cannot vouch for the primary's contents.
