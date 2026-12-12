# Supported profile and capability table

Last revised: 2026-12-11

This is the one place that says what is supported today, with what
guarantees, and how far each claim has been tested. Where another document
disagrees with this one about current behaviour, this one is meant to win
and the other should be corrected.

Read the status words literally:

- **Supported** — implemented, and exercised by tests that run in
  `make all-tests`.
- **Optional profile** — implemented and tested, off by default.
- **Experimental** — implemented; not for enforcement.
- **Historical** — describes a past deployment or report, not a current
  contract.
- **Outstanding** — not done.

"Tested" below always means *against a simulated device* unless it says
otherwise. Nothing in this change was run against live infrastructure.

---

## 1. The supported workflow

One narrowly scoped transaction is supported end to end:

> authenticated caller → owner policy → independent approval (where the
> owner requires it) → execution, once → authenticated observation →
> durable evidence → verification → restoration → independent export
> verification

Concretely: putting one Cisco physical port into access mode and putting it
back, with the reads that establish the baseline and verify each step.

It is exercised by `make CISCO=1 test-acceptance-workflow`
(`tests/test_acceptance_workflow.py`), by `make CISCO=1
test-port-native-pipeline`, and by `make test-policy-evidence-fi` for the
failure paths.

## 2. Capability table

| Area | Current supported behaviour | Status |
|------|-----------------------------|--------|
| **Daemon flags, production** | `-k` O-Key, `-s` socket, `-d` device config, `-c`/`-C` chain db and key, `-P` owner policy, `-J` policy journal. The daemon refuses to start without `-P`, `-J` and a daemon-custodied `-d`. | Supported |
| **Daemon flags, v3 profile** | adds `-S` chain-signing secret key, `-3` v3 execute signing, `-E` native audit epoch. `deploy/virp-onode-v3-profile.dropin.conf`. | Optional profile |
| **Required files** | owner policy: root-owned, not group/other writable, single link, root-owned ancestors. Journal: mode 0600, root- or daemon-owned, created once by `tools/policy/owner.py init`; never created by the daemon. Device config in root/daemon custody. | Supported; the custody checks (`virp_policy_load`) are **not exercised by any unprivileged test** — see §6 |
| **Owner policy** | Mandatory. Per-uid profile (`observe`/`supervised`/`autonomous`), exact device + endpoint + resource grants, expiry, protected resources, global budgets, durable reservation before dispatch. No socket verb changes it. | Supported |
| **Wire version, default** | v1: 56-byte header, symmetric HMAC under the O-Key. | Supported (legacy) |
| **Wire version, v3 profile** | v3: 88-byte header binding session, node, device, command digest, sequence and timestamp; Ed25519 signature; verifiable with the public key alone. Execute observations and execution receipts. | Optional profile |
| **Wire version v2** | Session-bound HMAC. | Historical/legacy; no supported consumer in this workflow |
| **Supported clients** | v3: the Cage helper (`tools/cage/helper.py`) and everything built on it. v1: `api/server.py`, `api/validator`, autopilot. A client refuses a version it does not implement (§4). | Supported |
| **Key custody** | O-Key, chain key and chain-signing secret stay in the daemon's boundary. Consumers and auditors of the v3 profile hold the **public** key only. Approval private keys are the owner's, separate from every agent identity. | Supported |
| **Operation catalog** | Closed grammar in `src/virp_policy.c`; full list in `docs/BLACK-POLICY.md`. The port transaction: `port.read`, `port.config.read`, `switch.read`, `port.access`, and its restoration `port.access.undo`. Anything else is refused before dispatch. `port.access` is admitted only when it can be put back: the principal's own accepted `port.config.read` of the port must be on record and show the platform default mode (or access mode already, in which case nothing changes); a trunk, dynamic or routed port, or one never read, is refused. The daemon re-reads the port immediately before sending the change and refuses if its configuration differs from that read. The restoration is admitted only for a `port.access` the device **accepted** whose recorded prior mode was the default. | Supported |
| **Evidence** | Every dispatch: `gate_intent` before, `gate_execution` (or `outcome` for an approved apply) after. On request, the daemon binds the exact frame it returns in a `gate_frame` record and issues a signed receipt. Agents cannot append to the chain. | Supported |
| **Response validator** | Evidence binding for declared claims only; verdict semantics v2. `docs/VALIDATOR-MANIFEST-CONTRACT.md`. | Experimental — not for enforcement |
| **Independent verification** | `virp chain verify --db <copy> --pubkey <pub>` verifies an exported chain with no secret. | Supported for chains written under `-S` |
| **Go O-Node, developer C entrypoint** | Demo/mock only. Not an alternate production executor. | Not supported for production |

## 3. Verification guarantees — and their limits

What a successful verification establishes:

- **A v3 observation frame**: it was signed by the holder of the node's
  chain-signing key, for this session, this device id, this command
  digest, at this sequence and time, and has not been altered.
- **A `gate_frame` record + receipt**: the daemon committed exactly these
  frame bytes to its chain, and (when present) which execution record the
  frame reports on.
- **A chain session**: every entry hashes, links to its predecessor, is
  complete against the signed head, and — under `-S` — carries a valid
  signature.
- **A validator `evidence_bound` verdict**: every claim the manifest
  declared cites an authenticated, fresh, successful execution record of
  the appropriate kind on the claimed device.

What none of it establishes. These are not claimed anywhere:

- **Device honesty.** A signature says the daemon reported what the device
  returned. It does not say the device told the truth.
- **Perfect SSH request/response correspondence.** The daemon binds the
  command it sent to the output it read on that connection. It cannot
  prove the device's output is the answer to that command and nothing else.
- **Truthful free-form AI prose.** The validator never reads prose beyond
  re-hashing it. Claims the manifest did not declare are not checked, and
  a validated turn must not be described as fact-checked.
- **Safe execution through other paths.** The policy binds only requests
  that go through this daemon. Direct device credentials, access to the
  daemon uid, root, or any other executor bypass it entirely.
- **Equivalence of the two profiles.** v1 HMAC verification needs the
  secret O-Key and binds neither command nor session. It is not equivalent
  to v3 public-key verification and must not be described as such.

## 4. Protocol profile: what each party must agree on

| Property | v3 reference profile | Legacy v1 |
|----------|----------------------|-----------|
| Framing | `[u32 length][payload]` per reply; an execute with `evidence_receipt` gets two replies | same framing, one reply unless a receipt is asked for |
| Header | 88 bytes: version 3, channel, tier, node, timestamp, sequence, session id, device id, SHA-256(command), payload length | 56 bytes: version 1, type, length, node, channel, tier, sequence, timestamp, HMAC |
| Signature | Ed25519 over header‖payload‖hmac field; public-key verifiable | HMAC-SHA256 under the O-Key; needs the secret |
| Device / command / session binding | all three, in the signed header | none in the header |
| Freshness / replay | consumer rejects a timestamp more than 120 s off and a non-increasing sequence within the session | sequence only |
| Observation type and disposition | payload tag `VIRP-XO1` + subtype 7 (device output) or 15 (signed error) | observation sub-header `obs_type` |
| Receipt | v3 frame, payload tag `VIRP-XR1` + JSON, same session/device/command binding, sequence after the observation | v1 observation type `0x13`, HMAC |
| Durable evidence | `gate_intent`, `gate_execution`/`outcome`, `gate_frame`, all Ed25519-signed under `-S` | same records, HMAC only unless `-S` |

Rules that hold in every profile:

- **Unsupported versions are refused by name.** The daemon rejects an
  `obs_version` outside 1..3 and a non-v2 request frame. `api/server.py`
  refuses any frame whose wire version is not 1 rather than reading it
  through the v1 header. The Cage helper refuses any frame that is not v3.
- **No silent downgrade.** A v3 request to a node without `-S`/`-3` is an
  error, not a v1 answer. A node with `-3` answers every execute with v3.
  `api.validator` treats a response with no `verdict_version` as
  `legacy_unversioned`, and an unverified one as `unverified_response`.
- **Public verification needs only public keys.** Nothing in the v3
  consumer path loads a secret.

### Caller identity through intermediaries

The daemon's only notion of a caller is the **Unix peer uid of the process
that connected to its socket** (`SO_PEERCRED`). That uid selects the
owner-policy principal, and it is what the journal and the `gate_frame`
record carry. It follows that:

- An intermediary that connects on behalf of others — the HTTP API, an MCP
  bridge, a broker — presents **its own** uid. The original caller's
  identity is not visible to the daemon and is **not** recorded as the
  principal. A shared API or broker uid is the identity of that process,
  not of whoever sent it a request.
- For such an intermediary to be a policy principal, the owner must grant
  that process's uid explicitly, and is then trusting the intermediary's
  own authentication of its callers. Anything the intermediary records
  about its caller (a federation `fed_request`, an API token id) is that
  intermediary's attestation, not daemon-verified identity.
- The Cage's supported arrangement keeps identities distinct: the agent's
  requester uid is the execution principal; the trusted event collector is
  a separate `trusted_appenders` uid limited to `evidence_item`; the
  daemon uid is neither. The policy loader refuses a file that lists the
  daemon's own uid as either.
- Per-caller identity *through* a shared intermediary is **outstanding**.

## 5. Evidence contract (who writes what)

| Record | Written by | Meaning |
|--------|-----------|---------|
| `gate_intent` | daemon, before dispatch | this node is about to send this command |
| `gate_execution` | daemon, after dispatch | what happened, by digest of the response |
| `outcome` | daemon | the result of an approved apply |
| `gate_rejection` | daemon | a refusal |
| `gate_frame` | daemon, on request | this exact returned frame, by digest, and the execution it reports on |
| `proposal`, `approval` | daemon | the approval flow |
| `evidence_item` | a `trusted_appenders` identity only | that collector's own attestation — **not** a native observation |

An execute request with `"evidence_receipt": true` gets a second reply: a
signed receipt naming the `gate_execution` record (when one was written)
and the `gate_frame` record binding the first reply's bytes. The consumer
keeps the frame, checks the receipt's signature and bindings, and checks
that the receipt's digest is the digest of the bytes it holds.

Semantics that are easy to over-read:

- The chain holds the frame's **digest**, not its bytes. Device output is
  not stored in the ledger, which cannot be scrubbed. The consumer is the
  custodian of the frame.
- A receipt is a pointer, not a verdict. One is issued for a refusal and
  for an execution that did not run.
- If the binding cannot be written for a request that reached the device,
  the frame is **withheld**, the daemon stops dispatching until restart,
  and the owner-policy attempt settles UNKNOWN. A request that never
  reached the device is unaffected.
- A missing, unauthentic or mismatched receipt is not completion: the Cage
  helper saves the frame, raises, and leaves the attempt pending.
- An uncertain operation is never retried by the daemon or the helper. It
  stays UNKNOWN in the owner's journal — across restarts — until the owner
  reconciles it, and blocks further mutation meanwhile.

## 6. Test and qualification status

| Claim | Evidence | Limit |
|-------|----------|-------|
| The workflow in §1 runs under a mandatory owner policy | `test-acceptance-workflow`, `test-port-native-pipeline` | Simulated in-memory switch port. Policy attached via the embedder API. |
| Refusals: protected resource, wrong device/resource, unsupported command, agent append/sign/shutdown | `test-acceptance-workflow` | as above |
| Unauthorized caller | `test-black-policy-daemon` (in-process, a uid with no grant) | Not over the socket: this host cannot provide a second unprivileged uid |
| Approval missing, altered, replayed; restoration bound to an outstanding change | `test-acceptance-workflow`, `test-black-policy` | Disposable test approver key |
| Evidence failure before/after dispatch; crash between execution and evidence; restart; no retry | `test-policy-evidence-fi` | Fault-injection build only |
| Change refused when the prior port state is not on record or cannot be restored (trunk/other); refused at apply when the port's configuration changed since the approved read, or cannot be re-read; one outstanding change per port. Restoration refused after a device-rejected or unsent forward and on an already-access port. All before the change is dispatched. | `test-port-undo-daemon` (through the daemon's execute path), `test-black-policy` (journal rules, digest, apply check, journal upgrade), `test-acceptance-workflow` (approved path: unread change refused, approval not spent) | Simulated in-memory switch. The apply-time refusal is exercised under the `autonomous` profile only, so "approval not consumed" on that path is by construction, not tested. The stanza parser has seen only simulated `show running-config interface` output. `owner.py reconcile --outcome` needs root and is not run by the tests. |
| Lost response after dispatch | `test-port-native-pipeline` | Simulated |
| Tampered evidence detected with the public key only | `test-acceptance-workflow` | — |
| Root-custody loading of policy and journal (`virp_policy_load`) | **None in this tree's automated tests** | Needs a provisioned disposable host; environment-blocked here |
| Distinct agent / collector / daemon uids over the real socket | **None** | Same: needs real uids. The collector identity is simulated by the fixture. |
| A real Cisco device, its CLI output formats, real SSH | **None** | Live hardware qualification is outstanding |
| The v3 profile on a production node | **None** | The drop-in is provided; no node was changed |

## 7. Migration requirements

Moving a node to the behaviour described here:

1. **Owner policy first.** A daemon built from this tree will not start
   without `-P`/`-J`. Follow `docs/BLACK-POLICY.md` §Custody and migration.
2. **Daemon before consumers.** The Cage helper now requires the execution
   receipt. Against an older daemon it gets one reply, saves the frame,
   and leaves the attempt *pending* — by design — so upgrade the daemon
   first.
3. **The helper no longer appends observations.** Per-uid
   `socket_uid_chain_append_types` grants of `observation` to an agent uid
   are obsolete and should be removed. The trusted event collector needs a
   `trusted_appenders` entry in the owner policy.
4. **Cage ordering.** Verification reads are ordered after an action by the
   daemon's signed entry timestamps, not by a sequence number in a shared
   session. A deployed helper pinned by hash must be re-pinned.
   `tools/cage/upgrade_production_helper.py` patches an older installed
   helper by text and has **not** been updated for this contract.
5. **Policy file fields.** New, optional: per-rule `require_approval`,
   per-principal `restore_expires`; new grantable operations `port.read`,
   `port.config.read`, `switch.read`. Unknown fields are still rejected, so
   a policy using these needs a daemon from this tree. The journal gains
   three nullable columns (`outcome`, `port_mode`, `port_config_sha256`),
   added automatically the first time this daemon opens an existing
   journal; the previous binary can still open it afterwards. A
   `port.access` journalled before the upgrade cannot be restored by an
   agent. **A workflow must run its approved `port.config.read` on the
   port, as the same principal, before `port.access` — otherwise the
   change itself is refused.** Each `port.access` now costs one extra
   read of the port on the device (the apply-time check).
6. **Validator clients.** `decision` for an empty-assertion turn is now
   `warn` (was `pass`); codes 10–19 and `verdict_version: 2` exist. A
   pre-v2 client must be updated before relying on the validator.
7. **v3 profile (optional).** Generate and custody the chain-signing key,
   publish the public half, choose an epoch, confirm every execute client
   on the node is a v3 consumer, then install the drop-in. No production
   key was generated or changed by this work.

## 8. Outstanding

- Live hardware qualification of the port workflow.
- A root-custody / multi-uid integration harness on a provisioned host.
- Per-caller identity through a shared API or broker.
- The validator checks evidence *kind* by gate tier only; it does not
  check that a particular command is relevant to a particular claim, and
  an approved RED apply is not acceptable evidence.
- A device hostname longer than 50 characters produces a gate session name
  that does not fit the stored `session_id`; such a device cannot be cited
  to the validator. (Pre-existing; not changed here.)
- `tools/cage/upgrade_production_helper.py` (see §7.4).
