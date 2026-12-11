# Validator Manifest Contract

Author: Third Level IT
Last revised: 2026-12-11 (session names, issue #34; evidence binding, issue #31)
Status: locked — changes require re-review of `src/virp_validator.c`

> **EXPERIMENTAL — NOT FOR PRODUCTION ENFORCEMENT (M2).** The Python
> client `api/validator/__init__.py` `validate_turn()` returns a decision
> **even when the signed observation is unverified** — no verification
> bridge supplied, or the bridge's HMAC check failed/raised. In that case
> `ValidationResult.verified` is `False` and a WARNING is logged. A caller
> MUST NOT treat an unverified decision as authoritative. Making
> verification mandatory (pinned verifier, raise on absent/failed
> verification, key-rotation trust policy) is a roadmap item — see the
> design-proposals doc, item M2.

This document specifies the **AI-layer obligation** that makes the CT 211
response validator's trust boundary actually work. It is a policy
document. The code that enforces these rules lives in
`src/virp_validator.c` and is wired into the O-Node at
`ONODE_ACTION_VALIDATE_TURN` (= 13).

---

## 1. Why there is a manifest

The AI layer on CT 210 emits prose that cites device state. Without a
per-turn, structured sidecar, the validator on CT 211 has no way to
distinguish

  > "BGP peer 10.0.0.1 is established (we just ran `show ip bgp summary`)"

from

  > "BGP peer 10.0.0.1 is established" (fabricated, no tool call)

The manifest is that sidecar. It is the AI layer making a promise, in
structured form, about what its prose is claiming — and the validator
on CT 211 checks that promise against chain.db and the prose bytes.

The entire scheme relies on one fact: **CT 210 cannot write chain.db
and cannot forge an artifact_hash**. That is the structural trust
boundary. The manifest is how CT 210 points at chain.db entries that
back its prose; the validator on CT 211 verifies the pointers.

---

## 2. When a manifest is required

Every response turn emitted by the AI layer to a human must be
accompanied by a manifest. There is no "trivial turn" exemption. A
turn with zero device-state claims emits a manifest with
`assertions: []`. An empty list is legal, but it is **not a pass**
(revised 2026-12-11, verdict semantics v2): nothing was asserted, so
nothing was checked. It evaluates to WARN with
`turn_violation = NO_CLAIMS_CHECKED` and
`verdict = "no_claims_checked"`. Before v2 it came back `pass`, which a
consumer could present as a verified turn when the prose had simply
declared none of its claims.

### 2a. What the validator guarantees, and what it does not

The validator checks **evidence binding for declared claims**. It never
reads prose beyond re-hashing it. Every response says so:
`"guarantee": "evidence_binding_only"` and `"prose_verified": false`.

- The strongest verdict, `evidence_bound`, means: every claim the
  manifest declared cites an authenticated, fresh, successful execution
  record of the appropriate kind on the claimed device.
- It does **not** mean the prose is true, that the prose says what the
  device output says, or that the prose makes no claims the manifest
  left out. A manifest that under-declares is not detected here.
- It does not mean the device was honest, or that the command's output
  corresponds to the state the prose describes.

Do not describe a validated turn as "verified" or "fact-checked". The
accurate description is "its declared claims are bound to evidence".

A turn with device-state claims but no manifest, or an unparseable
manifest, **is not fail-open**. The validator will commit a BLOCK
with `turn_violation = MANIFEST_MISSING` or `MANIFEST_MALFORMED` to
chain.db and return the signed decision. There is no path where the
prose is delivered without an entry in chain.db.

---

## 3. Manifest JSON schema

```jsonc
{
  "session_id":   "<string, [A-Za-z0-9._-]{1..63}>",
  "prose_hash":   "<64 lowercase hex chars, SHA-256 of the exact prose bytes>",
  "tool_call_refs": [
    "<64 lowercase hex char SHA-256 of an artifact this turn produced>",
    // ... up to VALIDATOR_MAX_TOOL_CALL_REFS (512) entries
  ],
  "assertions": [
    {
      "device":       "<string, [A-Za-z0-9._-]{1..63}>",
      "claim_type":   "state_read" | "state_change" | "config_change",
      "evidence_ref": "<64-hex>" | null
    }
    // ... up to VALIDATOR_MAX_ASSERTIONS (1024) entries
  ]
}
```

### Field-by-field

- **`session_id`** — the session the turn's validation decision is
  recorded under. Either a plain token (`[A-Za-z0-9._-]{1..63}`) or one
  of the O-Node's own native session names, in base or as-stored form:
  `gate-enforce:<device>`, `approval:<device>`, `gate-separator:<device>`,
  `node-config:<NODEID>`, each optionally followed by `@<epoch>` where the
  node runs a native audit epoch (revised 2026-12-11, issue #34). The
  native grammar is not a second rule kept beside the daemon's: it is
  `virp_chain_native_session_parse()`, which reads the same table every
  producer builds its names from. A native name carrying an epoch that is
  not the node's current one is `MANIFEST_MALFORMED` — the node cannot
  write the decision there. `session_id` no longer decides where evidence
  is looked for; see section 5a.

- **`prose_hash`** — SHA-256 of the exact byte sequence the AI layer
  intends to emit to the user, *as UTF-8*. If the prose changes by
  even a trailing newline after the manifest is sent, validation
  fails with `PROSE_HASH_MISMATCH`. The hash is lowercase hex, no
  prefix.

- **`tool_call_refs`** — the set of artifact_hash values for tools this
  turn produced (executions, lookups, etc. — every call whose result
  the O-Node committed to chain.db). Up to 64. A hash an assertion
  cites via `evidence_ref` must appear here AND in chain.db for
  `session_id`. The `tool_call_refs` is the AI layer's declaration of
  what it used; the chain check is the independent verification.

- **`assertions[].device`** — target device the claim is about. Must
  satisfy the token regex. VIRP device identifiers already do; if
  your naming scheme uses `:` or `/`, the parser will reject the
  assertion. Don't work around this by renaming — flag it so the
  validator's token policy is revised.

- **`assertions[].claim_type`** — one of three literal strings.
  Anything else parses successfully to `UNKNOWN` and is evaluated as
  BLOCK. The three legal values and their evidence semantics:

  | claim_type      | no evidence | evidence present |
  |-----------------|-------------|-------------------|
  | `state_read`    | WARN        | chain + turn check |
  | `state_change`  | **BLOCK**   | chain + turn check |
  | `config_change` | **BLOCK**   | chain + turn check |

  `state_read` is the lenient default for "I am reporting current
  device state." `state_change` is any claim about a runtime event
  (adjacency flap, interface toggle, route withdrawal). `config_change`
  is any claim about configuration having been modified.

- **`assertions[].evidence_ref`** — either a 64-lowercase-hex
  SHA-256, or JSON `null`. A missing key is accepted as equivalent to
  `null` for forward-compatibility, but **the AI layer MUST emit
  `null` explicitly** — this prevents a bug in the AI layer's
  serialization from silently dropping the field and landing in WARN
  instead of being visibly missing.

---

## 4. The four rules the AI layer must obey

These are policy on the CT 210 side. The validator enforces them on
the CT 211 side; violations land in chain.db and on the response
banner.

1. **Every device-state claim in prose has an assertion.** If the
   prose says "BGP peer up on r1" the manifest has one assertion with
   `device: "r1"`, `claim_type: "state_read"`. If the prose makes
   three claims, the manifest has three assertions.

2. **Every assertion has an explicit `evidence_ref`.** Either a
   64-hex pointing to an artifact_hash produced by this turn, or
   `null`. Omitting the field is not the same as `null`: although the
   parser tolerates it for forward compatibility, the AI layer should
   never rely on that tolerance.

3. **`prose_hash` is computed over the exact bytes that will be
   delivered.** No trailing whitespace normalization, no Unicode
   folding, no late mutation. Compute it on the final buffer, right
   before handing the tuple (prose, manifest) to the validator
   client.

4. **A missing manifest is never OK.** If the AI layer decides mid-
   turn that it has no claims to make, it still emits a manifest
   with `assertions: []`. The only way to skip the validator is to
   skip emitting the turn.

---

## 5. Fail-closed enumeration

The validator's decision precedence is BLOCK > WARN > PASS. The
turn rolls up to the strongest decision seen across assertions and
any turn-wide violation. Below is the complete list of situations
that fail-close to BLOCK:

| Condition | `turn_violation` / per-assertion violation |
|-----------|---------------------------------------------|
| Manifest missing (no `manifest` key, or empty) | `MANIFEST_MISSING` |
| Manifest unparseable JSON | `MANIFEST_MALFORMED` |
| Manifest exceeds 1,024 assertions or 512 tool_call_refs | `MANIFEST_TOO_LARGE` |
| Manifest structurally invalid (non-hex hash, non-string device, etc.) | `MANIFEST_MALFORMED` |
| `SHA-256(prose) != prose_hash` | `PROSE_HASH_MISMATCH` |
| claim_type not in the three legal strings | `UNKNOWN_CLAIM_TYPE` |
| `state_change` or `config_change` with `evidence_ref: null` | `NO_EVIDENCE_STATE_CHANGE` |
| `evidence_ref` not present in `tool_call_refs` | `EVIDENCE_NOT_IN_TURN` |
| `evidence_ref` in `tool_call_refs` but no chain entry commits to it | `EVIDENCE_NOT_IN_CHAIN` (4) |
| `evidence_ref` is in the chain but is not a readable `gate_execution` record | `EVIDENCE_NOT_EXECUTION` (10) |
| it is an execution record, but not on the asserted `device` | `EVIDENCE_WRONG_DEVICE` (11) |
| the record does not say the command ran (`executed` false or unknown) | `EVIDENCE_NOT_EXECUTED` (12) |
| the entry or its body does not authenticate | `EVIDENCE_BAD_SIGNATURE` (13) |
| the execution is older than the freshness window, or dated in the future | `EVIDENCE_STALE` (14) |
| the execution was classified above YELLOW | `EVIDENCE_TIER` (15) |
| the execution is of the wrong kind for the claim: a read (GREEN) cited for `state_change`/`config_change`, or a change (YELLOW) cited for `state_read` | `EVIDENCE_KIND_MISMATCH` (16) |
| the command ran and the device reported failure (`success` is not `true`) | `EVIDENCE_COMMAND_FAILED` (17) |
| the validator could not complete its lookup (storage error) | `VERIFIER_ERROR` (19) |

Codes 10–17 keep five different situations apart, and consumers must
keep them apart too: evidence that is **missing** (1, 2, 4), of an
**unsupported** kind (5, 10, 15, 16), **stale** (14), **contradictory**
(17), or otherwise **insufficient or unauthentic** (11, 12, 13).
`VERIFIER_ERROR` is none of these: it is the validator failing, and says
nothing about the evidence.

### 5a. What an `evidence_ref` must resolve to (revised 2026-12-11, issue #31)

Until this revision an `evidence_ref` passed if any entry in the
manifest's session carried that hash. That accepted evidence the AI
layer wrote itself (an unsigned `evidence_item` appended over the same
socket), and evidence about a different device. An `evidence_ref` is now
accepted only if it resolves to the gate's own record of an execution on
the asserted device. Every one of these must hold, and each failure has
its own code:

1. **It is a `gate_execution` entry in the asserted device's own gate
   session** — `gate-enforce:<device>`, as the node stores it. The type is
   daemon-reserved: no socket client can append one.
2. **It authenticates.** The entry hashes, its K_chain HMAC verifies, and
   on a node with chain signing enabled its Ed25519 signature verifies
   under that node's signing key. The retained body hashes to the entry's
   commitment.
3. **Its authenticated body names the asserted device.** The session name
   is a routing label; the body's `device` is what the gate recorded and
   what the hash, HMAC and signature cover. Both must agree with the
   assertion.
4. **It executed**: `executed` is `true` and `executed_reported` is `true`.
5. **Its `classified_tier` is `GREEN` or `YELLOW`**, and the kind fits
   the claim: `state_read` needs a read (GREEN); `state_change` and
   `config_change` need a change (YELLOW).
5a. **It succeeded**: `success` is `true`.
6. **It is fresh**: its chain timestamp is no more than
   `VALIDATOR_EVIDENCE_FRESHNESS_SEC` (300 s) before the validation, and
   not after it. The window is a compile-time constant; there is no
   runtime setting.

### 5b. Learning what to cite: the execution receipt

A socket client cannot read chain.db, so an `execute` request may set
`"evidence_receipt": true` (a strict JSON boolean; any other value
rejects the request). The O-Node then sends two frames instead of one:

1. the usual response, byte-for-byte what a request without the field
   gets (a signed observation, or a 4-byte error);
2. a signed observation of type `VIRP_OBS_EXECUTION_RECEIPT` (`0x13`)
   whose payload is JSON:

```json
{"recorded": true, "artifact_type": "gate_execution",
 "session_id": "gate-enforce:r1", "sequence": 7,
 "artifact_hash": "<64-hex>", "chain_entry_hash": "<64-hex>"}
```

or `{"recorded": false}` when the request wrote no execution record (the
command was refused, failed before dispatch, or was an approved apply,
whose closer is an `outcome` record). The second frame is always sent
when asked for, so framing never depends on the outcome. A request that
does not set the field gets exactly the one frame it always has.

`artifact_hash` is the value to put in `evidence_ref` and
`tool_call_refs`. The receipt is a pointer, not a verdict: it is issued
for a record of an execution that did not run, too, and the validator
re-checks the cited record itself (section 5a) whatever the receipt
said. `api.validator.execute_with_receipt()` implements the client side.

Consequences for the AI layer:

- Cite the `artifact_hash` of the `gate_execution` record. A registered
  `observation`, `evidence_item`, `fed_*` entry or `gate_intent` is not
  accepted as evidence, signed or not.
- One turn may cite executions on several devices; each assertion is
  resolved in its own device's session.
- Validate promptly. Evidence from an execution more than five minutes
  old is refused; re-run the read.
- Kind is checked by gate tier only. The validator does not check that
  the particular command is relevant to the particular claim (any
  successful read on the device supports any `state_read` about it), and
  an approved RED apply is not acceptable evidence under rule 5.

WARN is reserved for two cases:

| Condition | violation |
|-----------|-----------|
| `state_read` with `evidence_ref: null` | `NO_EVIDENCE_STATE_READ` (per assertion) |
| `assertions: []` | `NO_CLAIMS_CHECKED` (turn) |

Everything else is either PASS or BLOCK.

### 5c. Verdicts (semantics version 2)

`decision` says what to do; `verdict` says what was established.

| `verdict` | `decision` | Meaning |
|-----------|------------|---------|
| `evidence_bound` | pass | every declared claim is bound to appropriate evidence (section 5a) |
| `no_claims_checked` | warn | the manifest declared nothing; nothing was checked |
| `unevidenced_claims` | warn | nothing refuted, but a `state_read` cited no evidence |
| `unsupported_claims` | block | a claim's evidence is missing, wrong, stale, contradictory or insufficient |
| `invalid_turn` | block | manifest missing/malformed/too large, or prose hash mismatch |
| `verifier_failed` | block | the validator could not complete; not a finding about the evidence |

**Compatibility.** The `decision`, `turn_violation` and `assertions`
fields are unchanged in shape, so a pre-v2 client still parses a
response. Two behaviours changed for it: an empty-assertion turn is now
`warn` (was `pass`), and per-assertion codes 10–19 exist. A client must
read `verdict_version` and refuse a version it does not implement;
`api/validator` does, and treats a response with no `verdict_version` as
`legacy_unversioned`, never as v2. The canonical decision record now
starts with `"v":2` and includes the verdict, so v2 decision hashes are
not comparable with earlier ones.

**Unverified responses.** A decision whose observation signature the
client did not check establishes nothing. `api/validator` reports it as
`effective_verdict == "unverified_response"`, `evidence_bound` is false,
and `attach_banner` labels the text `UNVERIFIED`. The only unlabelled
outcome is a signature-checked `evidence_bound`.

### 5d. Capacity

Limits are defined together in `include/virp_validator.h`. In short: the
whole request (prose + manifest) must fit the 131,072-byte request frame
or it is refused with `VIRP_ERR_MESSAGE_TOO_LARGE` before parsing; up to
1,024 assertions and 512 `tool_call_refs` are parsed; every parsed
assertion is evaluated, committed and answered. A turn that is accepted
is never partially processed.

---

## 6. Response format (what the client receives)

The O-Node returns a signed VIRP OBSERVATION (`obs_type =
VIRP_OBS_VALIDATION_DECISION = 0x10`) whose payload is UTF-8 JSON:

```json
{
  "verdict_version": 2,
  "verdict": "evidence_bound",
  "guarantee": "evidence_binding_only",
  "prose_verified": false,
  "claims_checked": 2,
  "claims_bound": 1,
  "decision": "pass" | "warn" | "block",
  "turn_violation": 0,
  "chain_sequence": 42,
  "chain_entry_hash": "<64-hex>",
  "artifact_hash":    "<64-hex>",
  "assertions": [
    {"decision": "pass", "violation": 0},
    {"decision": "warn", "violation": 1}
  ]
}
```

- The outer observation is signed by the O-Key. CT 210 can verify
  using the same bridge used for any other O-Node response; without
  a bridge, CT 210 still has chain.db as the durable tamper-evident
  record.

- On BLOCK, `attach_banner` returns banner-only. Prose is suppressed by
  the library. Callers that need to surface blocked prose for audit or
  debugging must explicitly opt in with `allow_blocked_prose=True`.
  Fail-closed is the default.

- `chain_sequence` and `chain_entry_hash` point at the row the
  validator just wrote under `artifact_type = "validation"`. An
  auditor can replay the chain and reproduce the decision from
  `artifact_hash`, which is SHA-256 of the canonical decision JSON.

- `turn_violation == 0` means the rollup was not triggered by a
  turn-wide issue (prose hash, manifest missing/malformed). If the
  rollup is BLOCK but `turn_violation == 0`, the cause is the
  first per-assertion BLOCK — the banner helper in
  `api/validator/__init__.py` does this fallback.

---

## 7. Non-goals (explicit)

- **The validator does not parse prose beyond re-hashing it.** No
  regex matching, no NER, no semantic analysis. The AI layer's
  structured assertion list is the only input the validator uses to
  reason about content.

- **The validator is not a replacement for the CT 210 Observation
  Gate.** Pass 1 (device reference check) and Pass 2 (content
  fidelity) on CT 210 continue to run. The validator is an
  out-of-band second check with a different — and stronger — trust
  boundary.

- **The validator does not store prose.** Only `prose_hash` lands in
  chain.db. The prose bytes themselves are logged on CT 210 only; the
  hash is the pointer across the boundary.

- **The validator does not introduce a second chain key.** Decisions
  are committed using the existing `K_chain`, as
  `artifact_type = "validation"`. No new table.

---

## 8. References

- Library implementation: `src/virp_validator.c`, `include/virp_validator.h`
- Unit tests: `tests/test_validator.c` — real chain.db, no mocks
- O-Node dispatcher: `ONODE_ACTION_VALIDATE_TURN` case in `src/virp_onode.c`
- Client: `api/validator/__init__.py`
- Chain schema: `src/virp_chain.c` (`chain_entries` CREATE TABLE)
