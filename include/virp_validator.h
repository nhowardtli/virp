/*
 * Copyright (c) 2026 Third Level IT LLC. All rights reserved.
 * VIRP — Response Validator
 *
 * Out-of-band verification of AI-layer prose against chain.db.
 * Runs on CT 211 (O-Node side). The AI layer on CT 210 cannot write
 * chain.db or forge artifact_hash values, which is the only trust
 * boundary this component relies on.
 *
 * Inputs per turn:
 *   - Manifest JSON sidecar (assertions + tool_call_refs + prose_hash)
 *   - The prose bytes the AI layer is about to emit
 *
 * Outputs:
 *   - A decision (PASS / WARN / BLOCK) plus per-assertion reasons
 *   - A "validation" artifact committed to chain.db so the check is
 *     itself tamper-evident
 *
 * A missing or malformed manifest fails closed to BLOCK. This is not
 * a suggestion — callers must not treat it as recoverable.
 *
 * See docs/VALIDATOR-MANIFEST-CONTRACT.md for the manifest schema
 * and the AI-layer-side obligations.
 */

#ifndef VIRP_VALIDATOR_H
#define VIRP_VALIDATOR_H

#include "virp.h"
#include "virp_chain.h"

/* =========================================================================
 * Limits
 *
 * All sized for stack allocation. No dynamic allocation in the hot path.
 * ========================================================================= */

/*
 * CAPACITY CONTRACT (review finding 4). One turn passes through six
 * stages and each has a bound; they are stated together because a limit
 * one stage advertises and the next cannot carry is a failure AFTER work
 * was done, which is the worst place for one.
 *
 *   request frame   ONODE_MAX_REQUEST_SIZE (131072 bytes) for the whole
 *                   validate_turn request: prose + manifest. THIS is the
 *                   binding limit on the socket: a manifest of maximal
 *                   assertions with long device names does not fit, and is
 *                   refused with VIRP_ERR_MESSAGE_TOO_LARGE before a byte
 *                   of it is parsed.
 *   parse           at most VALIDATOR_MAX_ASSERTIONS assertions and
 *                   VALIDATOR_MAX_TOOL_CALL_REFS refs; more is a committed
 *                   MANIFEST_TOO_LARGE block with no per-assertion results.
 *   evaluate        every parsed assertion (fixed arrays below).
 *   canonical form  heap buffer sized from the assertion count by
 *                   VALIDATOR_CANONICAL_BOUND(); never a fixed size.
 *   durable record  the decision's SHA-256 only, so storage does not grow
 *                   with the turn.
 *   response        VALIDATOR_RESPONSE_BOUND bytes of JSON, which must fit
 *                   one v1 observation payload (checked at compile time in
 *                   src/virp_onode.c).
 *
 * So: any manifest the request frame can carry and the parser accepts is
 * evaluated, committed and answered in full.
 */
#define VALIDATOR_MAX_ASSERTIONS        1024
#define VALIDATOR_MAX_TOOL_CALL_REFS    512
#define VALIDATOR_DEVICE_MAX            64
#define VALIDATOR_HASH_HEX_LEN          64      /* SHA-256 hex, no NUL */
#define VALIDATOR_CLAIM_TYPE_MAX        32
#define VALIDATOR_SESSION_ID_MAX        64      /* mirrors virp_chain_entry_t */

/* Worst-case canonical-decision bytes for n assertions: a fixed preamble
 * (session id, decision, prose hash) plus, per assertion, the device name
 * and under 96 bytes of fixed keys, claim type, decision and code. */
#define VALIDATOR_CANONICAL_PREAMBLE    384
#define VALIDATOR_CANONICAL_PER         (VALIDATOR_DEVICE_MAX + 96)
#define VALIDATOR_CANONICAL_BOUND(n) \
    (VALIDATOR_CANONICAL_PREAMBLE + (size_t)(n) * VALIDATOR_CANONICAL_PER)

/* Worst-case validate_turn response JSON: envelope plus one
 * ,{"decision":"block","violation":NN} object per assertion — 36 bytes,
 * rounded up. (This was 64, which put the worst case for 1,024
 * assertions at 66,048 bytes: more than a v1 observation's 16-bit
 * payload length can describe.) */
#define VALIDATOR_RESPONSE_ENVELOPE     512
#define VALIDATOR_RESPONSE_PER          40
#define VALIDATOR_RESPONSE_BOUND \
    (VALIDATOR_RESPONSE_ENVELOPE + \
     VALIDATOR_MAX_ASSERTIONS * VALIDATOR_RESPONSE_PER)

/* =========================================================================
 * Claim types
 *
 * state_read    — AI asserts current device state (BGP peer up, route X,
 *                 interface counter Y). Missing evidence is a WARN.
 * state_change  — AI asserts a runtime change occurred (interface toggled,
 *                 adjacency flapped). Missing evidence is a BLOCK.
 * config_change — AI asserts configuration was modified. Missing evidence
 *                 is a BLOCK.
 * unknown       — parser could not map the string. Always BLOCK.
 * ========================================================================= */

typedef enum {
    VALIDATOR_CLAIM_UNKNOWN       = 0,
    VALIDATOR_CLAIM_STATE_READ    = 1,
    VALIDATOR_CLAIM_STATE_CHANGE  = 2,
    VALIDATOR_CLAIM_CONFIG_CHANGE = 3
} validator_claim_type_t;

/* =========================================================================
 * Decision and violation codes
 *
 * Decision precedence: BLOCK > WARN > PASS. A turn's rollup is the
 * strongest decision seen across all assertions and any turn-wide
 * violation (prose hash, manifest malformed).
 * ========================================================================= */

typedef enum {
    VALIDATOR_DECISION_PASS  = 0,
    VALIDATOR_DECISION_WARN  = 1,
    VALIDATOR_DECISION_BLOCK = 2
} validator_decision_t;

typedef enum {
    VALIDATOR_VIOLATION_NONE                    = 0,
    VALIDATOR_VIOLATION_NO_EVIDENCE_STATE_READ  = 1,  /* → WARN  */
    VALIDATOR_VIOLATION_NO_EVIDENCE_STATE_CHANGE= 2,  /* → BLOCK */
    VALIDATOR_VIOLATION_EVIDENCE_NOT_IN_TURN    = 3,  /* → BLOCK */
    VALIDATOR_VIOLATION_EVIDENCE_NOT_IN_CHAIN   = 4,  /* → BLOCK */
    VALIDATOR_VIOLATION_UNKNOWN_CLAIM_TYPE      = 5,  /* → BLOCK */
    VALIDATOR_VIOLATION_PROSE_HASH_MISMATCH     = 6,  /* → BLOCK (turn) */
    VALIDATOR_VIOLATION_MANIFEST_MALFORMED      = 7,  /* → BLOCK (turn) */
    VALIDATOR_VIOLATION_MANIFEST_TOO_LARGE      = 8,  /* → BLOCK (turn) */
    VALIDATOR_VIOLATION_MANIFEST_MISSING        = 9,  /* → BLOCK (turn) */

    /* Evidence binding (issue #31). evidence_ref is in the chain, but is
     * not a usable record of an execution on the claimed device. One code
     * per reason, so a BLOCK says which property failed. All → BLOCK. */
    VALIDATOR_VIOLATION_EVIDENCE_NOT_EXECUTION  = 10, /* not a gate_execution
                                                       * record, or one with
                                                       * no readable body   */
    VALIDATOR_VIOLATION_EVIDENCE_WRONG_DEVICE   = 11, /* an execution, but
                                                       * not on the claimed
                                                       * device             */
    VALIDATOR_VIOLATION_EVIDENCE_NOT_EXECUTED   = 12, /* recorded, but the
                                                       * command is not
                                                       * known to have run  */
    VALIDATOR_VIOLATION_EVIDENCE_BAD_SIGNATURE  = 13, /* entry or body does
                                                       * not authenticate   */
    VALIDATOR_VIOLATION_EVIDENCE_STALE          = 14, /* outside the
                                                       * freshness window   */
    VALIDATOR_VIOLATION_EVIDENCE_TIER           = 15, /* classified above
                                                       * YELLOW             */

    /* Verdict semantics v2 (review finding 3). */
    VALIDATOR_VIOLATION_EVIDENCE_KIND_MISMATCH  = 16, /* → BLOCK: a real,
                                                       * fresh execution of
                                                       * the wrong KIND for
                                                       * the claim (a read
                                                       * cited for a change,
                                                       * or the reverse)    */
    VALIDATOR_VIOLATION_EVIDENCE_COMMAND_FAILED = 17, /* → BLOCK: the command
                                                       * ran and the device
                                                       * reported failure:
                                                       * evidence AGAINST   */
    VALIDATOR_VIOLATION_NO_CLAIMS_CHECKED       = 18, /* → WARN (turn): the
                                                       * manifest asserted
                                                       * nothing, so nothing
                                                       * was checked        */
    VALIDATOR_VIOLATION_VERIFIER_ERROR          = 19  /* → BLOCK: the
                                                       * validator could not
                                                       * complete the check;
                                                       * says nothing about
                                                       * the evidence       */
} validator_violation_code_t;

/* =========================================================================
 * Verdict (semantics version 2)
 *
 * `decision` is what a caller should DO (deliver / deliver with a banner /
 * withhold). `verdict` is what was actually ESTABLISHED, and it is
 * deliberately narrow. The validator never reads prose beyond re-hashing
 * it, so no verdict is a statement that the prose is true. The strongest
 * one, EVIDENCE_BOUND, says exactly this: every claim the manifest
 * declared cites an authenticated, fresh, successful execution record of
 * the appropriate kind on the claimed device.
 *
 *   NO_CLAIMS_CHECKED   the manifest declared no claims. Nothing was
 *                       checked. Decision WARN, never PASS: a turn that
 *                       asserts nothing has not been verified, and before
 *                       v2 it came back "pass".
 *   EVIDENCE_BOUND      every declared claim is bound as described above.
 *                       Decision PASS.
 *   UNEVIDENCED_CLAIMS  no claim was refuted, but at least one state_read
 *                       claim cited no evidence. Decision WARN.
 *   UNSUPPORTED_CLAIMS  at least one claim's evidence is missing, wrong,
 *                       stale, contradictory or insufficient (the
 *                       per-assertion code says which). Decision BLOCK.
 *   INVALID_TURN        the turn itself is unusable: manifest missing,
 *                       malformed or too large, or the prose does not hash
 *                       to prose_hash. Decision BLOCK.
 *   VERIFIER_FAILED     the validator could not complete. Decision BLOCK.
 *                       Not a statement about the evidence.
 * ========================================================================= */

#define VALIDATOR_VERDICT_VERSION 2

typedef enum {
    VALIDATOR_VERDICT_INVALID_TURN       = 0,   /* zero-init is the safe one */
    VALIDATOR_VERDICT_NO_CLAIMS_CHECKED  = 1,
    VALIDATOR_VERDICT_EVIDENCE_BOUND     = 2,
    VALIDATOR_VERDICT_UNEVIDENCED_CLAIMS = 3,
    VALIDATOR_VERDICT_UNSUPPORTED_CLAIMS = 4,
    VALIDATOR_VERDICT_VERIFIER_FAILED    = 5
} validator_verdict_t;

/*
 * Freshness window for execution evidence, in seconds. An evidence_ref
 * must resolve to an execution whose chain timestamp is no older than
 * this and not in the future. Compile-time on purpose: a runtime knob is
 * a way to relax it.
 */
#define VALIDATOR_EVIDENCE_FRESHNESS_SEC 300

/* =========================================================================
 * Manifest — parsed form of the JSON sidecar
 * ========================================================================= */

typedef struct {
    char                     device[VALIDATOR_DEVICE_MAX];
    validator_claim_type_t   claim_type;
    bool                     has_evidence;                       /* false if JSON null or omitted */
    char                     evidence_ref[VALIDATOR_HASH_HEX_LEN + 1];
} validator_assertion_t;

typedef struct {
    char                   session_id[VALIDATOR_SESSION_ID_MAX];
    char                   prose_hash[VALIDATOR_HASH_HEX_LEN + 1];
    char                   tool_call_refs[VALIDATOR_MAX_TOOL_CALL_REFS]
                                          [VALIDATOR_HASH_HEX_LEN + 1];
    size_t                 tool_call_ref_count;
    validator_assertion_t  assertions[VALIDATOR_MAX_ASSERTIONS];
    size_t                 assertion_count;
} validator_manifest_t;

/* =========================================================================
 * Evaluation result
 * ========================================================================= */

typedef struct {
    validator_decision_t          decision;
    validator_violation_code_t    violation;
} validator_assertion_result_t;

typedef struct {
    validator_decision_t          decision;               /* rollup */
    validator_violation_code_t    turn_violation;         /* non-assertion-scoped */
    validator_verdict_t           verdict;                /* what was established */
    size_t                        claims_bound;           /* assertions that PASSed */
    validator_assertion_result_t  per_assertion[VALIDATOR_MAX_ASSERTIONS];
    size_t                        per_assertion_count;

    /* Populated by validator_commit_decision(); zeroed until then. */
    char                          chain_entry_hash[VALIDATOR_HASH_HEX_LEN + 1];
    int64_t                       chain_sequence;
    char                          artifact_hash[VALIDATOR_HASH_HEX_LEN + 1];
} validator_result_t;

/* =========================================================================
 * API
 * ========================================================================= */

/*
 * Parse a manifest JSON document.
 *
 * On success, *manifest is populated and VIRP_OK is returned.
 * On failure, *reason_out carries a VALIDATOR_VIOLATION_* code suitable
 * for constructing a fail-closed BLOCK decision upstream, and the
 * return value is a virp_error_t describing the structural problem.
 *
 * Accepts explicit `evidence_ref: null` and a missing evidence_ref key
 * (forward compat) — both set has_evidence=false.
 * Rejects non-hex evidence_ref, non-string device, >MAX_ASSERTIONS,
 * missing session_id, missing prose_hash, prose_hash not 64 hex chars.
 */
virp_error_t validator_parse_manifest(const char *json,
                                      size_t json_len,
                                      validator_manifest_t *manifest,
                                      validator_violation_code_t *reason_out);

/*
 * Evaluate a parsed manifest against chain.db plus the prose bytes.
 *
 * Recomputes SHA-256(prose) and compares to manifest->prose_hash.
 * For each assertion: checks evidence presence rules, membership in
 * tool_call_refs, and that evidence_ref resolves to an authenticated,
 * executed, GREEN/YELLOW, fresh gate_execution record in the asserted
 * device's own gate session (see the EVIDENCE_* violation codes).
 * manifest->session_id does not decide where evidence is looked for.
 *
 * Does NOT write to chain.db. Use validator_commit_decision to persist.
 */
virp_error_t validator_evaluate(virp_chain_state_t *chain,
                                const validator_manifest_t *manifest,
                                const char *prose,
                                size_t prose_len,
                                validator_result_t *result);

/*
 * validator_evaluate() with the clock supplied by the caller: now_ns is
 * wall-clock nanoseconds (CLOCK_REALTIME), the instant the freshness
 * window is measured from. validator_evaluate() and validator_run_turn()
 * always pass the real clock — nothing reachable from the socket can
 * choose this value. It exists so the freshness rule can be tested.
 */
virp_error_t validator_evaluate_at(virp_chain_state_t *chain,
                                   const validator_manifest_t *manifest,
                                   const char *prose,
                                   size_t prose_len,
                                   uint64_t now_ns,
                                   validator_result_t *result);

/*
 * Commit the decision as artifact_type="validation" on chain.db for
 * manifest->session_id. Populates result->chain_entry_hash,
 * result->chain_sequence, and result->artifact_hash.
 */
/* The session a decision for a turn naming `manifest_session` is recorded
 * under: "validation:<subject>" when the turn names one of the daemon's
 * native sessions (which it may cite but not write into), else the named
 * session itself. Base form, no epoch. 0 on success, -1 if it does not fit. */
int validator_decision_session(const char *manifest_session,
                               char *out, size_t out_len);

virp_error_t validator_commit_decision(virp_chain_state_t *chain,
                                       const validator_manifest_t *manifest,
                                       validator_result_t *result);

/*
 * Fail-closed convenience wrapper.
 *
 * Parses, evaluates, and commits in one call. If parsing fails, an
 * empty-manifest BLOCK decision with turn_violation set to the parse
 * reason is committed (with session_id = "unknown" if not recoverable).
 *
 * Callers that have no manifest at all should pass manifest_json = NULL
 * and manifest_json_len = 0; this records a MANIFEST_MISSING BLOCK.
 *
 * Requires a fallback_session_id for the case where the manifest is
 * unparseable — normally the on-wire session context. Must be non-NULL.
 */
virp_error_t validator_run_turn(virp_chain_state_t *chain,
                                const char *manifest_json,
                                size_t manifest_json_len,
                                const char *prose,
                                size_t prose_len,
                                const char *fallback_session_id,
                                validator_result_t *result);

/* Human-readable helpers for logging and banners. */
const char *validator_decision_str(validator_decision_t d);
const char *validator_violation_str(validator_violation_code_t v);
const char *validator_claim_type_str(validator_claim_type_t t);
const char *validator_verdict_str(validator_verdict_t v);

#endif /* VIRP_VALIDATOR_H */
