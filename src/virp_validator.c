/*
 * Copyright (c) 2026 Third Level IT LLC. All rights reserved.
 * VIRP — Response Validator implementation
 *
 * Fails closed on every ambiguous input. No fallbacks.
 */

#define _POSIX_C_SOURCE 199309L

#include "virp_validator.h"

#include "cJSON.h"

#include <openssl/sha.h>

#include <ctype.h>
#include <errno.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* =========================================================================
 * Internal helpers
 * ========================================================================= */

static bool is_hex64(const char *s)
{
    if (s == NULL) return false;
    for (size_t i = 0; i < VALIDATOR_HASH_HEX_LEN; i++) {
        char c = s[i];
        if (c == '\0') return false;
        bool ok = (c >= '0' && c <= '9') ||
                  (c >= 'a' && c <= 'f');
        if (!ok) return false;
    }
    return s[VALIDATOR_HASH_HEX_LEN] == '\0';
}

/* Device names and session IDs are restricted to a printable ASCII
 * subset that is safe to embed in JSON without escaping. This is a
 * policy choice; VIRP device identifiers already satisfy it. */
static bool is_safe_token(const char *s, size_t max_len)
{
    if (s == NULL || s[0] == '\0') return false;
    size_t i;
    for (i = 0; i < max_len; i++) {
        char c = s[i];
        if (c == '\0') return true;
        bool ok = (c >= 'A' && c <= 'Z') ||
                  (c >= 'a' && c <= 'z') ||
                  (c >= '0' && c <= '9') ||
                  c == '.' || c == '_' || c == '-';
        if (!ok) return false;
    }
    return false; /* not NUL-terminated within max_len */
}

/*
 * A manifest session_id is either a plain token (a session the AI layer
 * named itself) or one of the daemon's own native session names, base or
 * as-stored (issue #34). The native grammar is not restated here: it is
 * virp_chain_native_session_parse(), which reads the same table every
 * producer builds its names from, so a session the daemon can emit is a
 * session this accepts — by construction rather than by keeping two
 * character classes in step. Either way the result is free of quotes,
 * backslashes and control bytes, which is what lets it be embedded in
 * the canonical decision JSON unescaped.
 */
static bool is_session_id(const char *s)
{
    if (s == NULL) return false;
    if (is_safe_token(s, VALIDATOR_SESSION_ID_MAX)) return true;
    return virp_chain_native_session_parse(s, NULL);
}

static void sha256_hex(const unsigned char *data, size_t len, char out[VALIDATOR_HASH_HEX_LEN + 1])
{
    unsigned char digest[SHA256_DIGEST_LENGTH];
    SHA256(data, len, digest);
    for (int i = 0; i < SHA256_DIGEST_LENGTH; i++) {
        (void)snprintf(out + i * 2, 3, "%02x", digest[i]);
    }
    out[VALIDATOR_HASH_HEX_LEN] = '\0';
}

static validator_claim_type_t parse_claim_type(const char *s)
{
    if (s == NULL) return VALIDATOR_CLAIM_UNKNOWN;
    if (strcmp(s, "state_read") == 0)    return VALIDATOR_CLAIM_STATE_READ;
    if (strcmp(s, "state_change") == 0)  return VALIDATOR_CLAIM_STATE_CHANGE;
    if (strcmp(s, "config_change") == 0) return VALIDATOR_CLAIM_CONFIG_CHANGE;
    return VALIDATOR_CLAIM_UNKNOWN;
}

/* BLOCK > WARN > PASS */
static validator_decision_t decision_max(validator_decision_t a, validator_decision_t b)
{
    return (a > b) ? a : b;
}

/* =========================================================================
 * Human-readable helpers
 * ========================================================================= */

const char *validator_decision_str(validator_decision_t d)
{
    switch (d) {
        case VALIDATOR_DECISION_PASS:  return "pass";
        case VALIDATOR_DECISION_WARN:  return "warn";
        case VALIDATOR_DECISION_BLOCK: return "block";
    }
    return "unknown";
}

const char *validator_violation_str(validator_violation_code_t v)
{
    switch (v) {
        case VALIDATOR_VIOLATION_NONE:                     return "none";
        case VALIDATOR_VIOLATION_NO_EVIDENCE_STATE_READ:   return "no_evidence_state_read";
        case VALIDATOR_VIOLATION_NO_EVIDENCE_STATE_CHANGE: return "no_evidence_state_change";
        case VALIDATOR_VIOLATION_EVIDENCE_NOT_IN_TURN:     return "evidence_not_in_turn";
        case VALIDATOR_VIOLATION_EVIDENCE_NOT_IN_CHAIN:    return "evidence_not_in_chain";
        case VALIDATOR_VIOLATION_UNKNOWN_CLAIM_TYPE:       return "unknown_claim_type";
        case VALIDATOR_VIOLATION_PROSE_HASH_MISMATCH:      return "prose_hash_mismatch";
        case VALIDATOR_VIOLATION_MANIFEST_MALFORMED:       return "manifest_malformed";
        case VALIDATOR_VIOLATION_MANIFEST_TOO_LARGE:       return "manifest_too_large";
        case VALIDATOR_VIOLATION_MANIFEST_MISSING:         return "manifest_missing";
        case VALIDATOR_VIOLATION_EVIDENCE_NOT_EXECUTION:   return "evidence_not_execution";
        case VALIDATOR_VIOLATION_EVIDENCE_WRONG_DEVICE:    return "evidence_wrong_device";
        case VALIDATOR_VIOLATION_EVIDENCE_NOT_EXECUTED:    return "evidence_not_executed";
        case VALIDATOR_VIOLATION_EVIDENCE_BAD_SIGNATURE:   return "evidence_bad_signature";
        case VALIDATOR_VIOLATION_EVIDENCE_STALE:           return "evidence_stale";
        case VALIDATOR_VIOLATION_EVIDENCE_TIER:            return "evidence_tier";
        case VALIDATOR_VIOLATION_EVIDENCE_KIND_MISMATCH:   return "evidence_kind_mismatch";
        case VALIDATOR_VIOLATION_EVIDENCE_COMMAND_FAILED:  return "evidence_command_failed";
        case VALIDATOR_VIOLATION_NO_CLAIMS_CHECKED:        return "no_claims_checked";
        case VALIDATOR_VIOLATION_VERIFIER_ERROR:           return "verifier_error";
    }
    return "unknown";
}

const char *validator_verdict_str(validator_verdict_t v)
{
    switch (v) {
        case VALIDATOR_VERDICT_INVALID_TURN:       return "invalid_turn";
        case VALIDATOR_VERDICT_NO_CLAIMS_CHECKED:  return "no_claims_checked";
        case VALIDATOR_VERDICT_EVIDENCE_BOUND:     return "evidence_bound";
        case VALIDATOR_VERDICT_UNEVIDENCED_CLAIMS: return "unevidenced_claims";
        case VALIDATOR_VERDICT_UNSUPPORTED_CLAIMS: return "unsupported_claims";
        case VALIDATOR_VERDICT_VERIFIER_FAILED:    return "verifier_failed";
    }
    return "invalid_turn";
}

const char *validator_claim_type_str(validator_claim_type_t t)
{
    switch (t) {
        case VALIDATOR_CLAIM_STATE_READ:    return "state_read";
        case VALIDATOR_CLAIM_STATE_CHANGE:  return "state_change";
        case VALIDATOR_CLAIM_CONFIG_CHANGE: return "config_change";
        case VALIDATOR_CLAIM_UNKNOWN:       return "unknown";
    }
    return "unknown";
}

/* =========================================================================
 * Manifest parser
 * ========================================================================= */

static virp_error_t parse_tool_call_refs(const cJSON *arr, validator_manifest_t *m,
                                         validator_violation_code_t *reason_out)
{
    if (!cJSON_IsArray(arr)) {
        *reason_out = VALIDATOR_VIOLATION_MANIFEST_MALFORMED;
        return VIRP_ERR_INVALID_LENGTH;
    }
    size_t n = 0;
    const cJSON *item;
    cJSON_ArrayForEach(item, arr) {
        if (n >= VALIDATOR_MAX_TOOL_CALL_REFS) {
            *reason_out = VALIDATOR_VIOLATION_MANIFEST_TOO_LARGE;
            return VIRP_ERR_INVALID_LENGTH;
        }
        if (!cJSON_IsString(item) || !is_hex64(item->valuestring)) {
            *reason_out = VALIDATOR_VIOLATION_MANIFEST_MALFORMED;
            return VIRP_ERR_INVALID_LENGTH;
        }
        memcpy(m->tool_call_refs[n], item->valuestring, VALIDATOR_HASH_HEX_LEN + 1);
        n++;
    }
    m->tool_call_ref_count = n;
    return VIRP_OK;
}

static virp_error_t parse_one_assertion(const cJSON *obj, validator_assertion_t *a,
                                        validator_violation_code_t *reason_out)
{
    if (!cJSON_IsObject(obj)) {
        *reason_out = VALIDATOR_VIOLATION_MANIFEST_MALFORMED;
        return VIRP_ERR_INVALID_LENGTH;
    }

    const cJSON *dev = cJSON_GetObjectItemCaseSensitive(obj, "device");
    if (!cJSON_IsString(dev) || !is_safe_token(dev->valuestring, VALIDATOR_DEVICE_MAX)) {
        *reason_out = VALIDATOR_VIOLATION_MANIFEST_MALFORMED;
        return VIRP_ERR_INVALID_LENGTH;
    }
    (void)snprintf(a->device, sizeof(a->device), "%s", dev->valuestring);

    const cJSON *ct = cJSON_GetObjectItemCaseSensitive(obj, "claim_type");
    if (!cJSON_IsString(ct)) {
        *reason_out = VALIDATOR_VIOLATION_MANIFEST_MALFORMED;
        return VIRP_ERR_INVALID_LENGTH;
    }
    a->claim_type = parse_claim_type(ct->valuestring);
    /* UNKNOWN is not a parse error — it is evaluated to BLOCK later. */

    /* evidence_ref: missing key OR explicit null → has_evidence=false.
     * Any other type, or a non-hex string, is a parse error. */
    const cJSON *ev = cJSON_GetObjectItemCaseSensitive(obj, "evidence_ref");
    if (ev == NULL || cJSON_IsNull(ev)) {
        a->has_evidence = false;
        a->evidence_ref[0] = '\0';
    } else if (cJSON_IsString(ev)) {
        if (!is_hex64(ev->valuestring)) {
            *reason_out = VALIDATOR_VIOLATION_MANIFEST_MALFORMED;
            return VIRP_ERR_INVALID_LENGTH;
        }
        a->has_evidence = true;
        memcpy(a->evidence_ref, ev->valuestring, VALIDATOR_HASH_HEX_LEN + 1);
    } else {
        *reason_out = VALIDATOR_VIOLATION_MANIFEST_MALFORMED;
        return VIRP_ERR_INVALID_LENGTH;
    }

    return VIRP_OK;
}

virp_error_t validator_parse_manifest(const char *json,
                                      size_t json_len,
                                      validator_manifest_t *manifest,
                                      validator_violation_code_t *reason_out)
{
    if (manifest == NULL || reason_out == NULL) return VIRP_ERR_NULL_PTR;
    memset(manifest, 0, sizeof(*manifest));
    *reason_out = VALIDATOR_VIOLATION_NONE;

    if (json == NULL || json_len == 0) {
        *reason_out = VALIDATOR_VIOLATION_MANIFEST_MISSING;
        return VIRP_ERR_NULL_PTR;
    }

    cJSON *root = cJSON_ParseWithLength(json, json_len);
    if (root == NULL) {
        *reason_out = VALIDATOR_VIOLATION_MANIFEST_MALFORMED;
        return VIRP_ERR_INVALID_LENGTH;
    }

    virp_error_t err = VIRP_OK;

    const cJSON *sid = cJSON_GetObjectItemCaseSensitive(root, "session_id");
    if (!cJSON_IsString(sid) || !is_session_id(sid->valuestring)) {
        *reason_out = VALIDATOR_VIOLATION_MANIFEST_MALFORMED;
        err = VIRP_ERR_INVALID_LENGTH;
        goto out;
    }
    (void)snprintf(manifest->session_id, sizeof(manifest->session_id),
                   "%s", sid->valuestring);

    const cJSON *ph = cJSON_GetObjectItemCaseSensitive(root, "prose_hash");
    if (!cJSON_IsString(ph) || !is_hex64(ph->valuestring)) {
        *reason_out = VALIDATOR_VIOLATION_MANIFEST_MALFORMED;
        err = VIRP_ERR_INVALID_LENGTH;
        goto out;
    }
    memcpy(manifest->prose_hash, ph->valuestring, VALIDATOR_HASH_HEX_LEN + 1);

    const cJSON *refs = cJSON_GetObjectItemCaseSensitive(root, "tool_call_refs");
    if (refs == NULL) {
        manifest->tool_call_ref_count = 0;
    } else {
        err = parse_tool_call_refs(refs, manifest, reason_out);
        if (err != VIRP_OK) goto out;
    }

    const cJSON *asserts = cJSON_GetObjectItemCaseSensitive(root, "assertions");
    if (!cJSON_IsArray(asserts)) {
        *reason_out = VALIDATOR_VIOLATION_MANIFEST_MALFORMED;
        err = VIRP_ERR_INVALID_LENGTH;
        goto out;
    }

    size_t n = 0;
    const cJSON *it;
    cJSON_ArrayForEach(it, asserts) {
        if (n >= VALIDATOR_MAX_ASSERTIONS) {
            *reason_out = VALIDATOR_VIOLATION_MANIFEST_TOO_LARGE;
            err = VIRP_ERR_INVALID_LENGTH;
            goto out;
        }
        err = parse_one_assertion(it, &manifest->assertions[n], reason_out);
        if (err != VIRP_OK) goto out;
        n++;
    }
    manifest->assertion_count = n;

out:
    cJSON_Delete(root);
    return err;
}

/* =========================================================================
 * Evaluation
 * ========================================================================= */

static bool ref_in_turn(const validator_manifest_t *m, const char *hex)
{
    for (size_t i = 0; i < m->tool_call_ref_count; i++) {
        if (memcmp(m->tool_call_refs[i], hex, VALIDATOR_HASH_HEX_LEN + 1) == 0) {
            return true;
        }
    }
    return false;
}

/*
 * EVIDENCE BINDING (issue #31).
 *
 * An evidence_ref used to be accepted if ANY entry in the manifest's
 * session carried that artifact_hash. Existence is not evidence: a socket
 * client can append a hash-bound note of its own, and a real record about
 * one device said nothing about another. An evidence_ref is now accepted
 * only if it resolves to the gate's own record of an execution on the
 * claimed device, and every property is checked on authenticated bytes:
 *
 *   WHERE     the entry is in the claimed device's gate-enforce session,
 *             as this node stores it (epoch included);
 *   WHAT      its type is gate_execution — a type the daemon reserves, so
 *             no socket client can mint one;
 *   AUTHENTIC the entry hashes, its K_chain HMAC verifies, on a signing
 *             node its Ed25519 signature verifies, and the retained body
 *             hashes to the entry's commitment;
 *   WHO       the authenticated body names the claimed device. This, not
 *             the session name, is the device binding: the session name
 *             is a routing label, the body is what the gate recorded and
 *             what the hash, HMAC and signature cover;
 *   RAN       executed is true and the driver reported it;
 *   TIER      classified GREEN or YELLOW;
 *   WHEN      the entry's timestamp (inside the authenticated canonical
 *             form) is within VALIDATOR_EVIDENCE_FRESHNESS_SEC of now.
 *
 * Each failure has its own violation code. Anything that cannot be
 * determined — a database error, a truncated lookup, a missing key — is a
 * BLOCK, never a pass.
 */

#define VALIDATOR_EVIDENCE_TYPE    "gate_execution"
#define VALIDATOR_EVIDENCE_SCHEMA  "gate_execution/2"
#define VALIDATOR_MAX_COMMITMENTS  16

static validator_violation_code_t
check_execution_body(const char *body, const validator_assertion_t *a)
{
    cJSON *o = cJSON_Parse(body);
    if (o == NULL || !cJSON_IsObject(o)) {
        if (o) cJSON_Delete(o);
        return VALIDATOR_VIOLATION_EVIDENCE_NOT_EXECUTION;
    }
    validator_violation_code_t v = VALIDATOR_VIOLATION_NONE;

    const cJSON *schema = cJSON_GetObjectItemCaseSensitive(o, "schema");
    const cJSON *device = cJSON_GetObjectItemCaseSensitive(o, "device");
    const cJSON *exec   = cJSON_GetObjectItemCaseSensitive(o, "executed");
    const cJSON *rep    = cJSON_GetObjectItemCaseSensitive(o, "executed_reported");
    const cJSON *tier   = cJSON_GetObjectItemCaseSensitive(o, "classified_tier");

    if (!cJSON_IsString(schema) ||
        strcmp(schema->valuestring, VALIDATOR_EVIDENCE_SCHEMA) != 0) {
        v = VALIDATOR_VIOLATION_EVIDENCE_NOT_EXECUTION;
    } else if (!cJSON_IsString(device) ||
               strcmp(device->valuestring, a->device) != 0) {
        v = VALIDATOR_VIOLATION_EVIDENCE_WRONG_DEVICE;
    } else if (!cJSON_IsTrue(exec) || !cJSON_IsTrue(rep)) {
        /* Three-valued in the record: true, false (declared non-dispatch)
         * or null (disposition unknown). Only a reported true counts. */
        v = VALIDATOR_VIOLATION_EVIDENCE_NOT_EXECUTED;
    } else if (!cJSON_IsString(tier) ||
               (strcmp(tier->valuestring, "GREEN") != 0 &&
                strcmp(tier->valuestring, "YELLOW") != 0)) {
        v = VALIDATOR_VIOLATION_EVIDENCE_TIER;
    } else if (!cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(o, "success"))) {
        /* RESULT. The command reached the device and the device (or the
         * driver's reading of it) reported failure. That is evidence
         * AGAINST the claim, not an absence of evidence. */
        v = VALIDATOR_VIOLATION_EVIDENCE_COMMAND_FAILED;
    } else {
        /* KIND. The gate classifies read-only commands GREEN and
         * state-changing ones YELLOW; that classification is in the
         * authenticated record. A read shows state and proves no change
         * was made; a change shows something was sent and is not a
         * reading of the result. Each claim type is supported only by
         * the kind of operation that can establish it. */
        bool is_read = strcmp(tier->valuestring, "GREEN") == 0;
        bool wants_read = (a->claim_type == VALIDATOR_CLAIM_STATE_READ);
        if (is_read != wants_read)
            v = VALIDATOR_VIOLATION_EVIDENCE_KIND_MISMATCH;
    }
    cJSON_Delete(o);
    return v;
}

static validator_violation_code_t
resolve_evidence(virp_chain_state_t *chain, const validator_manifest_t *m,
                 const validator_assertion_t *a, uint64_t now_ns)
{
    /* The one session real evidence for this device can live in. */
    char want[VALIDATOR_SESSION_ID_MAX];
    if (virp_chain_native_session_stored_name(chain,
            VIRP_NATIVE_SESSION_GATE_ENFORCE, a->device,
            want, sizeof(want)) != VIRP_OK)
        return VALIDATOR_VIOLATION_EVIDENCE_WRONG_DEVICE;

    /* The device's own session is searched first and gate_execution
     * records are reported first, so neither the record being looked for
     * nor the fact that one exists on another device can be crowded out
     * of the result by look-alike commitments elsewhere. (No socket
     * client can add to the gate_execution count: the type is reserved.) */
    const char *sessions[2] = { want, m->session_id };
    virp_chain_ref_t refs[VALIDATOR_MAX_COMMITMENTS];
    size_t n = 0;
    bool truncated = false;
    if (virp_chain_find_commitments(chain, a->evidence_ref,
                                    VALIDATOR_EVIDENCE_TYPE, sessions, 2,
                                    refs, VALIDATOR_MAX_COMMITMENTS,
                                    &n, &truncated) != VIRP_OK)
        /* The lookup itself failed. That is the validator being unable
         * to check, not the evidence being absent. */
        return VALIDATOR_VIOLATION_VERIFIER_ERROR;
    if (n == 0)
        return VALIDATOR_VIOLATION_EVIDENCE_NOT_IN_CHAIN;

    const virp_chain_ref_t *hit = NULL;
    bool execution_elsewhere = false;
    for (size_t i = 0; i < n; i++) {
        if (strcmp(refs[i].artifact_type, VALIDATOR_EVIDENCE_TYPE) != 0)
            continue;
        if (strcmp(refs[i].session_id, want) == 0) {
            if (hit == NULL) hit = &refs[i];
        } else {
            execution_elsewhere = true;
        }
    }
    if (hit == NULL)
        return execution_elsewhere ? VALIDATOR_VIOLATION_EVIDENCE_WRONG_DEVICE
                                   : VALIDATOR_VIOLATION_EVIDENCE_NOT_EXECUTION;

    virp_chain_entry_t entry;
    char *body = NULL;
    virp_chain_entry_auth_t auth = VIRP_CHAIN_ENTRY_MISSING;
    virp_error_t aerr = virp_chain_authenticate_entry(chain, hit->session_id,
                                hit->sequence, &entry, &body, &auth);
    if (aerr == VIRP_ERR_KEY_NOT_LOADED)
        return VALIDATOR_VIOLATION_EVIDENCE_BAD_SIGNATURE;  /* cannot authenticate */
    if (aerr != VIRP_OK)
        return VALIDATOR_VIOLATION_VERIFIER_ERROR;
    if (auth == VIRP_CHAIN_ENTRY_BODY_ABSENT)
        return VALIDATOR_VIOLATION_EVIDENCE_NOT_EXECUTION;
    if (auth != VIRP_CHAIN_ENTRY_AUTHENTIC || body == NULL) {
        free(body);
        return VALIDATOR_VIOLATION_EVIDENCE_BAD_SIGNATURE;
    }
    /* Re-check on the authenticated entry, not on the lookup row. */
    if (strcmp(entry.artifact_type, VALIDATOR_EVIDENCE_TYPE) != 0 ||
        strcmp(entry.session_id, want) != 0 ||
        memcmp(entry.artifact_hash, a->evidence_ref,
               VALIDATOR_HASH_HEX_LEN + 1) != 0) {
        free(body);
        return VALIDATOR_VIOLATION_EVIDENCE_BAD_SIGNATURE;
    }

    validator_violation_code_t v = check_execution_body(body, a);
    free(body);
    if (v != VALIDATOR_VIOLATION_NONE)
        return v;

    const uint64_t window_ns =
        (uint64_t)VALIDATOR_EVIDENCE_FRESHNESS_SEC * 1000000000ULL;
    if (entry.timestamp_ns > now_ns ||
        now_ns - entry.timestamp_ns > window_ns)
        return VALIDATOR_VIOLATION_EVIDENCE_STALE;

    return VALIDATOR_VIOLATION_NONE;
}

static void evaluate_assertion(virp_chain_state_t *chain,
                               const validator_manifest_t *m,
                               const validator_assertion_t *a,
                               uint64_t now_ns,
                               validator_assertion_result_t *r)
{
    r->decision  = VALIDATOR_DECISION_PASS;
    r->violation = VALIDATOR_VIOLATION_NONE;

    if (a->claim_type == VALIDATOR_CLAIM_UNKNOWN) {
        r->decision  = VALIDATOR_DECISION_BLOCK;
        r->violation = VALIDATOR_VIOLATION_UNKNOWN_CLAIM_TYPE;
        return;
    }

    if (!a->has_evidence) {
        if (a->claim_type == VALIDATOR_CLAIM_STATE_READ) {
            r->decision  = VALIDATOR_DECISION_WARN;
            r->violation = VALIDATOR_VIOLATION_NO_EVIDENCE_STATE_READ;
        } else {
            r->decision  = VALIDATOR_DECISION_BLOCK;
            r->violation = VALIDATOR_VIOLATION_NO_EVIDENCE_STATE_CHANGE;
        }
        return;
    }

    if (!ref_in_turn(m, a->evidence_ref)) {
        r->decision  = VALIDATOR_DECISION_BLOCK;
        r->violation = VALIDATOR_VIOLATION_EVIDENCE_NOT_IN_TURN;
        return;
    }

    validator_violation_code_t v = resolve_evidence(chain, m, a, now_ns);
    if (v != VALIDATOR_VIOLATION_NONE) {
        r->decision  = VALIDATOR_DECISION_BLOCK;
        r->violation = v;
    }
}

static uint64_t wall_now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

virp_error_t validator_evaluate(virp_chain_state_t *chain,
                                const validator_manifest_t *manifest,
                                const char *prose,
                                size_t prose_len,
                                validator_result_t *result)
{
    return validator_evaluate_at(chain, manifest, prose, prose_len,
                                 wall_now_ns(), result);
}

virp_error_t validator_evaluate_at(virp_chain_state_t *chain,
                                   const validator_manifest_t *manifest,
                                   const char *prose,
                                   size_t prose_len,
                                   uint64_t now_ns,
                                   validator_result_t *result)
{
    if (chain == NULL || manifest == NULL || result == NULL) return VIRP_ERR_NULL_PTR;
    if (prose == NULL && prose_len != 0) return VIRP_ERR_NULL_PTR;

    memset(result, 0, sizeof(*result));
    result->chain_sequence = -1;

    validator_decision_t roll = VALIDATOR_DECISION_PASS;

    /* Prose hash check — turn-wide. */
    char computed[VALIDATOR_HASH_HEX_LEN + 1];
    sha256_hex((const unsigned char *)(prose ? prose : ""), prose_len, computed);
    if (memcmp(computed, manifest->prose_hash, VALIDATOR_HASH_HEX_LEN + 1) != 0) {
        result->turn_violation = VALIDATOR_VIOLATION_PROSE_HASH_MISMATCH;
        roll = decision_max(roll, VALIDATOR_DECISION_BLOCK);
    }

    /* Per-assertion. */
    result->per_assertion_count = manifest->assertion_count;
    for (size_t i = 0; i < manifest->assertion_count; i++) {
        evaluate_assertion(chain, manifest, &manifest->assertions[i],
                           now_ns, &result->per_assertion[i]);
        roll = decision_max(roll, result->per_assertion[i].decision);
    }

    /* VERDICT (semantics v2): what was established, separately from what
     * to do about it. Strongest finding first. */
    bool any_block = false, any_warn = false, any_verifier = false;
    result->claims_bound = 0;
    for (size_t i = 0; i < result->per_assertion_count; i++) {
        const validator_assertion_result_t *ar = &result->per_assertion[i];
        if (ar->violation == VALIDATOR_VIOLATION_VERIFIER_ERROR) any_verifier = true;
        if (ar->decision == VALIDATOR_DECISION_BLOCK) any_block = true;
        else if (ar->decision == VALIDATOR_DECISION_WARN) any_warn = true;
        else result->claims_bound++;
    }
    if (result->turn_violation != VALIDATOR_VIOLATION_NONE) {
        result->verdict = VALIDATOR_VERDICT_INVALID_TURN;
    } else if (any_verifier) {
        result->verdict = VALIDATOR_VERDICT_VERIFIER_FAILED;
    } else if (any_block) {
        result->verdict = VALIDATOR_VERDICT_UNSUPPORTED_CLAIMS;
    } else if (any_warn) {
        result->verdict = VALIDATOR_VERDICT_UNEVIDENCED_CLAIMS;
    } else if (result->per_assertion_count == 0) {
        /* Nothing was asserted, so nothing was checked. Before v2 this
         * rolled up to PASS, which read as a verified turn. It is a WARN
         * with its own turn code: deliverable, and labelled unchecked. */
        result->verdict = VALIDATOR_VERDICT_NO_CLAIMS_CHECKED;
        result->turn_violation = VALIDATOR_VIOLATION_NO_CLAIMS_CHECKED;
        roll = decision_max(roll, VALIDATOR_DECISION_WARN);
    } else {
        result->verdict = VALIDATOR_VERDICT_EVIDENCE_BOUND;
    }

    result->decision = roll;
    return VIRP_OK;
}

/* =========================================================================
 * Commit
 * ========================================================================= */

/*
 * Build canonical JSON describing the decision. Deterministic byte-for-byte
 * given the same inputs — this is what gets SHA-256'd to produce the
 * artifact_hash that lands in chain.db. Assertion order is the order
 * the AI layer declared them, which is also the order we evaluated them.
 */
static int build_canonical_decision(const validator_manifest_t *m,
                                    const validator_result_t *r,
                                    char *buf, size_t buf_len)
{
    int off = 0;
    int w = snprintf(buf, buf_len,
        "{\"v\":%d,"
        "\"session_id\":\"%s\","
        "\"decision\":\"%s\","
        "\"verdict\":\"%s\","
        "\"turn_violation\":%d,"
        "\"prose_hash\":\"%s\","
        "\"assertions\":[",
        VALIDATOR_VERDICT_VERSION,
        m->session_id,
        validator_decision_str(r->decision),
        validator_verdict_str(r->verdict),
        (int)r->turn_violation,
        m->prose_hash);
    if (w < 0 || (size_t)w >= buf_len) return -1;
    off = w;

    for (size_t i = 0; i < r->per_assertion_count; i++) {
        const validator_assertion_t *a = &m->assertions[i];
        const validator_assertion_result_t *ar = &r->per_assertion[i];
        w = snprintf(buf + off, buf_len - (size_t)off,
            "%s{\"device\":\"%s\","
            "\"claim_type\":\"%s\","
            "\"decision\":\"%s\","
            "\"violation\":%d}",
            (i == 0) ? "" : ",",
            a->device,
            validator_claim_type_str(a->claim_type),
            validator_decision_str(ar->decision),
            (int)ar->violation);
        if (w < 0 || (size_t)w >= buf_len - (size_t)off) return -1;
        off += w;
    }

    w = snprintf(buf + off, buf_len - (size_t)off, "]}");
    if (w < 0 || (size_t)w >= buf_len - (size_t)off) return -1;
    off += w;
    return off;
}

/* Can this node record a decision under `sid`? A native session name
 * carrying an epoch names a session only the node running THAT epoch
 * writes; any other epoch (or an epoch on a node that has none) is a
 * session this node cannot append to. */
static bool session_writable(const virp_chain_state_t *chain, const char *sid)
{
    virp_native_session_parts_t parts;
    if (!virp_chain_native_session_parse(sid, &parts))
        return true;                    /* a plain token: caller's own */
    if (parts.epoch[0] == '\0')
        return true;                    /* base name: append scopes it */
    return chain->native_epoch[0] != '\0' &&
           strcmp(parts.epoch, chain->native_epoch) == 0;
}

/*
 * WHERE THE DECISION IS RECORDED (issue #34 x security review M5).
 *
 * A manifest may NAME any session the daemon writes — "gate-enforce:SW3"
 * is where the executions it cites live, and #34 requires that name be
 * accepted. Naming a session is not permission to write into it: the
 * daemon's own sessions hold the daemon's record of what it refused and
 * executed, and a `validation` entry there is a caller-triggered record
 * interleaved with the gate's (M5).
 *
 * So a turn that names a native session has its decision recorded under
 * "validation:<subject>" — a daemon session of its own, same subject —
 * and never under the session it named. The canonical decision still
 * carries the manifest's session_id, so the record says what was named.
 * A plain token is the caller's own session and is written as named.
 * The base name is produced (no epoch): the append path adds this node's
 * epoch itself.
 */
int validator_decision_session(const char *manifest_session,
                               char *out, size_t out_len)
{
    if (!manifest_session || !out || out_len == 0) return -1;
    virp_native_session_parts_t parts;
    int w;
    if (virp_chain_native_session_parse(manifest_session, &parts))
        w = virp_chain_native_session_name(VIRP_NATIVE_SESSION_VALIDATION,
                                           parts.subject, out, out_len);
    else
        w = snprintf(out, out_len, "%s", manifest_session);
    return (w < 0 || (size_t)w >= out_len) ? -1 : 0;
}

virp_error_t validator_commit_decision(virp_chain_state_t *chain,
                                       const validator_manifest_t *manifest,
                                       validator_result_t *result)
{
    if (chain == NULL || manifest == NULL || result == NULL) return VIRP_ERR_NULL_PTR;

    /* Never strip a foreign epoch and write under our own: that would
     * record the decision in a session the manifest did not name. */
    if (!session_writable(chain, manifest->session_id))
        return VIRP_ERR_INVALID_LENGTH;

    /* Canonical JSON, sized from the number of assertions actually being
     * committed (review finding 4: this was a fixed 8 KiB buffer, so a
     * turn the parser accepted and the evaluator judged failed here).
     * Bounded: the count cannot exceed VALIDATOR_MAX_ASSERTIONS. An
     * allocation failure commits nothing and reports an error — never a
     * decision the chain does not hold. */
    if (result->per_assertion_count > VALIDATOR_MAX_ASSERTIONS)
        return VIRP_ERR_INVALID_LENGTH;
    size_t cap = VALIDATOR_CANONICAL_BOUND(result->per_assertion_count);
    char *canonical = malloc(cap);
    if (canonical == NULL) return VIRP_ERR_BUFFER_TOO_SMALL;
    int n = build_canonical_decision(manifest, result, canonical, cap);
    if (n < 0) { free(canonical); return VIRP_ERR_BUFFER_TOO_SMALL; }

    sha256_hex((const unsigned char *)canonical, (size_t)n, result->artifact_hash);
    free(canonical);

    char artifact_id[64];
    (void)snprintf(artifact_id, sizeof(artifact_id),
                   "val-%.16s", result->artifact_hash);

    char commit_session[VALIDATOR_SESSION_ID_MAX];
    if (validator_decision_session(manifest->session_id, commit_session,
                                   sizeof(commit_session)) != 0)
        return VIRP_ERR_INVALID_LENGTH;

    virp_chain_entry_t entry;
    virp_error_t err = virp_chain_append(chain,
                                         commit_session,
                                         "validation",
                                         artifact_id,
                                         result->artifact_hash,
                                         &entry);
    if (err != VIRP_OK) return err;

    memcpy(result->chain_entry_hash, entry.chain_entry_hash,
           sizeof(result->chain_entry_hash));
    result->chain_sequence = entry.sequence;
    return VIRP_OK;
}

/* =========================================================================
 * Fail-closed convenience wrapper
 * ========================================================================= */

virp_error_t validator_run_turn(virp_chain_state_t *chain,
                                const char *manifest_json,
                                size_t manifest_json_len,
                                const char *prose,
                                size_t prose_len,
                                const char *fallback_session_id,
                                validator_result_t *result)
{
    if (chain == NULL || result == NULL || fallback_session_id == NULL) {
        return VIRP_ERR_NULL_PTR;
    }

    validator_manifest_t manifest;
    validator_violation_code_t reason = VALIDATOR_VIOLATION_NONE;
    virp_error_t perr = validator_parse_manifest(manifest_json, manifest_json_len,
                                                  &manifest, &reason);
    /* A well-formed name this node cannot write the decision to — a
     * native session carrying an epoch that is not this node's current
     * one — is refused here, as a malformed manifest, rather than left to
     * fail at commit with no decision recorded at all. */
    if (perr == VIRP_OK && !session_writable(chain, manifest.session_id)) {
        reason = VALIDATOR_VIOLATION_MANIFEST_MALFORMED;
        perr = VIRP_ERR_INVALID_LENGTH;
    }
    if (perr != VIRP_OK) {
        memset(result, 0, sizeof(*result));
        result->chain_sequence  = -1;
        result->decision        = VALIDATOR_DECISION_BLOCK;
        result->turn_violation  = (reason != VALIDATOR_VIOLATION_NONE)
                                  ? reason
                                  : VALIDATOR_VIOLATION_MANIFEST_MALFORMED;

        /* Manifest may not have given us a session_id. Fall back. */
        (void)snprintf(manifest.session_id, sizeof(manifest.session_id),
                       "%s", fallback_session_id);
        (void)snprintf(manifest.prose_hash, sizeof(manifest.prose_hash),
                       "%064d", 0);
        manifest.assertion_count     = 0;
        manifest.tool_call_ref_count = 0;
        return validator_commit_decision(chain, &manifest, result);
    }

    virp_error_t eerr = validator_evaluate(chain, &manifest, prose, prose_len, result);
    if (eerr != VIRP_OK) return eerr;

    return validator_commit_decision(chain, &manifest, result);
}
