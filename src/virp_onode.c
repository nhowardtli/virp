/*
 * Copyright (c) 2026 Third Level IT LLC. All rights reserved.
 * VIRP — Verified Infrastructure Response Protocol
 * O-Node Daemon Implementation
 *
 * This process holds the O-Key and is the ONLY entity that can
 * produce signed observations. It listens on a Unix domain socket,
 * accepts requests, executes commands on devices through drivers,
 * and returns signed VIRP OBSERVATION messages.
 *
 * The R-Node (AI) talks to this process. It never touches SSH.
 * It never touches the O-Key. Channel separation is enforced
 * by process isolation.
 */

#define _POSIX_C_SOURCE 200809L
#define _GNU_SOURCE   /* struct ucred (SO_PEERCRED) */

#include "virp_onode.h"
#include "virp_fault_inject.h"

#include "virp_message.h"
#include "virp_handshake.h"
#include "virp_transcript.h"
#include "virp_context.h"
#include "virp_validator.h"
#include "virp_scrub.h"          /* scrub-at-capture (S-1) — before sign */
#include <stddef.h>               /* offsetof */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <time.h>
#include <signal.h>
#include <errno.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/select.h>
#include <sys/eventfd.h>
#include <sys/file.h>            /* flock — single-instance lock */
#include <fcntl.h>
#include <poll.h>
#include <sys/stat.h>
#include <arpa/inet.h>
#include <pthread.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include "cJSON.h"
#include "virp_approval.h"
#include "virp_body_filter.h"

/* Legacy encoder stages v3 bodies locally; evidence retains v3 identity. */
static _Thread_local bool execute_wrapping_v3;

/* CLOCK_MONOTONIC in milliseconds — every deadline, budget and rate
 * window in this file is measured on it, so a wall-clock step can
 * neither stretch nor collapse one. Defined with the socket framing. */
static int64_t onode_monotonic_ms(void);

/* =========================================================================
 * JSON Request Parsing
 *
 * cJSON (vendored at src/third_party/cJSON.{c,h}, v1.7.18, MIT) is the
 * sole parser. The hand-rolled strstr-based extractor that used to
 * live here had multiple soundness bugs (key matching inside string
 * values, lossy \u handling, silent surrogate replacement) and was
 * deleted once DUAL_PARSE logged zero disagreements for 48h.
 *
 * All request fields go through cJSON_GetObjectItemCaseSensitive on
 * the root object — never a substring search — so a notes field like
 * "notes":"\"action\":\"shutdown\"" cannot trigger an action. Integer
 * fields that feed into unsigned receiver types (supported_channels,
 * sequence numbers, expires_at_ns) are range-checked: negatives and
 * values above the receiver's max are rejected outright.
 *
 * Both ingress parsers start at onode_parse_root_object() (security
 * review M1): the whole frame payload must be one JSON object and
 * nothing else, of exactly the declared length, with no root key
 * repeated.
 * ========================================================================= */

typedef struct {
    onode_action_t  action;
    char            device[64];
    char            command[1024];
    int32_t         obs_version;            /* 1 = legacy O-Key, 2 = session-bound */
    bool            evidence_receipt;       /* execute only: also return a
                                             * signed EXECUTION_RECEIPT frame
                                             * naming the gate_execution record
                                             * this request minted (opt-in) */
    char            proposal_id[VIRP_APPROVAL_ID_HEX_LEN + 1]; /* apply/approve ref */
    char            signature[2 * VIRP_APPROVER_SIG_SIZE + 1]; /* approval submit sig (hex) */
    char            key_id[VIRP_APPROVER_KEYID_HEX + 1];       /* approval submit key_id */
    /* Chain fields (Primitive 6) */
    char            session_id[64];
    char            artifact_type[16];
    char            artifact_id[128];
    char            artifact_hash[65];
    char            artifact_content[VIRP_CHAIN_OBSERVATION_CONTENT_MAX + 1]; /* Raw payload for artifact store */
    int64_t         from_sequence;
    int64_t         to_sequence;
    int64_t         limit;                  /* list_sessions: rows wanted (0 = default) */
    /* Intent fields (durable intent store) */
    char            intent_id[128];
    char            intent_hash[65];
    char            confidence[16];
    int64_t         expires_at_ns;
    int32_t         max_commands;
    char            intent_json[4096];      /* Canonical JSON */
    char            proposed_actions[2048];  /* JSON array */
    char            constraints[512];       /* JSON object */
    /* Handshake fields */
    char            client_id[64];
    char            client_nonce[17];       /* hex string (8 bytes = 16 hex chars) */
    char            server_nonce[17];
    char            versions[32];           /* comma-separated, e.g. "2,1" */
    char            algorithms[32];
    int64_t         supported_channels;
} onode_request_t;

/*
 * Extract a string-valued key from a JSON object.
 *
 * REJECT, NEVER TRUNCATE (HAM review 2026-09-06, item 10).
 *
 * This used to snprintf() into the caller's fixed buffer and return
 * success on overflow, so two distinct inputs became the same internal
 * string. session_id is char[64]: a 63-character id and a 64-character
 * id differing only in their last byte both arrived as the same 63
 * bytes, and everything downstream -- the chain entry, the artifact
 * store join, the policy decision -- saw one object where the caller
 * submitted two. That is the same parser-length divergence class as the
 * encoded-NUL fix below, arriving through a different door, and the
 * answer is the same: refuse the request rather than silently reshape
 * it.
 *
 * The check is at the HELPER, so every caller inherits it and nobody
 * has to remember. `out_len` includes the NUL, so a value of exactly
 * out_len-1 characters is the longest one that fits.
 *
 * KNOWN LEGACY SHAPE: artifact_type is char[16] and the indirect types
 * "comparator_verdict" (18) and "chainwalk_summary" (17) have always
 * reached the daemon TRUNCATED, as "comparator_verd" and
 * "chainwalk_summa". Those truncated spellings are what production
 * stores and they remain in the policy lists on both sides
 * (virp_chain_type_is_indirect, report/verify.py). What changes is that
 * a NEW append carrying the full name is now REJECTED instead of being
 * quietly renamed: autopilot/virp_autopilot.py, the only client that
 * sent the long form, now sends the alias explicitly. The width itself
 * is item 5 of docs/CANONICAL-FORMAT-WINDOW.md; it is not widened here.
 */
static bool json_extract_string_cjson(cJSON *root, const char *key,
                                       char *out, size_t out_len)
{
    cJSON *item = cJSON_GetObjectItemCaseSensitive(root, key);
    if (!cJSON_IsString(item) || item->valuestring == NULL) {
        out[0] = '\0';
        return false;
    }
    if (out_len == 0 || strlen(item->valuestring) >= out_len) {
        /* Over-length: refuse the value. parse_request turns this into a
         * refusal of the whole request for the chain fields; every other
         * optional field goes through json_extract_optional_string below,
         * which refuses the whole request as well (M2). */
        out[0] = '\0';
        return false;
    }
    snprintf(out, out_len, "%s", item->valuestring);
    return true;
}

/*
 * Extract an OPTIONAL string field. Three outcomes, and the caller must
 * tell them apart (security review M2):
 *
 *    0  absent, or JSON null — the field was not supplied; out is "".
 *    1  supplied and copied.
 *   -1  supplied but UNUSABLE — longer than the receiver, or not a
 *       string at all. The caller refuses the WHOLE request.
 *
 * json_extract_string_cjson above already refuses to truncate, but it
 * reports "over-length" and "absent" identically, and for every field
 * outside the chain trio the parser then carried on with an empty value.
 * So an intent_store whose constraints ran one byte over stored an
 * intent with NO constraints, a 17-character client_nonce became a
 * handshake with an all-zero nonce, and an over-long command was
 * answered "missing command". Dropping a field the caller supplied is
 * still reshaping the request — silently removing a constraint is worse
 * than truncating one. Reject, never truncate; and never quietly omit.
 *
 * A wrong-typed value ("constraints": {...}, "device": 7) is refused for
 * the same reason. JSON null is the one explicit way to say "no value"
 * and is treated as absent.
 */
static int json_extract_optional_string(cJSON *root, const char *key,
                                        char *out, size_t out_len)
{
    if (out_len) out[0] = '\0';
    cJSON *item = cJSON_GetObjectItemCaseSensitive(root, key);
    if (!item || cJSON_IsNull(item))
        return 0;
    if (!cJSON_IsString(item) || item->valuestring == NULL)
        return -1;
    if (out_len == 0 || strlen(item->valuestring) >= out_len)
        return -1;
    snprintf(out, out_len, "%s", item->valuestring);
    return 1;
}

/*
 * Decode a hex field that must be EXACTLY `want` bytes — a nonce, a
 * session id. virp_hex_decode() reports how many bytes it wrote and -1
 * on a bad digit, and it writes as it goes: a caller that ignores the
 * return (every handshake caller did, M2) is left with a buffer that is
 * part decoded, part whatever it was before. "abcd" as a 16-byte session
 * id decoded two bytes and left fourteen zeros; "zz" as a nonce decoded
 * nothing and the handshake proceeded on an all-zero nonce. Decodes into
 * a scratch buffer and copies only on an exact-length success, so `out`
 * is either the whole value or untouched.
 */
static bool hex_decode_exact(const char *hex, uint8_t *out, size_t want)
{
    uint8_t tmp[32];
    if (!hex || want == 0 || want > sizeof(tmp)) return false;
    if (strlen(hex) != 2 * want) return false;
    if (virp_hex_decode(hex, tmp, want) != (int)want) return false;
    memcpy(out, tmp, want);
    return true;
}

/*
 * Parse a comma-separated list of small decimal integers ("2,1") into
 * out[0..max). Strict: every token is 1-3 digits, 0..255, no blanks, no
 * signs, no empty tokens, and no more than `max` of them. The handshake
 * used strtok + atoi + a (uint8_t) cast here, so "x" was version 0,
 * "258" was version 2, and tokens past the array bound were dropped —
 * three quiet rewrites of what the client asked for. Returns the token
 * count, or -1 to refuse.
 */
static int parse_u8_csv(const char *s, uint8_t *out, int max)
{
    int n = 0;
    const char *p = s;
    if (!s || !*s) return -1;
    for (;;) {
        unsigned v = 0;
        int digits = 0;
        while (*p >= '0' && *p <= '9') {
            if (++digits > 3) return -1;
            v = v * 10 + (unsigned)(*p - '0');
            p++;
        }
        if (digits == 0 || v > 255) return -1;
        if (n >= max) return -1;
        out[n++] = (uint8_t)v;
        if (*p == '\0') return n;
        if (*p != ',') return -1;
        p++;
    }
}

/*
 * CANONICAL-STRING CONFORMANCE at the request boundary (HAM item 12).
 * The one validator lives in src/virp_chain.c, next to the canonicalizer
 * it protects; this is the ingress calling it, so a client learns its
 * request was refused rather than discovering later that the chain
 * recorded a different string than the one it sent.
 */
static bool onode_canonical_string_ok(const char *s)
{
    return virp_chain_canonical_string_ok(s);
}

/*
 * The typed-operation profile a device's driver declares, or NULL.
 *
 * Single resolver so the three places that bind a command to a hash —
 * the v2 observation header, the approval proposal, and the approval
 * verify/consume — cannot disagree about which hash a command is under.
 * If they disagreed, an approval issued under one derivation would fail
 * (or worse, succeed) against a command hashed under the other.
 *
 * The profile is a static driver DECLARATION; the command text is never
 * inspected to decide.
 */
/* TODO(scope: deliberate session): bind the driver/registry VERSION into
 * approvals and observations alongside the profile id, so an approval
 * cannot survive a table change that alters what an op id means.
 * See "out of scope" list, 2026-08-01. */
static const char *onode_typed_profile(onode_state_t *state, int dev_idx)
{
    if (!state || dev_idx < 0) return NULL;
    const virp_driver_t *drv =
        virp_driver_lookup(state->devices[dev_idx].vendor);
    return drv ? drv->typed_profile : NULL;
}

/*
 * The largest integer an IEEE-754 double represents exactly: 2^53.
 *
 * HAM review 2026-09-06, item 9. cJSON stores every number as a double.
 * Nanosecond timestamps are around 1.79e18, two orders of magnitude past
 * this, so the value is ALREADY WRONG by the time an extractor sees
 * `valuedouble`. Measured on the real parse path:
 *
 *     wire   1788722800424766173
 *     cJSON  1788722800424766208      (+35)
 *
 * THE RULE, stated in docs/EVIDENCE-INTEGERS.md and enforced here:
 * an evidence integer that may exceed 2^53 travels as a DECIMAL STRING.
 * A consumer accepts a string always, accepts a JSON number only when
 * the value is inside the safe range, and REJECTS a larger numeric
 * literal with an explicit failure rather than silently truncating it.
 *
 * The check cannot be on the decoded double alone -- precision is gone
 * by then -- but it does not need to be: any value outside the safe
 * range is refused whatever it decoded to, so a lossy literal can never
 * be accepted. `virp_approval.c` has always done the producing half of
 * this correctly (jadd_u64str / jget_u64str).
 */
#define ONODE_JSON_SAFE_INT_MAX  9007199254740992LL   /* 2^53 */

/*
 * The PRODUCING half of the rule above (security review M8): add an
 * evidence integer that may exceed 2^53 as a DECIMAL STRING.
 *
 * The daemon enforced the rule on what it read and broke it in what it
 * wrote. intent_ns (gate_intent bodies), emitted_ns (node_config bodies)
 * and approved_at_ns (the approval challenge and result payloads) all
 * went out through cJSON_AddNumberToObject((double)ns). A nanosecond
 * timestamp is about 1.79e18; a double carries 53 bits, so the value
 * written was the true one rounded to a multiple of 256 — and for
 * approved_at_ns that is a field the approver's signature covers
 * exactly, shown to the operator wrong. Same form as virp_approval.c's
 * jadd_u64str, which has always written the on-disk copy of
 * approved_at_ns this way.
 */
static bool json_add_u64_string(cJSON *o, const char *key, uint64_t v)
{
    char num[24];
    snprintf(num, sizeof(num), "%llu", (unsigned long long)v);
    return cJSON_AddStringToObject(o, key, num) != NULL;
}

/*
 * Extract a signed-integer-valued key.
 *
 * Accepts a decimal STRING (exact, the required form for any value that
 * may exceed 2^53) or a JSON number inside the exactly-representable
 * range. Returns false (leaving *out untouched) if absent, of another
 * type, non-integral, or numerically out of safe range.
 */
static bool json_extract_int64_cjson(cJSON *root, const char *key,
                                      int64_t *out)
{
    cJSON *item = cJSON_GetObjectItemCaseSensitive(root, key);

    if (cJSON_IsString(item) && item->valuestring && item->valuestring[0]) {
        errno = 0;
        char *end = NULL;
        long long v = strtoll(item->valuestring, &end, 10);
        if (errno != 0 || end == item->valuestring || *end != '\0')
            return false;
        *out = (int64_t)v;
        return true;
    }

    if (cJSON_IsNumber(item)) {
        double d = item->valuedouble;
        /*
         * STRICTLY inside the range, not up to it. cJSON has already
         * decoded the literal by the time we see it, so the check cannot
         * be on the raw token here -- but it does not have to be, given
         * a strict bound. The literal 2^53+1 decodes to exactly 2^53 and
         * is the ONE value that could sneak a lossy literal past a `<=`
         * test; every other integer above 2^53 rounds to something
         * strictly greater and is caught. Excluding 2^53 itself costs a
         * single representable value, which the rule says to send as a
         * decimal string anyway.
         *
         * NaN fails every comparison, so this rejects it too.
         */
        if (!(d > -(double)ONODE_JSON_SAFE_INT_MAX &&
              d < (double)ONODE_JSON_SAFE_INT_MAX))
            return false;             /* precision may be lost: REFUSE */
        if (d != (double)(int64_t)d)
            return false;             /* not an integer */
        *out = (int64_t)d;
        return true;
    }
    return false;
}

/*
 * Extract a non-negative integer bounded by [0, max]. Returns false
 * (without touching *out) if absent OR if the value is negative or
 * exceeds max. Use this for any field whose receiver is unsigned
 * (supported_channels, etc.) or a sequence number, so attacker-
 * controlled negatives never silently become huge uints.
 */
static bool json_extract_u64_bounded(cJSON *root, const char *key,
                                      uint64_t max, uint64_t *out)
{
    int64_t v = 0;
    if (!json_extract_int64_cjson(root, key, &v)) return false;
    if (v < 0) return false;
    if ((uint64_t)v > max) return false;
    *out = (uint64_t)v;
    return true;
}

/*
 * Reject a request whose JSON encodes an embedded NUL.
 *
 * THE DIVERGENCE. cJSON decodes \u0000 to a real zero byte and keeps
 * parsing (cJSON.c parse_string), so item->valuestring holds a string
 * whose C length stops at that byte while the JSON value continues past
 * it. Every extractor here copies with snprintf("%s"), which also stops
 * at the NUL. So
 *
 *     "pbs op=backup.version.read\u0000 op=backup.verify.run"
 *
 * arrives as ONE JSON value, is copied as `pbs op=backup.version.read`,
 * and the rest is discarded without a word — a submitted command and an
 * executed command that are not the same object. Classification,
 * hashing and the chain all see the truncated form.
 *
 * This is the fourth parser-length divergence found in this codebase, so
 * the check lives at the INGRESS BOUNDARY and covers every key of every
 * request, not just the driver that happened to expose it.
 *
 * The scan is deliberately syntactic and conservative: it looks for a
 * \u0000 escape in the raw request text, counting preceding backslashes
 * so an escaped backslash (\\u0000, a literal six-character string) is
 * not mistaken for one. It rejects the WHOLE request rather than
 * sanitizing a field, because a request that tries to smuggle a NUL is
 * not a request with one bad field.
 *
 * REJECT, never truncate — the same rule the separator policy follows.
 */
/* TODO(scope: deliberate session): migrate the typed-op interface to
 * (const uint8_t *, size_t) end to end. This NUL rejection closes the
 * live divergence at the boundary; it does not make the interface
 * length-aware, so a future caller that bypasses this ingress still
 * hands a bare const char* to the parser. See FIX 2, 2026-08-01. */
static bool json_has_nul_escape(const char *json)
{
    if (!json) return false;
    for (const char *p = json; *p; p++) {
        if (*p != 'u' || p == json) continue;

        /* count the run of backslashes immediately before this 'u' */
        size_t bs = 0;
        const char *q = p - 1;
        while (q >= json && *q == '\\') { bs++; if (q == json) break; q--; }
        if ((bs % 2) == 0) continue;          /* not an escape introducer */

        /*
         * A \u escape MUST be followed by exactly four hex digits.
         * Anything else is malformed JSON — and cJSON does not reject it,
         * it feeds the partial digits to parse_hex4 and writes the
         * result. `\u000 ` therefore decodes to codepoint 0, i.e. a real
         * NUL, and the value silently truncates there. Found by the
         * near-miss case in tests/test_ingress_nul.c, which was written
         * expecting cJSON to refuse it.
         *
         * So: refuse a malformed \u escape outright, and refuse a
         * well-formed one that encodes U+0000.
         */
        const char *h = p + 1;
        int digits = 0, value = 0;
        for (; digits < 4; digits++) {
            char c = h[digits];
            int v;
            if      (c >= '0' && c <= '9') v = c - '0';
            else if (c >= 'a' && c <= 'f') v = c - 'a' + 10;
            else if (c >= 'A' && c <= 'F') v = c - 'A' + 10;
            else break;
            value = (value << 4) | v;
        }
        if (digits < 4) return true;          /* malformed -> refuse */
        if (value == 0) return true;          /* U+0000     -> refuse */
    }
    return false;
}

/*
 * Parse a request frame into its root JSON object — the ONE structural
 * gate both ingress parsers (parse_request, parse_batch_commands) go
 * through, so they cannot disagree about what a well-formed request is.
 * Returns the root object (caller cJSON_Delete()s it) or NULL.
 *
 * Security review M1. Everything refused here is a way for the request
 * the daemon acts on to differ from the request that was sent:
 *
 *  - LENGTH. `len` is the payload length the frame header declared. A raw
 *    NUL byte inside it ends the C string early, so every strlen-based
 *    reader saw a shorter request than the frame carried and the tail
 *    was dropped without a word. Refused: the payload must be exactly
 *    `len` bytes of text.
 *  - WHOLE BUFFER. cJSON_Parse stops at the end of the first value and
 *    ignores whatever follows, so `{"action":"heartbeat"}{"action":
 *    "shutdown"}` was a valid heartbeat. cJSON_ParseWithLengthOpts with
 *    require_null_terminated accepts trailing whitespace and nothing
 *    else. (It wants the terminator counted in the length — hence len+1;
 *    json[len] is the NUL the caller wrote.)
 *  - ROOT OBJECT. A bare array or string parses but has no keys, which
 *    would bypass the action gate.
 *  - DUPLICATE ROOT KEYS. cJSON_GetObjectItemCaseSensitive returns the
 *    FIRST member of a name; Python's json, Go's encoding/json and most
 *    other readers keep the LAST. A request carrying a key twice is
 *    therefore two different requests depending on who reads it — the
 *    same first-vs-last split GATE 4 refuses in a fed_outcome. Refused
 *    outright rather than resolved either way.
 *  - MEMBER COUNT. The duplicate scan is quadratic, and the wire
 *    vocabulary is about forty keys; a root object with more members
 *    than ONODE_MAX_ROOT_KEYS is refused before the scan, so a 128 KiB
 *    frame of junk keys cannot buy a few hundred million comparisons.
 *
 * Also carries the encoded-NUL check (json_has_nul_escape), which used
 * to be repeated at the top of each parser.
 */
#define ONODE_MAX_ROOT_KEYS 64

static bool json_object_has_duplicate_keys(const cJSON *obj, int max_keys)
{
    int n = 0;
    for (const cJSON *a = obj->child; a; a = a->next) {
        if (++n > max_keys)
            return true;              /* too many to vouch for: refuse */
        if (!a->string)
            continue;
        for (const cJSON *b = a->next; b; b = b->next)
            if (b->string && strcmp(a->string, b->string) == 0)
                return true;
    }
    return false;
}

static cJSON *onode_parse_root_object(const char *json, size_t len,
                                      const char *what)
{
    if (!json) return NULL;

    if (memchr(json, '\0', len) != NULL) {
        fprintf(stderr, "[O-Node] %s carries a raw NUL byte inside its "
                        "declared length — refusing the whole request; the "
                        "bytes after it would have been dropped unread\n",
                what);
        return NULL;
    }

    /* Length divergence: refuse a request carrying an encoded NUL before
     * anything copies a field out of it. */
    if (json_has_nul_escape(json)) {
        fprintf(stderr, "[O-Node] %s contains an encoded NUL "
                        "(\\u0000) — refusing the whole request; a value "
                        "that continues past a NUL is not the value that "
                        "would be executed\n", what);
        return NULL;
    }

    cJSON *root = cJSON_ParseWithLengthOpts(json, len + 1, NULL, 1);
    if (!root) return NULL;
    if (!cJSON_IsObject(root) ||
        json_object_has_duplicate_keys(root, ONODE_MAX_ROOT_KEYS)) {
        cJSON_Delete(root);
        return NULL;
    }
    return root;
}

/*
 * The wire name ↔ action table — the ONE list parse_request and the
 * socket_uid_action_allow config loader both read, so the dispatch and
 * the policy can never disagree about what an action is called.
 */
static const struct { const char *name; onode_action_t action; }
ONODE_ACTION_NAMES[] = {
    { "execute",              ONODE_ACTION_EXECUTE },
    { "health",               ONODE_ACTION_HEALTH },
    { "heartbeat",            ONODE_ACTION_HEARTBEAT },
    { "list_devices",         ONODE_ACTION_LIST },
    { "list_fleet",           ONODE_ACTION_LIST_FLEET },
    { "list_sessions",        ONODE_ACTION_LIST_SESSIONS },
    { "sign_intent",          ONODE_ACTION_SIGN_INTENT },
    { "sign_outcome",         ONODE_ACTION_SIGN_OUTCOME },
    { "chain_append",         ONODE_ACTION_CHAIN_APPEND },
    { "chain_verify",         ONODE_ACTION_CHAIN_VERIFY },
    { "chain_verify_session", ONODE_ACTION_CHAIN_VERIFY_SESSION },
    { "intent_store",         ONODE_ACTION_INTENT_STORE },
    { "intent_get",           ONODE_ACTION_INTENT_GET },
    { "intent_execute",       ONODE_ACTION_INTENT_EXECUTE },
    { "batch_execute",        ONODE_ACTION_BATCH_EXECUTE },
    { "validate_turn",        ONODE_ACTION_VALIDATE_TURN },
    { "approval_challenge",   ONODE_ACTION_APPROVAL_CHALLENGE },
    { "approval_submit",      ONODE_ACTION_APPROVAL_SUBMIT },
    { "session_hello",        ONODE_ACTION_SESSION_HELLO },
    { "session_bind",         ONODE_ACTION_SESSION_BIND },
    { "session_close",        ONODE_ACTION_SESSION_CLOSE },
    { "shutdown",             ONODE_ACTION_SHUTDOWN },
};

onode_action_t onode_action_from_name(const char *name)
{
    if (!name) return (onode_action_t)0;
    for (size_t i = 0;
         i < sizeof(ONODE_ACTION_NAMES) / sizeof(ONODE_ACTION_NAMES[0]); i++)
        if (strcmp(name, ONODE_ACTION_NAMES[i].name) == 0)
            return ONODE_ACTION_NAMES[i].action;
    return (onode_action_t)0;
}

/* Reverse lookup for log lines. Never returns NULL. */
static const char *onode_action_name(onode_action_t action)
{
    for (size_t i = 0;
         i < sizeof(ONODE_ACTION_NAMES) / sizeof(ONODE_ACTION_NAMES[0]); i++)
        if (ONODE_ACTION_NAMES[i].action == action)
            return ONODE_ACTION_NAMES[i].name;
    return "unknown";
}

/* All daemon session access observes expiry while holding the same lock. */
static void onode_session_lock(onode_state_t *state)
{
    pthread_mutex_lock(&state->session_mutex);
    if (state->ctx) (void)virp_session_check_timeouts(state->ctx);
}

/*
 * `json_len` is the payload length the frame declared; json[json_len]
 * must be the terminating NUL (handle_client writes it). The length is
 * an argument, not a strlen(), on purpose: see onode_parse_root_object.
 */
/*
 * May `uid` use the session as it stands? (M19) Caller holds
 * session_mutex. True when nobody recorded ownership of the CURRENT
 * session generation — an unowned session, e.g. one a test bound on the
 * context directly — or when `uid` is the uid that bound it.
 */
static bool onode_session_usable_by(const onode_state_t *state, uid_t uid)
{
    if (!state->ctx || !state->session_owner_set)
        return true;
    if (state->session_owner_generation != state->ctx->session.generation)
        return true;              /* owner record is for an older session */
    return state->session_owner_uid == uid;
}

static bool parse_request(const char *json, size_t json_len,
                          onode_request_t *req)
{
    if (!json || !req) return false;

    memset(req, 0, sizeof(*req));

    /* Structural validation — whole buffer, exact length, root object,
     * no duplicate root keys, no encoded NUL (M1). */
    cJSON *root = onode_parse_root_object(json, json_len, "request");
    if (!root) return false;

    /* Action (required) */
    char action_str[32];
    if (!json_extract_string_cjson(root, "action", action_str, sizeof(action_str))) {
        cJSON_Delete(root);
        return false;
    }
    if (action_str[0] == '\0') { cJSON_Delete(root); return false; }

    req->action = onode_action_from_name(action_str);
    if ((int)req->action == 0) {
        cJSON_Delete(root);
        return false;
    }

#define EXTRACT_STR(key, dst, sz)  json_extract_string_cjson(root, key, dst, sz)
/* Optional field: absent is fine, present-but-unusable refuses the whole
 * request (M2) — see json_extract_optional_string. */
#define OPTIONAL_STR(key, dst, sz)                                        \
    do {                                                                  \
        if (json_extract_optional_string(root, key, dst, sz) < 0) {       \
            cJSON_Delete(root);                                           \
            return false;                                                 \
        }                                                                 \
    } while (0)

    /* Extract optional string fields */
    OPTIONAL_STR("device", req->device, sizeof(req->device));
    OPTIONAL_STR("command", req->command, sizeof(req->command));

    /* The device name is not just a lookup key (security review M3): it
     * is echoed into signed ERROR observations, into chain record bodies
     * and — for a refusal — into a chain SESSION ID. Hold it to the
     * canonical-string rule the chain itself enforces, here, so a name
     * the chain would refuse never gets as far as being looked up. */
    if (req->device[0] && !onode_canonical_string_ok(req->device)) {
        cJSON_Delete(root);
        return false;
    }

    /*
     * Approval reference for apply. If present it must be exactly the
     * 32-lowercase-hex proposal id — anything else rejects the request
     * outright (the value becomes a path component downstream, and a
     * malformed reference must never silently degrade to a plain
     * execute). Validated on the raw JSON value so truncation can never
     * disguise an over-long id.
     */
    {
        cJSON *pid = cJSON_GetObjectItemCaseSensitive(root, "proposal_id");
        if (pid) {
            if (!cJSON_IsString(pid) || !pid->valuestring ||
                strlen(pid->valuestring) != VIRP_APPROVAL_ID_HEX_LEN ||
                strspn(pid->valuestring, "0123456789abcdef")
                    != VIRP_APPROVAL_ID_HEX_LEN) {
                cJSON_Delete(root);
                return false;
            }
            snprintf(req->proposal_id, sizeof(req->proposal_id), "%s",
                     pid->valuestring);
        }
    }

    /* Approval submit: signature (128 hex) + key_id (32 hex). Strictly
     * validated on the raw value; a malformed field rejects the request. */
    {
        cJSON *sg = cJSON_GetObjectItemCaseSensitive(root, "signature");
        if (sg) {
            if (!cJSON_IsString(sg) || !sg->valuestring ||
                strlen(sg->valuestring) != 2 * VIRP_APPROVER_SIG_SIZE ||
                strspn(sg->valuestring, "0123456789abcdef")
                    != 2 * VIRP_APPROVER_SIG_SIZE) {
                cJSON_Delete(root);
                return false;
            }
            snprintf(req->signature, sizeof(req->signature), "%s",
                     sg->valuestring);
        }
        cJSON *kd = cJSON_GetObjectItemCaseSensitive(root, "key_id");
        if (kd) {
            if (!cJSON_IsString(kd) || !kd->valuestring ||
                strlen(kd->valuestring) != VIRP_APPROVER_KEYID_HEX ||
                strspn(kd->valuestring, "0123456789abcdef")
                    != VIRP_APPROVER_KEYID_HEX) {
                cJSON_Delete(root);
                return false;
            }
            snprintf(req->key_id, sizeof(req->key_id), "%s", kd->valuestring);
        }
    }

    /*
     * Observation version for execute/health. Absent → 1 (legacy
     * master-key signing, the compatibility default). Only 1 and 2 are
     * meaningful; anything else present-but-invalid rejects the request
     * so a client typo cannot silently downgrade to v1.
     */
    /*
     * Execution receipt opt-in (issue #34, gap 1). Strictly a JSON
     * boolean: anything else present rejects the request, so a client
     * that meant to ask for a receipt and misspelled the value does not
     * get a response it will misread as "no record was written".
     */
    req->evidence_receipt = false;
    {
        cJSON *er = cJSON_GetObjectItemCaseSensitive(root, "evidence_receipt");
        if (er) {
            if (!cJSON_IsBool(er)) { cJSON_Delete(root); return false; }
            req->evidence_receipt = cJSON_IsTrue(er);
        }
    }

    req->obs_version = 1;
    {
        uint64_t v = 0;
        if (json_extract_u64_bounded(root, "obs_version", 3, &v)) {
            if (v < 1) { cJSON_Delete(root); return false; }
            req->obs_version = (int32_t)v;
        } else if (cJSON_GetObjectItemCaseSensitive(root, "obs_version")) {
            cJSON_Delete(root);
            return false;
        }
    }

    /* Chain fields.
     *
     * These are the ingress for everything that reaches the canonical
     * object. Over-length is a REJECTION of the whole request (HAM item
     * 10) rather than a truncation, refused HERE so a client learns its
     * request was refused instead of discovering later that the chain
     * recorded a different string than the one it sent. Absent is fine:
     * these are optional for the actions that do not use them.
     */
    {
        /* Refused BEFORE the copy, on the raw value, so truncation can
         * never disguise a non-conformant string (HAM item 12). */
        static const char *const CANON_KEYS[] = {
            "session_id", "artifact_type", "artifact_id",
        };
        for (size_t i = 0; i < sizeof(CANON_KEYS)/sizeof(CANON_KEYS[0]); i++) {
            cJSON *it = cJSON_GetObjectItemCaseSensitive(root, CANON_KEYS[i]);
            if (!it) continue;
            if (!cJSON_IsString(it) || !it->valuestring ||
                !onode_canonical_string_ok(it->valuestring)) {
                cJSON_Delete(root);
                return false;
            }
        }
    }
    if (cJSON_GetObjectItemCaseSensitive(root, "session_id") &&
        !EXTRACT_STR("session_id", req->session_id,
                     sizeof(req->session_id))) {
        cJSON_Delete(root);
        return false;
    }
    if (cJSON_GetObjectItemCaseSensitive(root, "artifact_type") &&
        !EXTRACT_STR("artifact_type", req->artifact_type,
                     sizeof(req->artifact_type))) {
        cJSON_Delete(root);
        return false;
    }
    if (cJSON_GetObjectItemCaseSensitive(root, "artifact_id") &&
        !EXTRACT_STR("artifact_id", req->artifact_id,
                     sizeof(req->artifact_id))) {
        cJSON_Delete(root);
        return false;
    }
    if (cJSON_GetObjectItemCaseSensitive(root, "artifact_hash") &&
        (!EXTRACT_STR("artifact_hash", req->artifact_hash, sizeof(req->artifact_hash)) ||
         !virp_chain_artifact_hash_ok(req->artifact_hash))) {
        cJSON_Delete(root);
        return false;
    }
    if (cJSON_GetObjectItemCaseSensitive(root, "artifact_content") &&
        !EXTRACT_STR("artifact_content", req->artifact_content,
                     sizeof(req->artifact_content))) {
        cJSON_Delete(root);
        return false;
    }

    /* Only signed-observation types get the larger body budget. Their hash
     * and cryptographic gates still run before any append. */
    if (strlen(req->artifact_content) > VIRP_CHAIN_ARTIFACT_CONTENT_MAX &&
        strcmp(req->artifact_type, "observation") != 0 &&
        strcmp(req->artifact_type, "fed_observation") != 0) {
        cJSON_Delete(root);
        return false;
    }

    /*
     * Chain sequence numbers: negative values are meaningless and would
     * have wrapped to huge positives in any int64→uint context. Cap at
     * INT64_MAX so the stored int64_t can't round-trip to an invalid
     * state, and reject negatives outright.
     */
    {
        uint64_t v = 0;
        if (json_extract_u64_bounded(root, "from_sequence",
                                     (uint64_t)INT64_MAX, &v))
            req->from_sequence = (int64_t)v;
        else if (cJSON_GetObjectItemCaseSensitive(root, "from_sequence")) {
            /* Present but invalid (negative or non-number) — reject the
             * whole request rather than silently proceed with 0. */
            cJSON_Delete(root);
            return false;
        }
        if (json_extract_u64_bounded(root, "to_sequence",
                                     (uint64_t)INT64_MAX, &v))
            req->to_sequence = (int64_t)v;
        else if (cJSON_GetObjectItemCaseSensitive(root, "to_sequence")) {
            cJSON_Delete(root);
            return false;
        }
        /* list_sessions row cap: optional, non-negative, clamped in the
         * chain library. Same present-but-invalid rule as the sequences. */
        if (json_extract_u64_bounded(root, "limit",
                                     (uint64_t)VIRP_CHAIN_LIST_SESSIONS_MAX, &v))
            req->limit = (int64_t)v;
        else if (cJSON_GetObjectItemCaseSensitive(root, "limit")) {
            cJSON_Delete(root);
            return false;
        }
    }

    /* Intent fields */
    OPTIONAL_STR("intent_id", req->intent_id, sizeof(req->intent_id));
    OPTIONAL_STR("intent_hash", req->intent_hash, sizeof(req->intent_hash));
    OPTIONAL_STR("confidence", req->confidence, sizeof(req->confidence));
    {
        uint64_t v = 0;
        if (json_extract_u64_bounded(root, "expires_at_ns",
                                     (uint64_t)INT64_MAX, &v))
            req->expires_at_ns = (int64_t)v;
        else if (cJSON_GetObjectItemCaseSensitive(root, "expires_at_ns")) {
            cJSON_Delete(root);
            return false;
        }
    }
    {
        /* max_commands is a signed int32 so it tolerates the JSON
         * source being signed, but negative is nonsensical and the
         * value must fit an int32. Bound at INT32_MAX. */
        uint64_t v = 0;
        if (json_extract_u64_bounded(root, "max_commands",
                                     (uint64_t)INT32_MAX, &v))
            req->max_commands = (int32_t)v;
        else if (cJSON_GetObjectItemCaseSensitive(root, "max_commands")) {
            cJSON_Delete(root);
            return false;
        }
    }
    OPTIONAL_STR("intent_json", req->intent_json, sizeof(req->intent_json));
    OPTIONAL_STR("proposed_actions", req->proposed_actions,
                 sizeof(req->proposed_actions));
    OPTIONAL_STR("constraints", req->constraints, sizeof(req->constraints));

    /* Handshake fields. The nonces are sized for exactly 16 hex chars, so
     * anything longer is refused here; shorter or non-hex is refused
     * where they are decoded (hex_decode_exact, in the handshake cases). */
    OPTIONAL_STR("client_id", req->client_id, sizeof(req->client_id));
    OPTIONAL_STR("client_nonce", req->client_nonce, sizeof(req->client_nonce));
    OPTIONAL_STR("server_nonce", req->server_nonce, sizeof(req->server_nonce));
    OPTIONAL_STR("versions", req->versions, sizeof(req->versions));
    OPTIONAL_STR("algorithms", req->algorithms, sizeof(req->algorithms));

    /*
     * supported_channels is a bitmask that gets cast to uint32_t later
     * when building the SESSION_HELLO. Guarantee the cast is lossless
     * by bounding at UINT32_MAX and rejecting negatives here.
     */
    {
        uint64_t v = 0;
        if (json_extract_u64_bounded(root, "supported_channels",
                                     (uint64_t)UINT32_MAX, &v))
            req->supported_channels = (int64_t)v;
        else if (cJSON_GetObjectItemCaseSensitive(root, "supported_channels")) {
            cJSON_Delete(root);
            return false;
        }
    }

#undef EXTRACT_STR
#undef OPTIONAL_STR

    cJSON_Delete(root);
    return true;
}

/* =========================================================================
 * Sequence Number
 * ========================================================================= */

/* Write `value` to the sequence store durably: temp file, fsync, rename,
 * fsync of the directory. Either the old value or the new one survives a
 * crash, never a torn file. */
static bool seq_store_write(const char *path, uint32_t value)
{
    char tmp[sizeof(((onode_state_t *)0)->seq_store_path) + 8];
    int n = snprintf(tmp, sizeof(tmp), "%s.tmp", path);
    if (n < 0 || (size_t)n >= sizeof(tmp)) return false;

    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW,
                  0600);
    if (fd < 0) return false;
    char text[16];
    int len = snprintf(text, sizeof(text), "%u\n", value);
    bool ok = write(fd, text, (size_t)len) == (ssize_t)len && fsync(fd) == 0;
    if (close(fd) != 0) ok = false;
    if (!ok || rename(tmp, path) != 0) {
        unlink(tmp);
        return false;
    }
    /* Make the rename itself durable. */
    char dir[sizeof(tmp)];
    snprintf(dir, sizeof(dir), "%s", path);
    char *slash = strrchr(dir, '/');
    if (slash) {
        *(slash == dir ? slash + 1 : slash) = '\0';
        int dfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (dfd >= 0) { (void)fsync(dfd); close(dfd); }
    }
    return true;
}

virp_error_t onode_set_seq_store(onode_state_t *state, const char *path)
{
    if (!state || !path || !path[0])
        return VIRP_ERR_NULL_PTR;
    if (strlen(path) >= sizeof(state->seq_store_path))
        return VIRP_ERR_INVALID_LENGTH;

    uint32_t stored = 0;
    FILE *f = fopen(path, "r");
    if (f) {
        char text[32];
        size_t got = fread(text, 1, sizeof(text) - 1, f);
        fclose(f);
        text[got] = '\0';
        /* Digits and one trailing newline, nothing else: a file that is
         * not what this function writes is not a number to trust. */
        size_t digits = strspn(text, "0123456789");
        if (digits == 0 || digits > 10 ||
            (text[digits] != '\0' && strcmp(text + digits, "\n") != 0)) {
            fprintf(stderr, "[O-Node] sequence store %s is not a sequence "
                    "number — refusing to guess where the sequence was\n",
                    path);
            return VIRP_ERR_INVALID_TYPE;
        }
        unsigned long long v = strtoull(text, NULL, 10);
        if (v > UINT32_MAX) return VIRP_ERR_INVALID_TYPE;
        stored = (uint32_t)v;
    } else if (errno != ENOENT) {
        fprintf(stderr, "[O-Node] sequence store %s exists but cannot be "
                "read: %s\n", path, strerror(errno));
        return VIRP_ERR_CHAIN_DB;
    }

    /* Resume above everything the stored value could cover, and reserve
     * the next block before a single number is issued. */
    if (stored > UINT32_MAX - ONODE_SEQ_RESERVE_BLOCK) {
        fprintf(stderr, "[O-Node] sequence store %s is within one block of "
                "the 32-bit limit; the v1 sequence cannot continue\n", path);
        return VIRP_ERR_INVALID_LENGTH;
    }
    uint32_t reserve = stored + ONODE_SEQ_RESERVE_BLOCK;
    if (!seq_store_write(path, reserve)) {
        fprintf(stderr, "[O-Node] sequence store %s cannot be written: %s\n",
                path, strerror(errno));
        return VIRP_ERR_CHAIN_DB;
    }

    pthread_mutex_lock(&state->state_mutex);
    snprintf(state->seq_store_path, sizeof(state->seq_store_path), "%s", path);
    state->seq_num = stored;
    state->seq_reserved = reserve;
    state->seq_store_failed = false;
    pthread_mutex_unlock(&state->state_mutex);
    fprintf(stderr, "[O-Node] v1 sequence resumes above %u (store %s, "
            "reserved to %u)\n", stored, path, reserve);
    return VIRP_OK;
}

uint32_t onode_next_seq(onode_state_t *state)
{
    pthread_mutex_lock(&state->state_mutex);
    uint32_t seq = ++state->seq_num;
    /* Never issue a number the disk does not already cover (M20): extend
     * the durable reservation first. A failure cannot be reported from
     * here — callers are mid-signature — so it is logged once, loudly,
     * and retried on every later number; the sequence stays monotonic
     * for this run and the exposure is the next restart. */
    if (state->seq_store_path[0] && seq > state->seq_reserved) {
        uint32_t reserve = seq > UINT32_MAX - ONODE_SEQ_RESERVE_BLOCK
                         ? UINT32_MAX : seq + ONODE_SEQ_RESERVE_BLOCK;
        if (seq_store_write(state->seq_store_path, reserve)) {
            state->seq_reserved = reserve;
            state->seq_store_failed = false;
        } else if (!state->seq_store_failed) {
            state->seq_store_failed = true;
            fprintf(stderr, "[O-Node] ERROR: v1 sequence reservation could "
                    "not be written to %s (%s) — numbers issued from %u on "
                    "are NOT covered on disk and may be reused after a "
                    "restart\n", state->seq_store_path, strerror(errno),
                    seq);
        }
    }
    pthread_mutex_unlock(&state->state_mutex);
    return seq;
}

/*
 * Atomically increment observations_sent. Worker threads call this
 * from handle_client after every successful framed send. Must not be
 * inlined into caller code without state_mutex, otherwise concurrent
 * workers will lose increments.
 */
static inline void onode_inc_observations(onode_state_t *state)
{
    pthread_mutex_lock(&state->state_mutex);
    state->observations_sent++;
    pthread_mutex_unlock(&state->state_mutex);
}

/* =========================================================================
 * Device Lookup
 * ========================================================================= */

static int find_device(onode_state_t *state, const char *hostname)
{
    for (int i = 0; i < state->device_count; i++) {
        if (strcmp(state->devices[i].hostname, hostname) == 0)
            return i;
    }
    return -1;
}

static void drop_connection(onode_state_t *state, int dev_idx)
{
    pthread_mutex_lock(&state->conn_mutex);
    virp_conn_t *conn = state->connections[dev_idx];
    state->connections[dev_idx] = NULL;
    state->reconnect[dev_idx].last_read_success = 0;
    state->reconnect[dev_idx].read_generation++;

    /* Arm reconnect backoff — watchdog will pick this up */
    onode_reconnect_t *ri = &state->reconnect[dev_idx];
    if (ri->backoff_sec == 0)
        ri->backoff_sec = ONODE_RECONNECT_BACKOFF_INIT;
    ri->last_attempt = time(NULL);
    pthread_mutex_unlock(&state->conn_mutex);

    /* disconnect may block on SSH teardown — run outside the lock */
    if (conn) {
        const virp_driver_t *drv = virp_driver_lookup(state->devices[dev_idx].vendor);
        if (drv && drv->disconnect)
            drv->disconnect(conn);
    }

    fprintf(stderr, "[O-Node] Connection dropped: %s (backoff %ds)\n",
            state->devices[dev_idx].hostname, ri->backoff_sec);
}

static virp_conn_t *get_connection(onode_state_t *state, int dev_idx)
{
    pthread_mutex_lock(&state->conn_mutex);
    if (state->connections[dev_idx]) {
        virp_conn_t *conn = state->connections[dev_idx];
        pthread_mutex_unlock(&state->conn_mutex);
        return conn;
    }

    /* If watchdog is already reconnecting this device, don't double-connect */
    if (state->reconnect[dev_idx].reconnecting) {
        pthread_mutex_unlock(&state->conn_mutex);
        return NULL;
    }
    pthread_mutex_unlock(&state->conn_mutex);

    /* Lazy connect — may block, runs outside the lock */
    const virp_device_t *dev = &state->devices[dev_idx];
    const virp_driver_t *drv = virp_driver_lookup(dev->vendor);
    if (!drv) return NULL;

    virp_conn_t *new_conn = drv->connect(dev);

    /* Store result and track reconnect state */
    pthread_mutex_lock(&state->conn_mutex);
    onode_reconnect_t *ri = &state->reconnect[dev_idx];

    /* Another thread may have connected while we were blocked */
    if (state->connections[dev_idx]) {
        pthread_mutex_unlock(&state->conn_mutex);
        if (new_conn) {
            drv->disconnect(new_conn);
        }
        return state->connections[dev_idx];
    }

    state->connections[dev_idx] = new_conn;
    if (new_conn) {
        ri->backoff_sec = 0;
        ri->consecutive_fails = 0;
        ri->last_success = time(NULL);
    } else {
        ri->consecutive_fails++;
        ri->last_attempt = time(NULL);
        if (ri->backoff_sec == 0)
            ri->backoff_sec = ONODE_RECONNECT_BACKOFF_INIT;
    }
    pthread_mutex_unlock(&state->conn_mutex);

    return new_conn;
}

/* =========================================================================
 * Tier-Enforcement Gate (Phase B) — helpers
 *
 * The gate sits in onode_execute() between driver lookup and driver
 * execution. It classifies the command via the driver's optional
 * route_command() hook and compares the result to state->gate_max_tier.
 *
 * BLACK is refused UNCONDITIONALLY, in both modes — inexpressible is not
 * mode-dependent. For every other tier: SHADOW logs the decision and
 * proceeds; ENFORCE hard-rejects over-tier and UNCLASSIFIED commands.
 * ========================================================================= */

static const char *gate_tier_name(virp_trust_tier_t t)
{
    switch (t) {
    case VIRP_TIER_UNCLASSIFIED: return "UNCLASSIFIED";
    case VIRP_TIER_GREEN:        return "GREEN";
    case VIRP_TIER_YELLOW:       return "YELLOW";
    case VIRP_TIER_RED:          return "RED";
    case VIRP_TIER_BLACK:        return "BLACK";
    default:                     return "?";
    }
}

/*
 * Would this tier be blocked under max_tier? Fail closed on UNCLASSIFIED
 * (driver has no classifier table) and always block BLACK. Otherwise
 * order is GREEN(1) < YELLOW(2) < RED(3): block anything above the max.
 */
static bool gate_tier_blocks(virp_trust_tier_t tier, virp_trust_tier_t max_tier)
{
    if (tier == VIRP_TIER_UNCLASSIFIED) return true;
    /* BLACK cannot be authorized by a ceiling or an approval. */
    if (tier == VIRP_TIER_BLACK)        return true;
    return tier > max_tier;
}

/*
 * Effective ceiling for a specific connecting uid. An EXPLICIT per-uid
 * entry is authoritative in both directions (2026-09-15, see below): it
 * replaces the node-wide gate_max_tier whether it is tighter or looser.
 * A uid with no entry, and client_uid == (uid_t)-1 (an internal /
 * non-socket caller), get the node-wide ceiling unchanged. A ceiling is
 * always GREEN, YELLOW or RED — onode_set_uid_ceilings() refuses anything
 * else, so no entry can confer BLACK.
 */
static virp_trust_tier_t onode_effective_max_tier(const onode_state_t *state,
                                                  uid_t client_uid)
{
    virp_trust_tier_t eff = state->gate_max_tier;
    if (client_uid == (uid_t)-1) return eff;
    for (size_t i = 0; i < state->uid_ceiling_count; i++) {
        if (state->uid_ceiling_uids[i] == client_uid) {
            /* 2026-09-15: an EXPLICIT per-uid entry is authoritative in
             * both directions. Until now a looser entry never bound
             * ("only tightens"), which meant a seat written as RED on a
             * node whose node-wide ceiling is YELLOW silently got YELLOW —
             * found when the RED seat (uid 984) was added. The node-wide
             * ceiling remains the default for every uid WITHOUT an entry,
             * and the template's per-uid rows are policy the operator
             * wrote on purpose: honour them, and say which one decided
             * (onode_ceiling_source). BLACK is not a valid ceiling. */
            eff = state->uid_ceiling_tiers[i];
            break;
        }
    }
    return eff;
}

/*
 * Where the effective ceiling that onode_effective_max_tier() returned came
 * from, for the audit record. "per-uid" whenever this uid has an explicit
 * entry — tighter or looser than the node-wide ceiling, the entry is what
 * decided — and "node-wide" otherwise. Mirrors that helper's logic exactly
 * so the recorded source can never disagree with the recorded effective
 * ceiling.
 */
static const char *onode_ceiling_source(const onode_state_t *state,
                                        uid_t client_uid)
{
    if (client_uid == (uid_t)-1) return "node-wide";
    for (size_t i = 0; i < state->uid_ceiling_count; i++) {
        if (state->uid_ceiling_uids[i] == client_uid) {
            /* Mirrors onode_effective_max_tier: an explicit entry decides. */
            return "per-uid";
        }
    }
    return "node-wide";
}

/*
 * Classify a command via the driver's optional route_command() hook.
 * Drivers without a classifier (NULL hook) yield UNCLASSIFIED, which the
 * gate treats as block-worthy (fail closed).
 */
static virp_trust_tier_t gate_classify(const virp_driver_t *drv,
                                       const char *command)
{
    if (drv && drv->route_command)
        return drv->route_command(command);
    return VIRP_TIER_UNCLASSIFIED;
}

/*
 * The tier an OWNER-POLICY action is gated at: the stricter of what the
 * policy says and what the device's own driver says (security review H4).
 *
 * Policy mode used to take the policy's effect class as the tier and
 * never call the driver's classifier at all. The policy's closed grammar
 * decides WHO may ask for WHAT; it knows nothing about the device-side
 * tables — which guests are protected, which endpoints are destructive,
 * what a driver considers unapprovable. Those live in route_command(),
 * and skipping it meant a command the driver calls BLACK was gated as
 * whatever effect class the policy grammar gave it, with only the
 * driver's own execute() backstop (where one exists) behind it.
 *
 * Rules, in order:
 *   - driver BLACK is BLACK, unless this exact action is the typed
 *     reboot capability (virp_policy_reboot_permitted) — the one BLACK
 *     the owner policy can express. Then the policy tier stands. The
 *     capability is consulted under the same dispatch context the driver
 *     will see, so the gate and the driver backstop cannot disagree
 *     about whether this command is the permitted reboot.
 *   - driver UNCLASSIFIED is UNCLASSIFIED: a driver with no opinion is
 *     not a driver that agrees, and the gate fails closed on it.
 *   - otherwise the numerically higher of the two (GREEN < YELLOW < RED).
 *
 * The policy can therefore only ever be TIGHTENED by the driver, never
 * loosened: a policy verdict of RED stays RED whatever the driver says.
 */
static virp_trust_tier_t gate_policy_tier(const virp_driver_t *drv,
                                          const virp_policy_action_t *action)
{
    /* The policy side is the catalog's own tier (virp_policy_classify):
     * GREEN read, YELLOW change OR sensitive read (device configuration),
     * RED disruptive. Not re-derived from `effect`: that would rate a
     * sensitive read GREEN and drop the approval the catalog requires. */
    virp_trust_tier_t policy_tier = action->tier;
    virp_trust_tier_t drv_tier = gate_classify(drv, action->command);

    if (drv_tier == VIRP_TIER_BLACK) {
        virp_policy_dispatch_enter(action);
        bool reboot = virp_policy_reboot_permitted(action->command);
        virp_policy_dispatch_leave();
        return reboot ? policy_tier : VIRP_TIER_BLACK;
    }
    if (drv_tier == VIRP_TIER_UNCLASSIFIED)
        return VIRP_TIER_UNCLASSIFIED;
    return drv_tier > policy_tier ? drv_tier : policy_tier;
}

/*
 * Map a gate-computed tier to the value stamped on the observation header.
 *
 * Audit honesty (Snow): record the ACTUAL computed tier. GREEN/YELLOW/RED
 * AND UNCLASSIFIED all pass through unchanged, so a blocked or unclassified
 * op is NOT recorded in the chain as GREEN (the integrity gap this fixes).
 * UNCLASSIFIED is 0x00, which is a valid on-wire tier (virp_header_validate
 * accepts it; only BLACK and tier > RED are rejected).
 *
 * BLACK is the sole clamp: the protocol forbids BLACK on the wire
 * (virp_header_init / virp_header_validate reject 0xFF), so a BLACK-
 * classified op's observation cannot be built as BLACK. It is stamped RED —
 * the highest transmittable tier — which OVER-reports sensitivity and never
 * under-reports it, the safe direction for an audit record.
 *
 * Non-static so the hardening unit tests can assert this mapping directly.
 */
uint8_t gate_obs_tier(virp_trust_tier_t t)
{
    switch (t) {
    case VIRP_TIER_GREEN:
    case VIRP_TIER_YELLOW:
    case VIRP_TIER_RED:
    case VIRP_TIER_UNCLASSIFIED:
        return (uint8_t)t;
    case VIRP_TIER_BLACK:
    default:
        return VIRP_TIER_RED;
    }
}

/*
 * Log line for every signed ERROR observation. Errors must log AS errors:
 * before this existed, error paths logged nothing (or only a [GATE] line)
 * and several were built as DEVICE_OUTPUT observations, so the AI layer
 * rendered them as executed, change-logged output. executed=no is literal:
 * an ERROR observation is only emitted when the command did not run.
 */
static void log_error_obs(const char *device, virp_trust_tier_t tier,
                          const char *reason)
{
    fprintf(stderr, "[ERROR-OBS] device=%s tier=%s executed=no reason=\"%s\"\n",
            device, gate_tier_name(tier), reason);
}

/* SHA-256 → lowercase hex (65 bytes incl. NUL). Used to hash a gate
 * rejection record before persisting it to the trust chain.
 *
 * EVP_Digest's return is checked. It was not, so a failed digest (an
 * allocation failure inside OpenSSL, a provider that will not load)
 * left `md` uninitialized and this function returned 64 hex characters
 * of stack garbage — a well-formed "hash" of nothing. On failure `out`
 * is now the EMPTY string: every consumer either compares it to a real
 * hash (and fails) or hands it to the chain, whose artifact-hash check
 * refuses anything that is not 64 hex. Fail closed, without a return
 * value every one of the call sites would have to remember to test. */
static void gate_sha256_hex(const void *data, size_t len, char out[65])
{
    unsigned char md[32];
    unsigned int mdlen = 0;
    if (EVP_Digest(data, len, md, &mdlen, EVP_sha256(), NULL) != 1 ||
        mdlen != sizeof(md)) {
        out[0] = '\0';
        fprintf(stderr, "[O-Node] ERROR: SHA-256 digest failed; the "
                "record it was for will be refused, not stored under a "
                "wrong hash\n");
        return;
    }
    for (int i = 0; i < 32; i++)
        snprintf(out + i * 2, 3, "%02x", md[i]);
}

/*
 * Effective gate mode for a driver: its per-driver override if present in
 * gate_overrides, else gate_default_mode. Matched by driver name (drv->name).
 */
static onode_gate_mode_t gate_effective_mode(const onode_state_t *state,
                                             const char *driver_name)
{
    if (driver_name) {
        for (size_t i = 0; i < state->gate_overrides_count; i++) {
            if (strcmp(state->gate_overrides[i].driver, driver_name) == 0)
                return state->gate_overrides[i].mode;
        }
    }
    return state->gate_default_mode;
}

/* =========================================================================
 * O-Node Operations
 * ========================================================================= */

/*
 * Emit the OUTCOME chain entry for an approved apply, linking the
 * PROPOSAL and APPROVAL entries (by their chain entry hashes and by the
 * shared "approval:<device>" chain session).
 *
 * Returns the append's error (V39 item 1). It used to return void, which
 * is precisely how an approved apply could succeed on the device, fail to
 * chain its outcome, and still hand the caller an ordinary success. Every
 * caller must now treat a non-VIRP_OK return as unchained-execution: the
 * device may have acted and the ledger does not say so. The append itself
 * is unchanged — this is a reporting change, not a chain-format one.
 */
/* EVIDENCE-DEGRADED latch (Sep 1 review, 1.3). A closer append failed
 * after the device had acted; under evidence_required that is the one
 * durability gap the pre-execution intent cannot close, so the daemon
 * stops dispatching. Logged at error level. Idempotent. */
static void onode_mark_evidence_degraded(onode_state_t *state,
                                         const char *device_name,
                                         const char *what)
{
    if (!state->evidence_required)
        return;
    pthread_mutex_lock(&state->state_mutex);
    bool first = !state->evidence_degraded;
    state->evidence_degraded = true;
    pthread_mutex_unlock(&state->state_mutex);
    if (first)
        fprintf(stderr, "[GATE] ERROR: evidence-degraded — %s could not be "
                "chained for device=%s AFTER the device acted; refusing "
                "further executions until restart (the open intent must be "
                "reconciled against the target)\n", what, device_name);
}

static virp_error_t approval_emit_outcome(onode_state_t *state,
                                          const char *proposal_id,
                                          const virp_approval_rec_t *apr,
                                          const char *device_name,
                                          bool success,
                                          const virp_chain_entry_t *intent)
{
    if (!state->chain_enabled)
        return VIRP_OK;   /* no chain: nothing to fail, best-effort no-op */

    virp_proposal_rec_t prop;
    bool have_prop = state->approval_dir[0] &&
        virp_approval_load_proposal(state->approval_dir, proposal_id,
                                    &prop) == VIRP_OK;

    /* EVIDENCE LINK (Sep 1 review, Task 5): the gate_intent entry this
     * outcome closes, by its chain_entry_hash — the verifier finds the
     * closer by this exact "intent_entry_hash":"<hex>" token, so the
     * spelling here and in gate_emit_execution must stay identical.
     * null when the node ran with evidence_required=false. */
    char intent_json[80];
    if (intent)
        snprintf(intent_json, sizeof(intent_json), "\"%s\"",
                 intent->chain_entry_hash);
    else
        snprintf(intent_json, sizeof(intent_json), "null");

    char content[1024];
    snprintf(content, sizeof(content),
             "{\"proposal_id\":\"%s\",\"proposal_entry_hash\":\"%s\","
             "\"approval_entry_hash\":\"%s\",\"device\":\"%s\","
             "\"command_hash\":\"%s\",\"success\":%s,"
             "\"intent_entry_hash\":%s}",
             proposal_id,
             have_prop ? prop.chain_entry_hash : "",
             apr->chain_entry_hash,
             device_name, apr->command_hash,
             success ? "true" : "false",
             intent_json);

    char artifact_hash[65];
    gate_sha256_hex(content, strlen(content), artifact_hash);
    char artifact_id[64];
    snprintf(artifact_id, sizeof(artifact_id), "outcome:%s", proposal_id);
    char chain_session[96];
    virp_chain_native_session_name(VIRP_NATIVE_SESSION_APPROVAL, device_name,
                                   chain_session, sizeof(chain_session));

#ifdef VIRP_FAULT_INJECT
    /* LAB-ONLY (item 6): inject a closer-append failure after execution. */
    pthread_mutex_lock(&state->state_mutex);
    bool fail_once = state->evidence_fail_closer_once;
    state->evidence_fail_closer_once = false;
    pthread_mutex_unlock(&state->state_mutex);
    if (fail_once) {
        fprintf(stderr, "[GATE] FI outcome-append fault injected for "
                "proposal=%s — reporting outcome-chain failure\n",
                proposal_id);
        onode_mark_evidence_degraded(state, device_name, "outcome record");
        return VIRP_ERR_CHAIN_DB;
    }
#endif

    /* Entry and body commit in one transaction; the mid_outcome fault
     * point lives inside virp_chain_append_with_artifact() now, between
     * the two inserts, where dying must lose both records instead of
     * stranding a body-less entry. */
    virp_chain_entry_t ce;
    virp_error_t cerr = virp_chain_append_with_artifact(&state->chain,
                                          chain_session, "outcome",
                                          artifact_id, artifact_hash,
                                          content, &ce);
    if (cerr == VIRP_OK) {
        fprintf(stderr, "[GATE] outcome persisted: proposal=%s seq=%lld "
                "hash=%.16s success=%s\n", proposal_id,
                (long long)ce.sequence, ce.chain_entry_hash,
                success ? "true" : "false");
    } else {
        fprintf(stderr, "[GATE] outcome chain append+store failed: %s\n",
                virp_error_str(cerr));
        onode_mark_evidence_degraded(state, device_name, "outcome record");
    }
    return cerr;
}

/* =========================================================================
 * Auto-execution RECORD (2026-08-12)
 *
 * The counterpart to the gate_rejection write below. Until now the chain
 * was a complete record of what was REFUSED and a blank on what was
 * ALLOWED: a gate-permitted command executed on the device and its result
 * went back to the caller without ever being signed or chained. GREEN is
 * the one tier that executes with no human in the loop, so it is exactly
 * the tier where "what did the agent do, and what did the device return"
 * has to be captured.
 *
 * SCOPE: every execution the GATE admitted on its own — i.e. not via an
 * approval. An approved apply is already recorded by the OUTCOME entry
 * above (proposal -> approval -> outcome), so chaining here too would
 * double-record it; callers pass approved==true to skip. The record
 * carries the command's real classified tier rather than a hardcoded
 * GREEN: under a higher ceiling, or under SHADOW, something other than
 * GREEN can reach the device, and a record that called it GREEN would be
 * a lie in precisely the case that matters most.
 *
 * REDACTION. The body deliberately does NOT contain the device's response.
 * GREEN output can carry credential material, and the chain is
 * tamper-evident and therefore not scrubbable — durably embedding response
 * bodies would turn the ledger into a secret store. The entry commits to
 * sha256 of the response instead: that is enough for non-repudiation ("an
 * output with this digest was produced at this chain position") without
 * persisting the content. The raw body still goes back to the caller in
 * the signed observation, unchanged.
 *
 * The digest covers the scrubbed bytes retained for the observation.
 * Wire-size clamping happens before this receipt is recorded, and
 * output_truncated marks either driver truncation or that wire-size cap.
 *
 * result == NULL means the driver never returned one (execute() itself
 * errored). That still gets an entry — an executed-but-errored action
 * must not leave a gap — with executed_reported=false marking that the
 * driver could not say what reached the device.
 *
 * Best-effort, like every other gate chain write: a chain failure is
 * logged and never alters the result already in hand. That is exactly
 * why this record alone was never enough (Sep 1 review, Task 5): it is
 * written AFTER the device has acted, so a chain that cannot take writes
 * at that moment lets an execution happen with no durable trace. Under
 * evidence_required (the default) a gate_intent entry is committed
 * BEFORE dispatch (gate_emit_intent) and this record links back to it
 * via `intent` — the pair is what the verifier grades: an intent with
 * no closer is an OPEN execution.
 * ========================================================================= */
static void gate_session_hex(onode_state_t *state, char out[33]);

/*
 * EXECUTION RECEIPT (issue #34, gap 1).
 *
 * The response validator accepts only the gate_execution record as
 * evidence, and a socket client had no way to learn that record's
 * artifact_hash: the execute response is the signed observation and
 * nothing else. The record is written on the worker thread that serves
 * the request, so the worker remembers the one it wrote here and the
 * execute handler, when the request asked, sends it back as a second
 * signed frame.
 *
 * Thread-local because one worker serves one request at a time and the
 * batch fan-out runs its executions on other threads. Cleared by the
 * handler before every execute, so a receipt can only ever describe the
 * request being answered.
 */
static _Thread_local struct {
    bool    valid;
    char    session_id[64];
    int64_t sequence;
    char    artifact_hash[65];
    char    chain_entry_hash[65];

    /* OBSERVATION BINDING (owner-policy contract, review finding 1).
     * want_binding is set by a caller that asked for a receipt; the
     * frame_* fields describe the gate_frame record the daemon wrote for
     * the exact frame it is about to return. */
    bool    want_binding;
    /* Set when this request reached the driver: the device may have
     * acted. Decides how a binding failure is treated. */
    bool    dispatched;
    bool    frame_bound;
    char    frame_sha256[65];
    size_t  frame_len;
    char    frame_session_id[64];
    int64_t frame_sequence;
    char    frame_artifact_hash[65];
    char    frame_entry_hash[65];
    /* What the returned frame was signed over, for a v3 receipt that
     * must carry the same command/device binding. */
    char    command[1024];
    int     dev_idx;
} exec_receipt;

static void exec_receipt_clear(void)
{
    memset(&exec_receipt, 0, sizeof(exec_receipt));
    exec_receipt.dev_idx = -1;
}

/*
 * DAEMON-OWNED OBSERVATION BINDING.
 *
 * Under an owner policy an agent identity may not chain_append at all
 * (BLACK-10), so a consumer can no longer persist the observation it
 * received — and it never should have been the one to: a client that
 * mints its own "observation" entries is writing its own evidence. The
 * daemon binds the frame instead, at the one point where it holds the
 * exact bytes it is about to send: a `gate_frame` record, in the device's
 * own gate session, committing to SHA-256 of the frame and naming the
 * gate_execution record the frame reports on.
 *
 * It commits to the frame's DIGEST, not its bytes, for the reason the
 * execution record does (see REDACTION above): the frame carries device
 * output, the chain is tamper-evident and therefore not scrubbable, and a
 * ledger that stores output is a secret store. The consumer keeps the
 * frame it was sent; the chain proves which frame that was.
 *
 * The type is daemon-reserved: no socket client can mint one. The append
 * happens BEFORE the frame is returned, so a frame the caller holds is
 * always one the chain has bound, and a binding that cannot be written
 * means the frame is not returned as a success (see the caller).
 */
static virp_error_t gate_emit_frame_binding(onode_state_t *state,
                                            const char *device_name,
                                            uid_t client_uid,
                                            const uint8_t *frame,
                                            size_t frame_len)
{
    if (!state->chain_enabled)
        return VIRP_ERR_EVIDENCE_UNAVAILABLE;

#ifdef VIRP_FAULT_INJECT
    pthread_mutex_lock(&state->state_mutex);
    bool fail_once = state->evidence_fail_binding_once;
    state->evidence_fail_binding_once = false;
    pthread_mutex_unlock(&state->state_mutex);
    if (fail_once) {
        fprintf(stderr, "[GATE] FI frame-binding fault injected for "
                "device=%s\n", device_name);
        return VIRP_ERR_CHAIN_DB;
    }
#endif

    char frame_digest[65];
    gate_sha256_hex(frame, frame_len, frame_digest);

    char session_id[96];
    virp_chain_native_session_name(VIRP_NATIVE_SESSION_GATE_ENFORCE,
                                   device_name, session_id,
                                   sizeof(session_id));

    cJSON *o = cJSON_CreateObject();
    if (!o) return VIRP_ERR_EVIDENCE_UNAVAILABLE;
    cJSON_AddStringToObject(o, "schema", "gate_frame/1");
    cJSON_AddStringToObject(o, "device", device_name);
    cJSON_AddStringToObject(o, "frame_sha256", frame_digest);
    cJSON_AddNumberToObject(o, "frame_len", (double)frame_len);
    cJSON_AddNumberToObject(o, "wire_version", (double)frame[0]);
    if (client_uid == (uid_t)-1)
        cJSON_AddNullToObject(o, "uid");
    else
        cJSON_AddNumberToObject(o, "uid", (double)client_uid);
    /* The execution this frame reports on, when one was recorded. A
     * refusal has none: its frame is bound all the same, so a refusal the
     * caller holds is as attributable as an execution. */
    if (exec_receipt.valid) {
        cJSON_AddStringToObject(o, "execution_entry_hash",
                                exec_receipt.chain_entry_hash);
        cJSON_AddStringToObject(o, "execution_artifact_hash",
                                exec_receipt.artifact_hash);
    } else {
        cJSON_AddNullToObject(o, "execution_entry_hash");
        cJSON_AddNullToObject(o, "execution_artifact_hash");
    }
    char *body = cJSON_PrintUnformatted(o);
    cJSON_Delete(o);
    if (!body) return VIRP_ERR_EVIDENCE_UNAVAILABLE;

    char artifact_hash[65];
    gate_sha256_hex(body, strlen(body), artifact_hash);
    char artifact_id[64];
    snprintf(artifact_id, sizeof(artifact_id), "gateframe-%.32s", frame_digest);

    virp_chain_entry_t ce;
    virp_error_t cerr = virp_chain_append_with_artifact(&state->chain,
                            session_id, "gate_frame", artifact_id,
                            artifact_hash, body, &ce);
    free(body);
    if (cerr != VIRP_OK) {
        fprintf(stderr, "[GATE] frame binding append failed: %s\n",
                virp_error_str(cerr));
        return cerr;
    }
    exec_receipt.frame_bound = true;
    exec_receipt.frame_len = frame_len;
    exec_receipt.frame_sequence = ce.sequence;
    snprintf(exec_receipt.frame_sha256, sizeof(exec_receipt.frame_sha256),
             "%s", frame_digest);
    snprintf(exec_receipt.frame_session_id,
             sizeof(exec_receipt.frame_session_id), "%s", ce.session_id);
    snprintf(exec_receipt.frame_artifact_hash,
             sizeof(exec_receipt.frame_artifact_hash), "%s", ce.artifact_hash);
    snprintf(exec_receipt.frame_entry_hash,
             sizeof(exec_receipt.frame_entry_hash), "%s", ce.chain_entry_hash);
    fprintf(stderr, "[GATE] frame bound: session=%s seq=%lld frame_sha256=%.16s\n",
            ce.session_id, (long long)ce.sequence, frame_digest);
    return VIRP_OK;
}

static virp_error_t gate_emit_execution(onode_state_t *state,
                                const char *device_name,
                                const virp_driver_t *drv,
                                const char *command,
                                virp_trust_tier_t gate_tier,
                                virp_trust_tier_t eff_max,
                                onode_gate_mode_t mode,
                                uid_t client_uid,
                                int obs_version,
                                const virp_chain_entry_t *intent,
                                const virp_exec_result_t *result,
                                const char *failure_msg)
{
    if (!state->chain_enabled)
        return VIRP_OK;   /* no chain: nothing to fail, best-effort no-op */

#ifdef VIRP_FAULT_INJECT
    /* LAB-ONLY (item 6): model the chain going read-only in the window
     * between the intent commit and this closer append — the device has
     * already acted. Consume the one-shot and report the failure without
     * appending. Compiled out of the production daemon entirely. */
    pthread_mutex_lock(&state->state_mutex);
    bool fail_once = state->evidence_fail_closer_once;
    state->evidence_fail_closer_once = false;
    pthread_mutex_unlock(&state->state_mutex);
    if (fail_once) {
        fprintf(stderr, "[GATE] FI closer-append fault injected for "
                "device=%s — reporting outcome-chain failure\n", device_name);
        if (intent)
            onode_mark_evidence_degraded(state, device_name,
                                         "gate_execution record");
        return VIRP_ERR_CHAIN_DB;
    }
#endif

    /* Same chain and same session as the rejections, so executions and
     * refusals interleave under one continuous prev-hash linkage and a
     * reader sees the whole gate story in sequence order. */
    char session_id[96];
    virp_chain_native_session_name(VIRP_NATIVE_SESSION_GATE_ENFORCE,
                                   device_name, session_id,
                                   sizeof(session_id));

    /* The commitment to the response body. Computed over the captured
     * bytes with the codebase's existing digest helper — the same one the
     * rejection path commits its body with. A driver that returned no
     * result digests the empty string, which is still a well-defined
     * commitment ("nothing was captured"), not a missing field. */
    char response_digest[65];
    size_t response_len = result ? result->output_len : 0;
    gate_sha256_hex(result ? (const void *)result->output : "",
                    response_len, response_digest);

    /* cJSON does the escaping: command text and driver error strings are
     * arbitrary and must never be pasted into JSON by hand. */
    char *body = NULL;
    cJSON *o = cJSON_CreateObject();
    if (o) {
        cJSON_AddStringToObject(o, "schema", "gate_execution/2");
        cJSON_AddStringToObject(o, "device", device_name);
        cJSON_AddStringToObject(o, "driver", drv->name);
        cJSON_AddStringToObject(o, "command", command);
        cJSON_AddStringToObject(o, "classified_tier",
                                gate_tier_name(gate_tier));
        /* Both ceilings: the node-wide one (what gate_rejection/1 records
         * under this name) and the effective one — the per-uid entry when
         * this uid has one — that actually decided this execution. */
        cJSON_AddStringToObject(o, "gate_max_tier",
                                gate_tier_name(state->gate_max_tier));
        cJSON_AddStringToObject(o, "effective_max_tier",
                                gate_tier_name(eff_max));
        cJSON_AddStringToObject(o, "ceiling_source",
                                onode_ceiling_source(state, client_uid));
        cJSON_AddStringToObject(o, "gate_mode",
                                mode == GATE_MODE_ENFORCE ? "ENFORCE"
                                                          : "SHADOW");
        cJSON_AddStringToObject(o, "decision", "auto-execute");

        /* THE DEVICE-SIDE PRINCIPAL (HAM review 2026-09-06, item 5).
         *
         * `uid` above is the LOCAL caller: which unix account put the
         * command to this socket. It is not who the device saw. The
         * device saw the credential this node actually authenticated
         * with, and until now no gate_execution record carried it, so
         * reconciliation against TACACS+ accounting could only match on
         * device + command + time. A human running the same read one
         * second later corroborated the gate's execution.
         *
         * Taken from the DEVICE DESCRIPTOR the dispatch used, never from
         * the request: the agent does not get to name the identity its
         * command ran under. Today that is the single credential slot;
         * when the read/write split lands it becomes whichever slot the
         * dispatch chose, and this is the line that changes.
         *
         * body_version 2 = carries device_principal. Absent reads as 1,
         * and reconciliation grades those MATCHED_LEGACY_NO_PRINCIPAL
         * rather than pretending the identities were checked. */
        cJSON_AddNumberToObject(o, "body_version", 2);
        {
            int didx = find_device(state, device_name);
            if (didx >= 0 && state->devices[didx].username[0])
                cJSON_AddStringToObject(o, "device_principal",
                                        state->devices[didx].username);
            else
                cJSON_AddNullToObject(o, "device_principal");
        }
        /* (uid_t)-1 is the internal caller, not a real uid — null, so a
         * reader never renders it as 4294967295. */
        if (client_uid == (uid_t)-1)
            cJSON_AddNullToObject(o, "uid");
        else
            cJSON_AddNumberToObject(o, "uid", (double)client_uid);

        /* Session id for a v2 request, so the verifier can bind this
         * closer's session to the intent's (1.2). Null for v1. */
        {
            char sess_hex[33] = "";
            if (obs_version == 2 || execute_wrapping_v3)
                gate_session_hex(state, sess_hex);
            if (sess_hex[0])
                cJSON_AddStringToObject(o, "session", sess_hex);
            else
                cJSON_AddNullToObject(o, "session");
        }

        /* EVIDENCE LINK (Task 5): the gate_intent entry this outcome
         * closes. chain_entry_hash is the join key the verifier looks for
         * (exact token "intent_entry_hash":"<hex>" in the stored body);
         * sequence and artifact_id are for the human reader. All three
         * null when the node ran with evidence_required=false. */
        if (intent) {
            cJSON_AddStringToObject(o, "intent_entry_hash",
                                    intent->chain_entry_hash);
            cJSON_AddNumberToObject(o, "intent_sequence",
                                    (double)intent->sequence);
            cJSON_AddStringToObject(o, "intent_artifact_id",
                                    intent->artifact_id);
        } else {
            cJSON_AddNullToObject(o, "intent_entry_hash");
            cJSON_AddNullToObject(o, "intent_sequence");
            cJSON_AddNullToObject(o, "intent_artifact_id");
        }

        /* Three-valued evidence: lack of non-dispatch proof is not proof
         * of execution. UNKNOWN is JSON null, never a success assertion. */
        bool unknown = !result ||
            result->disposition == VIRP_DISPOSITION_EXECUTED_UNKNOWN ||
            (result->disposition == VIRP_DISPOSITION_UNSET &&
             !result->success && !result->no_dispatch);
        if (unknown)
            cJSON_AddNullToObject(o, "executed");
        else
            cJSON_AddBoolToObject(o, "executed", !result->no_dispatch);
        cJSON_AddBoolToObject(o, "executed_reported", !unknown);
        cJSON_AddBoolToObject(o, "success", result ? result->success : false);
        if (result) {
            cJSON_AddNumberToObject(o, "exit_code", (double)result->exit_code);
            cJSON_AddBoolToObject(o, "exit_code_trusted",
                                  result->exit_code_trusted);
            cJSON_AddStringToObject(o, "disposition",
                                    virp_disposition_str(result->disposition));
            cJSON_AddBoolToObject(o, "response_truncated",
                                  result->output_truncated);
        } else {
            cJSON_AddNullToObject(o, "exit_code");
            cJSON_AddBoolToObject(o, "exit_code_trusted", false);
            cJSON_AddStringToObject(o, "disposition", "DRIVER_ERROR");
            cJSON_AddBoolToObject(o, "response_truncated", false);
        }

        /* The commitment, NOT the content. Nothing below may become the
         * response body itself — see REDACTION above. */
        cJSON_AddStringToObject(o, "response_sha256", response_digest);
        cJSON_AddNumberToObject(o, "response_len", (double)response_len);

        if (failure_msg && failure_msg[0])
            cJSON_AddStringToObject(o, "error", failure_msg);
        else if (result && result->error_msg[0])
            cJSON_AddStringToObject(o, "error", result->error_msg);
        else
            cJSON_AddNullToObject(o, "error");

        body = cJSON_PrintUnformatted(o);
        cJSON_Delete(o);
    }

    /* Commit to the body actually stored. If the body could not be built,
     * commit to the response digest alone rather than losing the entry —
     * an execution must always be recorded, exactly as a rejection must. */
    char artifact_hash[65];
    if (body)
        gate_sha256_hex(body, strlen(body), artifact_hash);
    else
        memcpy(artifact_hash, response_digest, sizeof(artifact_hash));
    char artifact_id[64];
    snprintf(artifact_id, sizeof(artifact_id),
             "gateexec-%.16s", artifact_hash);

    virp_chain_entry_t ce;
    virp_error_t cerr = virp_chain_append_with_artifact(
                            &state->chain, session_id,
                            "gate_execution", artifact_id,
                            artifact_hash, body, &ce);
    if (cerr == VIRP_OK) {
        /* What an evidence_receipt request is told it may cite: the
         * committed entry, as stored (epoch-scoped session included). */
        exec_receipt.valid = true;
        snprintf(exec_receipt.session_id, sizeof(exec_receipt.session_id),
                 "%s", ce.session_id);
        exec_receipt.sequence = ce.sequence;
        snprintf(exec_receipt.artifact_hash,
                 sizeof(exec_receipt.artifact_hash), "%s", ce.artifact_hash);
        snprintf(exec_receipt.chain_entry_hash,
                 sizeof(exec_receipt.chain_entry_hash), "%s",
                 ce.chain_entry_hash);
        if (!body)
            fprintf(stderr, "[GATE] execution record body could not be "
                    "built; entry %s retains only the commitment\n",
                    artifact_id);
        fprintf(stderr, "[GATE] execution persisted: session=%s seq=%lld "
                "hash=%.16s tier=%s success=%s response_sha256=%.16s\n",
                session_id, (long long)ce.sequence, ce.chain_entry_hash,
                gate_tier_name(gate_tier),
                (result && result->success) ? "true" : "false",
                response_digest);
    } else {
        fprintf(stderr, "[GATE] execution chain append+store failed: %s\n",
                virp_error_str(cerr));
        if (intent)
            onode_mark_evidence_degraded(state, device_name,
                                         "gate_execution record");
    }

    if (body) cJSON_free(body);
    return cerr;
}

/* =========================================================================
 * Pre-execution RECORD — evidence-required execution (Sep 1 review, Task 5)
 *
 * The gate_execution entry above is written after the device has acted;
 * gate_emit_intent is written BEFORE. It is the durable statement "this
 * node is about to dispatch this command to this device on behalf of
 * this principal", committed to the chain — entry, head and body in one
 * SQLite transaction — while the driver has not yet been called. The
 * caller (onode_execute_obs_ex) refuses the operation if this append
 * fails: a device action VIRP cannot record is a device action VIRP does
 * not take. That is the inversion of the best-effort rule the other gate
 * writes follow, and it is deliberate: those records describe what
 * already happened; this one gates what is allowed to happen.
 *
 * The post-execution record (gate_execution, or outcome for an approved
 * apply) carries this entry's chain_entry_hash as intent_entry_hash. A
 * daemon that dies between the two leaves an intent with no closer; the
 * verifier (virp_chain_verify_session / report/verify.py) reports that
 * as an OPEN execution — "attempted, disposition unknown" — and never as
 * a broken chain, because the chain is not broken: every entry present
 * still hashes, links and authenticates.
 *
 * Same chain and same "gate-enforce:<device>" session as the rejections
 * and executions, so a reader sees intent → outcome in sequence order
 * under one prev-hash linkage. The body carries no device output (there
 * is none yet) and no credential: device, driver, command, tiers, mode,
 * uid, the v2 session id when the request is session-bound, and the
 * proposal id when the dispatch is an approved apply.
 * ========================================================================= */

/* Hex of the active v2 session id (32 chars), or "" when the request is
 * not session-bound. Under session_mutex like every other ctx read. */
static void gate_session_hex(onode_state_t *state, char out[33])
{
    out[0] = '\0';
    onode_session_lock(state);
    if (state->ctx &&
        virp_session_require_active(state->ctx) == VIRP_OK) {
        for (int i = 0; i < 16; i++)
            snprintf(out + i * 2, 3, "%02x",
                     state->ctx->session.session_id[i]);
    }
    pthread_mutex_unlock(&state->session_mutex);
}

static virp_error_t gate_emit_intent(onode_state_t *state,
                                     const char *device_name,
                                     const virp_driver_t *drv,
                                     const char *command,
                                     virp_trust_tier_t gate_tier,
                                     virp_trust_tier_t eff_max,
                                     onode_gate_mode_t mode,
                                     uid_t client_uid,
                                     int obs_version,
                                     const char *proposal_id,
                                     const virp_approval_rec_t *apr,
                                     virp_chain_entry_t *out_entry)
{
    if (!state->chain_enabled)
        return VIRP_ERR_EVIDENCE_UNAVAILABLE;

    /* DEGRADED (1.3): a prior execution's outcome could not be chained.
     * Refuse to dispatch anything further — the daemon does not pile up
     * unchained actions after it has lost one. Cleared only by restart. */
    pthread_mutex_lock(&state->state_mutex);
    bool degraded = state->evidence_degraded;
    pthread_mutex_unlock(&state->state_mutex);
    if (degraded) {
        fprintf(stderr, "[GATE] refusing dispatch: evidence-degraded "
                "(a prior outcome could not be chained) device=%s\n",
                device_name);
        return VIRP_ERR_EVIDENCE_UNAVAILABLE;
    }

    char session_id[96];
    virp_chain_native_session_name(VIRP_NATIVE_SESSION_GATE_ENFORCE,
                                   device_name, session_id,
                                   sizeof(session_id));

    char sess_hex[33] = "";
    if (obs_version == 2 || execute_wrapping_v3)
        gate_session_hex(state, sess_hex);

    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    uint64_t intent_ns = (uint64_t)ts.tv_sec * 1000000000ull +
                         (uint64_t)ts.tv_nsec;

    /* cJSON does the escaping: command text is arbitrary. */
    char *body = NULL;
    cJSON *o = cJSON_CreateObject();
    if (o) {
        cJSON_AddStringToObject(o, "schema", "gate_intent/1");
        cJSON_AddStringToObject(o, "device", device_name);
        cJSON_AddStringToObject(o, "driver", drv->name);
        cJSON_AddStringToObject(o, "command", command);
        cJSON_AddStringToObject(o, "classified_tier",
                                gate_tier_name(gate_tier));
        cJSON_AddStringToObject(o, "gate_max_tier",
                                gate_tier_name(state->gate_max_tier));
        cJSON_AddStringToObject(o, "effective_max_tier",
                                gate_tier_name(eff_max));
        cJSON_AddStringToObject(o, "ceiling_source",
                                onode_ceiling_source(state, client_uid));
        cJSON_AddStringToObject(o, "gate_mode",
                                mode == GATE_MODE_ENFORCE ? "ENFORCE"
                                                          : "SHADOW");
        cJSON_AddStringToObject(o, "decision",
                                proposal_id ? "approved-apply"
                                            : "auto-execute");
        if (client_uid == (uid_t)-1)
            cJSON_AddNullToObject(o, "uid");
        else
            cJSON_AddNumberToObject(o, "uid", (double)client_uid);
        if (sess_hex[0])
            cJSON_AddStringToObject(o, "session", sess_hex);
        else
            cJSON_AddNullToObject(o, "session");
        if (proposal_id)
            cJSON_AddStringToObject(o, "proposal_id", proposal_id);
        else
            cJSON_AddNullToObject(o, "proposal_id");
        /* APPROVAL BINDING (Sep 1 review, 1.1). For an approved apply the
         * intent carries the same two hashes the outcome body does, so the
         * intent — the record that CONSUMES the approval — names exactly
         * what it consumed. approval_entry_hash and proposal_id (above)
         * are the two apply-time replay keys
         * (virp_chain_count_intents_for_approval / _for_proposal); the
         * caller has already checked apr->chain_entry_hash against the
         * chain's own APPROVAL entry (H1). Null for an auto-executed
         * GREEN read, which consumes no approval. */
        if (apr && apr->chain_entry_hash[0]) {
            cJSON_AddStringToObject(o, "approval_entry_hash",
                                    apr->chain_entry_hash);
            virp_proposal_rec_t prop;
            if (state->approval_dir[0] && proposal_id &&
                virp_approval_load_proposal(state->approval_dir, proposal_id,
                                            &prop) == VIRP_OK &&
                prop.chain_entry_hash[0])
                cJSON_AddStringToObject(o, "proposal_entry_hash",
                                        prop.chain_entry_hash);
            else
                cJSON_AddNullToObject(o, "proposal_entry_hash");
        } else {
            cJSON_AddNullToObject(o, "approval_entry_hash");
            cJSON_AddNullToObject(o, "proposal_entry_hash");
        }
        cJSON_AddNumberToObject(o, "obs_version", (double)(execute_wrapping_v3 ? 3 : obs_version));
        /* Wall clock at intent time, so two dispatches of the same command
         * by the same principal never share a body (and so an artifact_id).
         * A decimal STRING (M8): as a JSON number it was rounded through a
         * double, which also meant two intents inside the same 256 ns
         * could share the value this field exists to keep distinct. */
        json_add_u64_string(o, "intent_ns", intent_ns);
        body = cJSON_PrintUnformatted(o);
        cJSON_Delete(o);
    }
    /* Unlike the after-the-fact records there is no commitment-only
     * fallback here: a pre-execution record that cannot be read back is
     * not evidence, and evidence is the condition for dispatch. */
    if (!body) {
        fprintf(stderr, "[GATE] intent record body could not be built "
                "for device=%s — refusing to dispatch\n", device_name);
        return VIRP_ERR_EVIDENCE_UNAVAILABLE;
    }

    char artifact_hash[65];
    gate_sha256_hex(body, strlen(body), artifact_hash);
    char artifact_id[64];
    snprintf(artifact_id, sizeof(artifact_id),
             "gateintent-%.16s", artifact_hash);

    virp_error_t cerr = virp_chain_append_with_artifact(
                            &state->chain, session_id,
                            "gate_intent", artifact_id,
                            artifact_hash, body, out_entry);
    if (cerr == VIRP_OK) {
        fprintf(stderr, "[GATE] intent persisted: session=%s seq=%lld "
                "hash=%.16s tier=%s decision=%s\n",
                session_id, (long long)out_entry->sequence,
                out_entry->chain_entry_hash, gate_tier_name(gate_tier),
                proposal_id ? "approved-apply" : "auto-execute");
    } else {
        fprintf(stderr, "[GATE] intent chain append+store FAILED: %s — "
                "refusing to dispatch device=%s command=\"%s\"\n",
                virp_error_str(cerr), device_name, command);
    }
    cJSON_free(body);
    return cerr;
}

/* =========================================================================
 * NODE_CONFIG chain entry (Sep 1 review, 1.5)
 *
 * Written once at startup (and available for a config reload) so the chain
 * itself records the posture the node ran under: evidence_required, the
 * default gate mode, the node-wide tier ceiling and any per-uid ceilings,
 * and the daemon build id. Purpose: a reader of the chain alone can tell
 * the WINDOW in which unrecorded execution was permitted (evidence_required
 * false, or a build predating this work), and Docket can answer the tier-
 * ceiling question from the bundle instead of from a devices.json it may
 * not have. Daemon-reserved type — a socket client may not mint one.
 * Best-effort: a node that cannot record its own config still serves, but
 * says so; it does NOT gate execution the way the pre-execution intent
 * does (the intent is per-action, this is per-boot metadata).
 * ========================================================================= */
static virp_error_t onode_emit_node_config(onode_state_t *state)
{
    if (!state->chain_enabled)
        return VIRP_ERR_CHAIN_DB;

    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    uint64_t now_ns = (uint64_t)ts.tv_sec * 1000000000ull +
                      (uint64_t)ts.tv_nsec;

    char *body = NULL;
    cJSON *o = cJSON_CreateObject();
    if (o) {
        cJSON_AddStringToObject(o, "schema", "node_config/1");
        char nid[16];
        snprintf(nid, sizeof(nid), "%08X", state->node_id);
        cJSON_AddStringToObject(o, "node_id", nid);
        cJSON_AddStringToObject(o, "build_id", virp_build_id());
        cJSON_AddBoolToObject(o, "evidence_required",
                              state->evidence_required);
        cJSON_AddStringToObject(o, "gate_default_mode",
                                state->gate_default_mode == GATE_MODE_ENFORCE
                                    ? "ENFORCE" : "SHADOW");
        cJSON_AddStringToObject(o, "gate_max_tier",
                                gate_tier_name(state->gate_max_tier));
        cJSON *ceils = cJSON_CreateArray();
        if (ceils) {
            for (size_t i = 0; i < state->uid_ceiling_count; i++) {
                cJSON *c = cJSON_CreateObject();
                if (!c) continue;
                cJSON_AddNumberToObject(c, "uid",
                                        (double)state->uid_ceiling_uids[i]);
                cJSON_AddStringToObject(c, "ceiling",
                        gate_tier_name(state->uid_ceiling_tiers[i]));
                cJSON_AddItemToArray(ceils, c);
            }
            cJSON_AddItemToObject(o, "uid_ceilings", ceils);
        }
        cJSON *probes = cJSON_CreateArray();
        if (probes) {
            for (int i = 0; i < state->device_count; i++) {
                if (!state->devices[i].cisco_health_version) continue;
                cJSON *probe = cJSON_CreateObject();
                if (!probe) continue;
                cJSON_AddStringToObject(probe, "device", state->devices[i].hostname);
                cJSON_AddStringToObject(probe, "probe", "version");
                cJSON_AddItemToArray(probes, probe);
            }
            cJSON_AddItemToObject(o, "cisco_health_probes", probes);
        }
        if (state->chain.native_epoch[0])
            cJSON_AddStringToObject(o, "native_audit_epoch", state->chain.native_epoch);
        /* Decimal string, not a JSON number (M8, EVIDENCE-INTEGERS). */
        json_add_u64_string(o, "emitted_ns", now_ns);
        body = cJSON_PrintUnformatted(o);
        cJSON_Delete(o);
    }
    if (!body) {
        fprintf(stderr, "[O-Node] node_config body could not be built\n");
        return VIRP_ERR_CHAIN_DB;
    }

    char session_id[96];
    char node_hex[9];
    snprintf(node_hex, sizeof(node_hex), "%08X", state->node_id);
    virp_chain_native_session_name(VIRP_NATIVE_SESSION_NODE_CONFIG, node_hex,
                                   session_id, sizeof(session_id));
    char artifact_hash[65];
    gate_sha256_hex(body, strlen(body), artifact_hash);
    char artifact_id[64];
    snprintf(artifact_id, sizeof(artifact_id), "nodeconfig-%.16s",
             artifact_hash);
    virp_chain_entry_t ce;
    virp_error_t cerr = virp_chain_append_with_artifact(
            &state->chain, session_id, "node_config", artifact_id,
            artifact_hash, body, &ce);
    if (cerr == VIRP_OK)
        fprintf(stderr, "[O-Node] node_config recorded: build=%s "
                "evidence_required=%s gate=%s/%s seq=%lld\n",
                virp_build_id(), state->evidence_required ? "true" : "false",
                state->gate_default_mode == GATE_MODE_ENFORCE ? "ENFORCE"
                                                              : "SHADOW",
                gate_tier_name(state->gate_max_tier),
                (long long)ce.sequence);
    else
        fprintf(stderr, "[O-Node] node_config append failed: %s\n",
                virp_error_str(cerr));
    cJSON_free(body);
    return cerr;
}

/*
 * The signed refusal for an evidence-unavailable dispatch. Deliberately
 * NOT chained: the chain is what just failed. The refusal reaches the
 * caller as an O-Key-signed ERROR observation whose payload cites
 * "evidence-unavailable" and the underlying cause, and the journal
 * carries the same line. executed=no is literal — the driver was never
 * called.
 */
static virp_error_t gate_refuse_evidence_obs(onode_state_t *state,
                                             const char *device_name,
                                             int dev_idx,
                                             const char *command,
                                             virp_trust_tier_t gate_tier,
                                             uid_t client_uid,
                                             virp_error_t why,
                                             uint8_t *out_buf,
                                             size_t out_buf_len,
                                             size_t *out_len)
{
    const char *cause = state->chain_enabled
                        ? virp_error_str(why)
                        : "no trust chain configured";
    char err_msg[512];
    snprintf(err_msg, sizeof(err_msg),
             "ERROR: evidence-unavailable: refused '%s' on '%s' (tier=%s): "
             "pre-execution record could not be made durable (%s); "
             "nothing was dispatched",
             command, device_name, gate_tier_name(gate_tier), cause);
    fprintf(stderr, "[GATE] decision=refuse reason=evidence-unavailable "
            "device=%s tier=%s uid=%ld cause=\"%s\" command=\"%s\"\n",
            device_name, gate_tier_name(gate_tier),
            (client_uid == (uid_t)-1) ? -1L : (long)client_uid,
            cause, command);
    log_error_obs(device_name, gate_tier, err_msg);
    return virp_build_observation_tiered(out_buf, out_buf_len, out_len,
                                  state->devices[dev_idx].node_id,
                                  onode_next_seq(state),
                                  VIRP_OBS_ERROR, VIRP_SCOPE_LOCAL,
                                  gate_obs_tier(gate_tier),
                                  (const uint8_t *)err_msg,
                                  (uint16_t)strlen(err_msg),
                                  &state->okey);
}

virp_error_t onode_set_approvers(onode_state_t *state,
                                 const char *dir,
                                 const char *registry_path)
{
    if (!state || !dir || !registry_path)
        return VIRP_ERR_NULL_PTR;
    if (strlen(dir) >= sizeof(state->approval_dir))
        return VIRP_ERR_INVALID_LENGTH;

    virp_error_t err = virp_approver_registry_load(&state->approvers,
                                                   registry_path);
    if (err != VIRP_OK) {
        state->approvers_loaded = false;
        return err;
    }
    if (state->approvers.count == 0) {
        /* File parsed but nothing usable enrolled — leave disabled. */
        state->approvers_loaded = false;
        return VIRP_ERR_KEY_NOT_LOADED;
    }

    snprintf(state->approval_dir, sizeof(state->approval_dir), "%s", dir);
    state->approvers_loaded = true;
    fprintf(stderr, "[APPROVAL] enabled: dir=%s registry=%s keys=%zu\n",
            dir, registry_path, state->approvers.count);
    return VIRP_OK;
}

/* =========================================================================
 * Approval submission handlers (daemon is the sole chain writer)
 * ========================================================================= */

static void hex_of(const uint8_t *in, size_t n, char *out)
{
    for (size_t i = 0; i < n; i++)
        snprintf(out + i * 2, 3, "%02x", in[i]);
}

/* APPROVAL_CHALLENGE: return the canonical bytes to sign plus the proposal
 * summary, as an O-Key-signed observation. */
static virp_error_t onode_approval_challenge(onode_state_t *state,
                                             const char *proposal_id,
                                             uint8_t *out_buf,
                                             size_t out_buf_len,
                                             size_t *out_len)
{
    if (!state->approval_dir[0] || !state->approvers_loaded)
        return VIRP_ERR_KEY_NOT_LOADED;

    /*
     * APPLIABILITY, before a signature is collected.
     *
     * apply re-classifies the command and refuses BLACK with
     * TIER_VIOLATION before any signature work. If that is going to be
     * the answer, the operator must learn it HERE — otherwise approve
     * collects a real signature, writes a real approval record, and the
     * flow dead-ends at apply on a command that was never appliable.
     *
     * The proposal's stored `tier` field is NOT consulted: it records
     * what the classifier said at propose time, which is history, not a
     * prediction. A table change between propose and approve can turn a
     * RED proposal BLACK, and this check must reflect the table that
     * apply will actually run — the same reason apply re-classifies
     * rather than trusting the record.
     *
     * Loaded and judged BEFORE virp_approval_challenge() so a BLACK
     * proposal never gets a challenge record written for it at all.
     */
    {
        virp_proposal_rec_t prop;
        virp_error_t perr = virp_approval_load_proposal(state->approval_dir,
                                                        proposal_id, &prop);
        if (perr != VIRP_OK) {
            fprintf(stderr, "[APPROVAL] challenge rejected: proposal=%s "
                    "code=%d (%s)\n", proposal_id, (int)perr,
                    virp_approval_err_name(perr));
            return perr;
        }

        int didx = find_device(state, prop.device);
        if (didx < 0) {
            fprintf(stderr, "[APPROVAL] challenge refused: proposal=%s names "
                    "device '%s', which this node does not serve\n",
                    proposal_id, prop.device);
            return VIRP_ERR_APPROVAL_DEVICE_MISMATCH;
        }

        const virp_driver_t *drv =
            virp_driver_lookup(state->devices[didx].vendor);
        /* Under owner policy, judge exactly what apply will judge (H4):
         * apply runs the proposal's command through virp_policy_check,
         * which substitutes the policy-normalized form, and then gates it
         * at gate_policy_tier(). This used to skip the driver entirely
         * whenever the policy grammar recognised the command, so a
         * proposal the driver now calls BLACK still got a challenge. A
         * command the grammar does not recognise falls back to the
         * driver's verdict on the stored text, as before. */
        virp_policy_action_t action;
        bool typed = state->policy && !virp_policy_classify(state->devices[didx].vendor, prop.command, &action);
        virp_trust_tier_t appliable_tier = typed
            ? gate_policy_tier(drv, &action)
            : gate_classify(drv, prop.command);
        if (appliable_tier == VIRP_TIER_BLACK) {
            fprintf(stderr, "[APPROVAL] challenge refused: proposal=%s "
                    "command is BLACK — not appliable at any tier\n",
                    proposal_id);
            return VIRP_ERR_TIER_VIOLATION;
        }
    }

    virp_approval_challenge_t ch;
    virp_error_t err = virp_approval_challenge(
            state->approval_dir,
            state->chain_enabled ? &state->chain : NULL,
            proposal_id, 0, &ch);
    if (err != VIRP_OK) {
        fprintf(stderr, "[APPROVAL] challenge rejected: proposal=%s code=%d "
                "(%s)\n", proposal_id, (int)err, virp_approval_err_name(err));
        return err;
    }

    char canon_hex[2 * VIRP_APPROVAL_CANON_SIZE + 1];
    hex_of(ch.canonical, VIRP_APPROVAL_CANON_SIZE, canon_hex);

    cJSON *o = cJSON_CreateObject();
    if (!o) return VIRP_ERR_BUFFER_TOO_SMALL;
    cJSON_AddStringToObject(o, "proposal_id", ch.proposal_id);
    cJSON_AddStringToObject(o, "canonical", canon_hex);
    cJSON_AddStringToObject(o, "device", ch.device);
    cJSON_AddStringToObject(o, "command", ch.command);
    cJSON_AddStringToObject(o, "command_hash", ch.command_hash);
    cJSON_AddStringToObject(o, "tier", ch.tier);
    cJSON_AddNumberToObject(o, "device_node_id", (double)ch.device_node_id);
    /* Decimal string (M8): this value is INSIDE the canonical bytes the
     * approver signs (offset 60, 8 bytes). As a JSON number it reached
     * the operator rounded through a double, so the timestamp displayed
     * was not the timestamp being signed. */
    json_add_u64_string(o, "approved_at_ns", ch.approved_at_ns);
    cJSON_AddNumberToObject(o, "ttl_seconds", (double)ch.ttl_seconds);
    char *json = cJSON_PrintUnformatted(o);
    cJSON_Delete(o);
    if (!json) return VIRP_ERR_BUFFER_TOO_SMALL;

    fprintf(stderr, "[APPROVAL] challenge issued: proposal=%s device=%s "
            "tier=%s approved_at=%llu ttl=%u\n", ch.proposal_id, ch.device,
            ch.tier, (unsigned long long)ch.approved_at_ns, ch.ttl_seconds);

    err = virp_build_observation(out_buf, out_buf_len, out_len,
                                 state->node_id, onode_next_seq(state),
                                 VIRP_OBS_APPROVAL_CHALLENGE, VIRP_SCOPE_LOCAL,
                                 (const uint8_t *)json, (uint16_t)strlen(json),
                                 &state->okey);
    cJSON_free(json);
    return err;
}

/* APPROVAL_SUBMIT: verify the signature against the enrolled key, append
 * the APPROVAL chain entry (daemon-side), return an O-Key-signed result. */
static virp_error_t onode_approval_submit(onode_state_t *state,
                                          const char *proposal_id,
                                          const char *key_id,
                                          const char *sig_hex,
                                          uint8_t *out_buf, size_t out_buf_len,
                                          size_t *out_len)
{
    if (!state->approval_dir[0] || !state->approvers_loaded)
        return VIRP_ERR_KEY_NOT_LOADED;

    uint8_t sig[VIRP_APPROVER_SIG_SIZE];
    if (virp_hex_decode(sig_hex, sig, sizeof(sig)) != (int)sizeof(sig))
        return VIRP_ERR_APPROVAL_BAD_SIGNATURE;

    virp_approval_rec_t apr;
    virp_error_t err = virp_approval_submit(
            state->approval_dir, &state->approvers,
            state->chain_enabled ? &state->chain : NULL,
            proposal_id, key_id, sig, sizeof(sig), &apr);
    if (err != VIRP_OK && err != VIRP_APPROVAL_ALREADY_EXISTS) {
        fprintf(stderr, "[APPROVAL] submit rejected: proposal=%s key_id=%s "
                "code=%d (%s)\n", proposal_id, key_id, (int)err,
                virp_approval_err_name(err));
        return err;
    }

    if (err == VIRP_APPROVAL_ALREADY_EXISTS) {
        /* apr carries the approver OF RECORD (loaded from the canonical
         * persisted record), which may differ from the submitter that
         * lost the race — log both so the audit trail attributes the
         * winner and still records that this submission arrived. */
        fprintf(stderr, "[APPROVAL] submit idempotent: proposal=%s "
                "submitted_key=%s approver_of_record=%s operator=%s "
                "chain=%.16s\n", proposal_id, key_id, apr.approver_key_id,
                apr.operator[0] ? apr.operator : "(unknown)",
                apr.chain_entry_hash[0] ? apr.chain_entry_hash : "-");
    } else {
        fprintf(stderr, "[APPROVAL] submitted: proposal=%s key_id=%s "
                "operator=%s chain=%.16s\n", apr.proposal_id,
                apr.approver_key_id,
                apr.operator[0] ? apr.operator : "(unknown)",
                apr.chain_entry_hash[0] ? apr.chain_entry_hash : "-");
    }

    cJSON *o = cJSON_CreateObject();
    if (!o) return VIRP_ERR_BUFFER_TOO_SMALL;
    cJSON_AddStringToObject(o, "proposal_id", apr.proposal_id);
    cJSON_AddStringToObject(o, "approver_key_id", apr.approver_key_id);
    cJSON_AddStringToObject(o, "operator", apr.operator);
    cJSON_AddStringToObject(o, "chain_entry_hash", apr.chain_entry_hash);
    /* Decimal string (M8) — the same form the on-disk record uses. */
    json_add_u64_string(o, "approved_at_ns", apr.approved_at_ns);
    cJSON_AddNumberToObject(o, "ttl_seconds", (double)apr.ttl_seconds);
    cJSON_AddBoolToObject(o, "already_approved",
                          err == VIRP_APPROVAL_ALREADY_EXISTS);
    char *json = cJSON_PrintUnformatted(o);
    cJSON_Delete(o);
    if (!json) return VIRP_ERR_BUFFER_TOO_SMALL;

    err = virp_build_observation(out_buf, out_buf_len, out_len,
                                 state->node_id, onode_next_seq(state),
                                 VIRP_OBS_APPROVAL_RESULT, VIRP_SCOPE_LOCAL,
                                 (const uint8_t *)json, (uint16_t)strlen(json),
                                 &state->okey);
    cJSON_free(json);
    return err;
}

/* The peer uid as a chain-body member: a number, or JSON null for the
 * internal caller ((uid_t)-1 is not a uid, and a reader must never
 * render it as 4294967295). */
static void json_add_uid(cJSON *o, uid_t uid)
{
    if (uid == (uid_t)-1)
        cJSON_AddNullToObject(o, "uid");
    else
        cJSON_AddNumberToObject(o, "uid", (double)uid);
}

/*
 * WHO FILED IT (security review M10): the proposer string for a PROPOSAL
 * record — approval_proposer_id()'s session marker followed by the peer
 * uid, "session:<16 hex> uid:<n>" / "unauthenticated-v1 uid:<n>".
 *
 * The session marker alone identified nobody. Every v1 client was the
 * same "unauthenticated-v1", and the daemon holds ONE v2 session that
 * any connecting uid's requests ride on, so "session:<id>" named the
 * session and not the caller either. The peer uid is the one identity
 * the daemon actually authenticates (SO_PEERCRED at accept), and it was
 * already recorded on intents and executions — just not on the request
 * that asks a human to approve something. An approver deciding whether
 * to sign should be able to see which principal is asking.
 *
 * The internal caller is spelled out rather than omitted, so the absence
 * of a uid is never ambiguous.
 */
static void approval_proposer_with_uid(const char *session_marker,
                                       uid_t client_uid,
                                       char *out, size_t out_len)
{
    if (client_uid == (uid_t)-1)
        snprintf(out, out_len, "%s uid:internal", session_marker);
    else
        snprintf(out, out_len, "%s uid:%lu", session_marker,
                 (unsigned long)client_uid);
}

/* Session marker for a PROPOSAL record: the active v2 session id if
 * one is bound, else a fixed marker for legacy v1 clients. */
static void approval_proposer_id(onode_state_t *state, int obs_version,
                                 char *out, size_t out_len)
{
    if (obs_version == 2 || execute_wrapping_v3) {
        onode_session_lock(state);
        if (state->ctx &&
            virp_session_require_active(state->ctx) == VIRP_OK) {
            int off = snprintf(out, out_len, "session:");
            /* snprintf returns the WOULD-BE length; if the prefix did not
             * fit, off already exceeds out_len and must not be used as an
             * offset. */
            if (off < 0 || (size_t)off >= out_len) {
                pthread_mutex_unlock(&state->session_mutex);
                return;
            }
            for (int i = 0; i < 8 && off + 2 < (int)out_len; i++) {
                int hw = snprintf(out + off, out_len - (size_t)off, "%02x",
                                  state->ctx->session.session_id[i]);
                if (hw < 0 || (size_t)hw >= out_len - (size_t)off)
                    break;
                off += hw;
            }
            pthread_mutex_unlock(&state->session_mutex);
            return;
        }
        pthread_mutex_unlock(&state->session_mutex);
    }
    snprintf(out, out_len, "unauthenticated-v1");
}

/* The one chain session every separator refusal for a device this node
 * does not serve is filed under (M3). A leading underscore is not a
 * legal hostname start, and onode_add_device() refuses the name outright
 * so no configured device can ever share the session. */
#define ONODE_SEPARATOR_UNKNOWN_DEVICE "_unknown"

/* =========================================================================
 * Ingress separator refusal — the chain record.
 *
 * This is the one refusal in the daemon that used to leave nothing
 * durable behind: it logged, returned a signed ERROR observation, and
 * stopped. Every tier refusal beside it writes a gate_rejection/1, so an
 * audit asking "was anything refused at ingress?" had to be answered
 * from the journal, which rotates, instead of from chain.db, which does
 * not.
 *
 * Two things make this entry different from gate_refuse_obs()'s, and
 * both are deliberate:
 *
 *  - NO PROPOSAL. gate_refuse_obs() files one so a human can escalate
 *    the exact command via `virp approve`. There is no such command
 *    here. "show version ; reload" was never ONE command, so there is
 *    nothing an approver could bind an approval hash to; offering an
 *    escalation path would be offering to approve a string whose
 *    meaning depends on the far end's parser. A separator refusal is
 *    unapprovable by construction.
 *
 *  - Its own session id (gate-separator:<device>, not
 *    gate-enforce:<device>) and refusal_stage=ingress-separator. The
 *    refusal happens before the driver is resolved and before any
 *    classifier runs, so there is no driver name and no real tier to
 *    record. The device IS resolved first, but only to choose the
 *    session: `session_device` is the configured hostname for a device
 *    this node serves and the fixed ONODE_SEPARATOR_UNKNOWN_DEVICE
 *    otherwise (security review M3). The session id used to be built
 *    from the request's device string as given, so any client allowed
 *    to execute could mint an unbounded number of chain sessions with
 *    names of its choosing — one per invented device — and a name too
 *    long for the session-id field was truncated into someone else's.
 *    The body still records the name the caller CLAIMED, in `device`:
 *    that is evidence, and cJSON escapes it. UNCLASSIFIED appears in the body for the same
 *    reason it appears in the observation — audit honesty about what
 *    was never classified — and refusal_stage is what stops a reader
 *    concluding that a tier decision blocked this.
 *
 * Best-effort, exactly like the tier path: a chain failure is logged and
 * never weakens the refusal, which has already been decided.
 * ========================================================================= */
static void separator_refuse_chain(onode_state_t *state,
                                   const char *session_device,
                                   const char *device_name,
                                   const char *command,
                                   const char *why,
                                   const char *err_msg,
                                   uid_t client_uid)
{
    if (!state->chain_enabled)
        return;

    char session_id[96];
    virp_chain_native_session_name(VIRP_NATIVE_SESSION_GATE_SEPARATOR,
                                   session_device, session_id,
                                   sizeof(session_id));

    /* cJSON does the escaping: `command` is attacker-controlled and by
     * definition contains bytes we refused, so it must never be pasted
     * into JSON by hand. `why` renders control bytes as \xNN already. */
    char *body = NULL;
    cJSON *o = cJSON_CreateObject();
    if (o) {
        cJSON_AddStringToObject(o, "schema", "gate_rejection/1");
        cJSON_AddStringToObject(o, "device", device_name);
        /* Additive: false when `device` is only what the caller claimed
         * and this node serves no such device. */
        cJSON_AddBoolToObject(o, "device_known",
                              strcmp(session_device,
                                     ONODE_SEPARATOR_UNKNOWN_DEVICE) != 0);
        cJSON_AddStringToObject(o, "refusal_stage", "ingress-separator");
        cJSON_AddStringToObject(o, "command", command);
        cJSON_AddStringToObject(o, "classified_tier", "UNCLASSIFIED");
        cJSON_AddStringToObject(o, "refused_sequence", why);
        /* Additive (M10): which principal sent it. */
        json_add_uid(o, client_uid);
        cJSON_AddStringToObject(o, "message", err_msg);
        cJSON_AddBoolToObject(o, "executed", false);
        body = cJSON_PrintUnformatted(o);
        cJSON_Delete(o);
    }

    char artifact_hash[65];
    const char *commit_src = body ? body : err_msg;
    gate_sha256_hex(commit_src, strlen(commit_src), artifact_hash);
    char artifact_id[64];
    snprintf(artifact_id, sizeof(artifact_id), "gatereject-%.16s",
             artifact_hash);

    virp_chain_entry_t ce;
    virp_error_t cerr = virp_chain_append_with_artifact(
                            &state->chain, session_id,
                            "gate_rejection", artifact_id,
                            artifact_hash, body, &ce);
    if (cerr == VIRP_OK)
        fprintf(stderr, "[GATE] separator rejection persisted: session=%s "
                "seq=%lld hash=%.16s\n", session_id,
                (long long)ce.sequence, ce.chain_entry_hash);
    else
        fprintf(stderr, "[GATE] separator rejection chain append+store "
                "failed: %s\n", virp_error_str(cerr));

    /* cJSON_PrintUnformatted allocates with cJSON's allocator; pair it
     * with cJSON_free, not free(), so a custom allocator hook cannot
     * turn this into a mismatched free. Same at every site below. */
    if (body) cJSON_free(body);
}

/* -------------------------------------------------------------------------
 * Proposal dedupe + per-uid rate limit (security review M16). All three
 * helpers are called with state->proposal_mutex held.
 * ------------------------------------------------------------------------- */

/* The id of a remembered, still-OPEN proposal for this exact key, or
 * false. A remembered proposal that has since been approved or spent is
 * forgotten: the next refusal files a fresh one. */
static bool proposal_cache_find(onode_state_t *state, const char *device,
                                const char *command_hash,
                                const char *proposer, char out_id[33])
{
    for (size_t i = 0; i < ONODE_PROPOSAL_CACHE; i++) {
        if (!state->proposal_cache[i].in_use ||
            strcmp(state->proposal_cache[i].device, device) != 0 ||
            strcmp(state->proposal_cache[i].command_hash, command_hash) != 0 ||
            strcmp(state->proposal_cache[i].proposer, proposer) != 0)
            continue;
        bool open = false;
        if (virp_approval_is_open(state->approval_dir,
                                  state->chain_enabled ? &state->chain : NULL,
                                  state->proposal_cache[i].proposal_id,
                                  &open) == VIRP_OK && open) {
            memcpy(out_id, state->proposal_cache[i].proposal_id, 33);
            return true;
        }
        state->proposal_cache[i].in_use = false;
    }
    return false;
}

static void proposal_cache_remember(onode_state_t *state, const char *device,
                                    const char *command_hash,
                                    const char *proposer, const char *id)
{
    size_t i = state->proposal_cache_next % ONODE_PROPOSAL_CACHE;
    state->proposal_cache_next = (i + 1) % ONODE_PROPOSAL_CACHE;
    state->proposal_cache[i].in_use = true;
    snprintf(state->proposal_cache[i].device,
             sizeof(state->proposal_cache[i].device), "%s", device);
    snprintf(state->proposal_cache[i].command_hash,
             sizeof(state->proposal_cache[i].command_hash), "%s",
             command_hash);
    snprintf(state->proposal_cache[i].proposer,
             sizeof(state->proposal_cache[i].proposer), "%s", proposer);
    snprintf(state->proposal_cache[i].proposal_id,
             sizeof(state->proposal_cache[i].proposal_id), "%s", id);
}

/* May this uid file one more NEW proposal in the current window? Counts
 * it if so. Never limits the internal caller. No table slot is a
 * refusal (cannot happen while the worker pool bounds distinct uids). */
static bool proposal_rate_take(onode_state_t *state, uid_t uid,
                               int64_t now_ms)
{
    if (uid == (uid_t)-1) return true;
    const int64_t window = (int64_t)ONODE_PROPOSAL_WINDOW_SEC * 1000;
    int mine = -1, spare = -1;
    for (int i = 0; i < ONODE_MAX_WORKERS; i++) {
        if (state->proposal_uid[i].in_use &&
            state->proposal_uid[i].uid == uid) { mine = i; break; }
        if (spare < 0 && (!state->proposal_uid[i].in_use ||
                          now_ms - state->proposal_uid[i].window_start_ms
                              >= window))
            spare = i;
    }
    if (mine < 0) {
        if (spare < 0) return false;
        mine = spare;
        state->proposal_uid[mine].uid = uid;
        state->proposal_uid[mine].in_use = true;
        state->proposal_uid[mine].window_start_ms = now_ms;
        state->proposal_uid[mine].filed = 0;
    }
    if (now_ms - state->proposal_uid[mine].window_start_ms >= window) {
        state->proposal_uid[mine].window_start_ms = now_ms;
        state->proposal_uid[mine].filed = 0;
    }
    if (state->proposal_uid[mine].filed >= ONODE_PROPOSAL_BURST)
        return false;
    state->proposal_uid[mine].filed++;
    return true;
}

/* =========================================================================
 * Gate refusal — shared by BOTH refusal sites in onode_execute_obs_ex():
 * the unconditional BLACK branch (any mode) and the ENFORCE over-tier /
 * unclassified branch. Files the escalation proposal when the tier
 * allows one (never for BLACK), persists the gate_rejection/1 chain
 * entry, logs, and builds the signed ERROR observation — whose text
 * carries the proposal id BEFORE the command (M13, see the layout note
 * in the function).
 *
 * `mode` is recorded in the chain body (gate_mode, additive to schema
 * gate_rejection/1 — the same field gate_execution/1 has carried from
 * the start): a BLACK refused under SHADOW must read as exactly that —
 * the same entry shape an ENFORCE refusal writes, plus which mode
 * refused — so the chain shows the attempt instead of leaving its
 * absence to be inferred.
 *
 * Caller must have RELEASED exec_mutex[dev_idx] first: this path does
 * no device I/O and must not hold the per-device execution lock across
 * chain writes.
 * ========================================================================= */
static virp_error_t gate_refuse_obs(onode_state_t *state,
                                    const char *device_name,
                                    int dev_idx,
                                    const virp_driver_t *drv,
                                    const char *command,
                                    virp_trust_tier_t gate_tier,
                                    virp_trust_tier_t eff_max,
                                    onode_gate_mode_t mode,
                                    uid_t client_uid,
                                    int obs_version,
                                    uint8_t *out_buf, size_t out_buf_len,
                                    size_t *out_len)
{
    /*
     * MESSAGE LAYOUT (security review M13).
     *
     *   ERROR: tier gate blocked [proposal_id=<32 hex> ]'<command>' on
     *   '<device>' (tier=<T> max=<M>)[ reason: <why>]
     *
     * The proposal id used to be APPENDED, after the command, into a
     * 448-byte buffer. A command of ~380 bytes or more filled the buffer
     * first, the append was truncated to nothing, and the caller received
     * a refusal with no proposal id in it: a proposal existed on disk and
     * on the chain, and the one party who needed its id to ask for
     * approval was never told. Long commands are exactly the config lines
     * that end up needing approval.
     *
     * Two changes, either of which alone would have been enough:
     *  - the proposal is filed FIRST and its id is placed BEFORE the
     *    command text, so nothing caller-controlled sits between the
     *    start of the message and the id;
     *  - the buffer is sized for the longest request the socket can
     *    carry (a 1023-byte command, a 63-byte device, a bounded reason)
     *    so the tier and device after the command survive as well.
     *
     * "ERROR: tier gate blocked " stays the literal prefix — the cage
     * (tools/cage/port_native.py) requires it — and the quoted command
     * still follows "blocked " directly when no proposal was filed
     * (BLACK, or no approval store), so that form is byte-identical to
     * what it was. tools/virp-shell.py's pattern accepts both.
     */

    /*
     * PROPOSE: file a signed proposal so a human can escalate
     * this exact command via `virp approve`. Best-effort — a
     * proposal failure never weakens the rejection — and never
     * offered for BLACK: inexpressible has no escalation path.
     */
    char proposal_tag[16 + VIRP_APPROVAL_ID_HEX_LEN] = "";
    if (state->approval_dir[0] && gate_tier != VIRP_TIER_BLACK) {
        /* The record's session_id keeps the bare session marker it has
         * always carried; `proposer` additionally names the peer uid
         * (M10). Sized so neither can truncate: marker <= 24 bytes,
         * " uid:" + 10 digits on top, against proposer[64]. */
        char session_marker[40], proposer[64];
        approval_proposer_id(state, obs_version, session_marker,
                             sizeof(session_marker));
        approval_proposer_with_uid(session_marker, client_uid, proposer,
                                   sizeof(proposer));
        /*
         * A bounded number of new proposals per uid, always; and, only
         * where state->proposal_dedupe is set, ONE OPEN PROPOSAL PER
         * (device, command hash, proposer) (M16). Dedupe is opt-in
         * because the port cage needs several distinct proposals for one
         * command — see ONODE_PROPOSAL_CACHE in virp_onode.h. Asked and answered
         * under proposal_mutex so two identical refusals arriving
         * together file exactly one. A command that cannot be hashed
         * cannot be proposed at all (virp_approval_propose fails on the
         * same limit), so that case just falls through to the attempt.
         */
        const char *typed_profile = onode_typed_profile(state, dev_idx);
        char chash[65] = "";
        bool hashed = virp_approval_command_hash(command, typed_profile,
                                                 chash) == VIRP_OK;
        char existing[33] = "";

        pthread_mutex_lock(&state->proposal_mutex);
        if (state->proposal_dedupe && hashed &&
            proposal_cache_find(state, device_name, chash,
                                proposer, existing)) {
            snprintf(proposal_tag, sizeof(proposal_tag), "proposal_id=%s ",
                     existing);
            fprintf(stderr, "[GATE] proposal reused: proposal=%s device=%s "
                    "tier=%s — an open proposal for this exact command "
                    "from this proposer already exists; nothing new filed\n",
                    existing, device_name, gate_tier_name(gate_tier));
        } else if (!proposal_rate_take(state, client_uid,
                                       onode_monotonic_ms())) {
            fprintf(stderr, "[GATE] proposal NOT filed: uid %ld has filed "
                    "%d new proposals in the current %d s window — the "
                    "refusal stands and is recorded, without a proposal "
                    "id\n",
                    (client_uid == (uid_t)-1) ? -1L : (long)client_uid,
                    ONODE_PROPOSAL_BURST, ONODE_PROPOSAL_WINDOW_SEC);
        } else {
            virp_proposal_rec_t prop;
            virp_error_t perr = virp_approval_propose(
                    state->approval_dir,
                    state->chain_enabled ? &state->chain : NULL,
                    session_marker, device_name,
                    state->devices[dev_idx].node_id,
                    command, typed_profile,
                    proposer, gate_tier_name(gate_tier),
                    &prop);
            if (perr == VIRP_OK) {
                snprintf(proposal_tag, sizeof(proposal_tag),
                         "proposal_id=%s ", prop.proposal_id);
                proposal_cache_remember(state, device_name,
                                        prop.command_hash, proposer,
                                        prop.proposal_id);
                fprintf(stderr, "[GATE] proposal filed: proposal=%s "
                        "device=%s tier=%s chain=%.16s\n",
                        prop.proposal_id, device_name,
                        gate_tier_name(gate_tier),
                        prop.chain_entry_hash[0] ? prop.chain_entry_hash
                                                 : "-");
            } else {
                fprintf(stderr, "[GATE] proposal filing failed: %s\n",
                        virp_error_str(perr));
            }
        }
        pthread_mutex_unlock(&state->proposal_mutex);
    }

    /* Classifier-supplied instructive reason (optional hook), so the
     * rejection payload teaches the escalation path, not just the tier
     * math. Driver-supplied static text; bounded all the same. */
    const char *why = drv->route_reason ? drv->route_reason(command) : NULL;

    char err_msg[2048];
    snprintf(err_msg, sizeof(err_msg),
             "ERROR: tier gate blocked %s'%s' on '%s' (tier=%s max=%s)%s%.256s",
             proposal_tag, command, device_name, gate_tier_name(gate_tier),
             gate_tier_name(eff_max),
             why ? " reason: " : "", why ? why : "");

    /* Phase C — rejection persistence: write a durable, HMAC-signed
     * entry to the trust chain via the same append path the AI
     * layer uses, so a refused command leaves an auditable record.
     * Best-effort: a chain failure must not alter the rejection.
     * Runs for EVERY gate refusal — ENFORCE blocks and the
     * unconditional BLACK refusal under SHADOW alike (before the
     * BLACK branch existed, this code was dormant under SHADOW).
     * NOTE: virp_chain_append serializes writes with BEGIN
     * IMMEDIATE but shares prepared statements with the AI-path
     * chain_append handler; a dedicated chain mutex shared by both
     * paths is the proper hardening before high-concurrency enforce. */
    if (state->chain_enabled) {
        /*
         * Reason RETENTION. The entry commits to sha256(body) as
         * before, but the body is now STORED, so the reason is
         * recoverable from the chain alone instead of only from
         * the daemon journal. Before this, an evidence report
         * could prove a block happened and commit to its reason
         * but could not show the reason.
         *
         * Body is a structured object (schema gate_rejection/1):
         * device, driver, command, classified tier, gate max
         * tier, the classifier's matched rule when it supplied
         * one, and the exact human-readable message — the same
         * text the signed ERROR observation carries as its
         * payload, so the chain body and the O-Key-signed
         * observation agree by construction.
         *
         * Binding: the body is committed to by artifact_hash,
         * which is itself covered by the entry's chain HMAC. The
         * body is HMAC-bound through the entry, not directly
         * O-Key-signed; the O-Key-signed copy of the same text
         * is the ERROR observation returned to the caller.
         *
         * RETENTION SENSITIVITY (reviewed 2026-07-30): a
         * classification reason is metadata — tiers, rule names,
         * device and driver names — and carries no credential.
         * The one field that can carry caller-supplied content is
         * `command`, and a blocked write attempt can legitimately
         * contain a secret the caller typed (e.g. an attempted
         * "username x secret y"). That text is NOT newly exposed
         * by this change: it already goes to the journal, is
         * already the payload of the signed ERROR observation
         * returned to the caller, and was already hashed into
         * this entry. What does change is durability and reach —
         * chain.db is permanent where the journal rotates, and it
         * is group-readable under /var/lib/virp (0750 virp:virp),
         * so group `virp` members can read attempted command
         * text. Retained deliberately: an audit record of a
         * refused command that omits the command is not an audit
         * record. If a deployment cannot accept that, scrub at
         * the caller — never here, where scrubbing would break
         * the observation/chain agreement above.
         */
        char session_id[96];
        virp_chain_native_session_name(VIRP_NATIVE_SESSION_GATE_ENFORCE,
                                       device_name, session_id,
                                       sizeof(session_id));

        const char *matched = drv->route_reason
                            ? drv->route_reason(command) : NULL;

        /* cJSON does the escaping: command text is arbitrary and
         * must never be pasted into JSON by hand. */
        char *body = NULL;
        cJSON *o = cJSON_CreateObject();
        if (o) {
            cJSON_AddStringToObject(o, "schema", "gate_rejection/1");
            cJSON_AddStringToObject(o, "device", device_name);
            cJSON_AddStringToObject(o, "driver", drv->name);
            cJSON_AddStringToObject(o, "command", command);
            cJSON_AddStringToObject(o, "classified_tier",
                                    gate_tier_name(gate_tier));
            /* gate_max_tier is the NODE-WIDE ceiling; on its own it
             * misreads a per-uid refusal (a YELLOW-classified command
             * refused under a GREEN per-uid ceiling looks like it
             * should have passed a YELLOW node-wide max). Record the
             * ceiling that ACTUALLY fired (eff_max) and where it
             * came from, so the chain body explains the decision by
             * itself. */
            cJSON_AddStringToObject(o, "gate_max_tier",
                                    gate_tier_name(state->gate_max_tier));
            cJSON_AddStringToObject(o, "effective_max_tier",
                                    gate_tier_name(eff_max));
            cJSON_AddStringToObject(o, "ceiling_source",
                                    onode_ceiling_source(state, client_uid));
            /* Which mode refused. ENFORCE entries read exactly as
             * before plus this field; a SHADOW entry can only be a
             * BLACK refusal — the one verdict SHADOW does not
             * observe-and-admit. */
            cJSON_AddStringToObject(o, "gate_mode",
                                    mode == GATE_MODE_ENFORCE ? "ENFORCE"
                                                              : "SHADOW");
            if (matched)
                cJSON_AddStringToObject(o, "matched_rule", matched);
            else
                cJSON_AddNullToObject(o, "matched_rule");
            /* Additive to gate_rejection/1 (M10): the peer uid. The
             * gate_intent and gate_execution bodies have carried it from
             * the start; a REFUSAL was the one gate record that did not
             * say who it refused. ceiling_source above says whether a
             * per-uid row decided — this says which uid. */
            json_add_uid(o, client_uid);
            cJSON_AddStringToObject(o, "message", err_msg);
            cJSON_AddBoolToObject(o, "executed", false);
            body = cJSON_PrintUnformatted(o);
            cJSON_Delete(o);
        }

        /* Commit to the body actually stored. If the body could
         * not be built, fall back to the historical
         * commit-to-message behaviour rather than losing the
         * entry — a rejection must always be recorded. */
        char artifact_hash[65];
        const char *commit_src = body ? body : err_msg;
        gate_sha256_hex(commit_src, strlen(commit_src), artifact_hash);
        char artifact_id[64];
        snprintf(artifact_id, sizeof(artifact_id),
                 "gatereject-%.16s", artifact_hash);

        /* Entry and body are one transaction now: a stored
         * rejection always has its reason recoverable, and a
         * body-store failure fails the whole append (logged
         * below) instead of stranding a commitment. The
         * body==NULL fallback keeps the historical entry-only
         * append — a rejection must always be recorded even
         * when its body could not be built. */
        virp_chain_entry_t ce;
        virp_error_t cerr = virp_chain_append_with_artifact(
                                &state->chain, session_id,
                                "gate_rejection", artifact_id,
                                artifact_hash, body, &ce);
        if (cerr == VIRP_OK) {
            if (!body)
                fprintf(stderr, "[GATE] rejection reason body could "
                        "not be built; entry %s retains only the "
                        "commitment\n", artifact_id);
            fprintf(stderr, "[GATE] rejection persisted: session=%s "
                    "seq=%lld hash=%.16s\n", session_id,
                    (long long)ce.sequence, ce.chain_entry_hash);
        } else {
            fprintf(stderr, "[GATE] rejection chain append+store "
                    "failed: %s\n", virp_error_str(cerr));
        }

        if (body) cJSON_free(body);
    }

    log_error_obs(device_name, gate_tier, err_msg);
    return virp_build_observation_tiered(out_buf, out_buf_len, out_len,
                                  state->devices[dev_idx].node_id,
                                  onode_next_seq(state),
                                  VIRP_OBS_ERROR, VIRP_SCOPE_LOCAL,
                                  gate_obs_tier(gate_tier),
                                  (const uint8_t *)err_msg,
                                  (uint16_t)strlen(err_msg),
                                  &state->okey);
}

/* =========================================================================
 * UNCHAINED-EXECUTION observation (Sep 1 review 1.3; approved half closed
 * by V39 item 1).
 *
 * The device has acted and the closer that records what it did could not be
 * committed. The one thing the caller must never receive here is an
 * ordinary success: the response says, in words, that the command executed,
 * that its outcome is not on the chain, which intent is OPEN and must be
 * reconciled against the target, and that the daemon has stopped
 * dispatching. `onode_mark_evidence_degraded()` has already latched by the
 * time this is called — this function only reports.
 *
 * `proposal_id`/`apr` are NULL on the auto-execute path and name the
 * approval on the approved-apply path. With both NULL the message is
 * byte-identical to the auto-execute wording this helper replaced; the
 * approved wording adds the approval reference and states explicitly that
 * the response cannot tell the caller whether the device changed. That
 * sentence is not decoration: on the approved path this error is returned
 * from four sites where the driver ALSO reported a failure, and the caller
 * must not read "the outcome was not chained" as "nothing happened".
 * ========================================================================= */
static virp_error_t gate_unchained_execution_obs(onode_state_t *state,
                                                 int dev_idx,
                                                 const char *device_name,
                                                 const char *command,
                                                 virp_trust_tier_t gate_tier,
                                                 const virp_chain_entry_t *intent,
                                                 const char *proposal_id,
                                                 const virp_approval_rec_t *apr,
                                                 virp_error_t cause,
                                                 uint8_t *out_buf,
                                                 size_t out_buf_len,
                                                 size_t *out_len)
{
    char err_msg[768];
    if (proposal_id && proposal_id[0]) {
        snprintf(err_msg, sizeof(err_msg),
                 "ERROR: unchained-execution: '%s' was applied on '%s' under "
                 "approval %s (approval entry %.16s) but its outcome could "
                 "not be committed to the chain (%s); intent %.16s is OPEN "
                 "and must be reconciled against the target; whether the "
                 "device changed cannot be determined from this response; "
                 "the approval is consumed and will not be retried; the "
                 "daemon is now refusing further executions "
                 "(evidence-degraded) until restart",
                 command, device_name, proposal_id,
                 (apr && apr->chain_entry_hash[0]) ? apr->chain_entry_hash
                                                   : "(none)",
                 virp_error_str(cause), intent->chain_entry_hash);
    } else {
        snprintf(err_msg, sizeof(err_msg),
                 "ERROR: unchained-execution: '%s' executed on '%s' but "
                 "its outcome could not be committed to the chain (%s); "
                 "intent %.16s is OPEN and must be reconciled against the "
                 "target; the daemon is now refusing further executions "
                 "(evidence-degraded) until restart",
                 command, device_name, virp_error_str(cause),
                 intent->chain_entry_hash);
    }
    log_error_obs(device_name, gate_tier, err_msg);
    return virp_build_observation_tiered(out_buf, out_buf_len, out_len,
                                  state->devices[dev_idx].node_id,
                                  onode_next_seq(state),
                                  VIRP_OBS_ERROR, VIRP_SCOPE_LOCAL,
                                  gate_obs_tier(gate_tier),
                                  (const uint8_t *)err_msg,
                                  (uint16_t)strlen(err_msg),
                                  &state->okey);
}

/* =========================================================================
 * OBSERVATION-UNAVAILABLE (security review M12).
 *
 * The device has been dispatched to, the chain has its record, and the
 * observation the caller asked for cannot be built. The case that
 * matters is a session-bound request (v2 HMAC, v3 Ed25519) whose session
 * closed or idled out WHILE the command ran: both paths re-check the
 * session at signing time, correctly refuse to sign, and used to return
 * the bare VIRP_ERR_SESSION_INVALID.
 *
 * That code is also what the caller gets when the session is missing
 * BEFORE dispatch, where nothing ran. So the one answer meant both "you
 * have no session, nothing happened" and "your command executed and you
 * will never see its output" — and a client that reads it the first way
 * re-establishes the session and sends the command again. For a
 * state-changing command that is the authorized-once-executed-twice
 * outcome the retry logic above goes to such lengths to prevent.
 *
 * So after dispatch the answer is a statement, signed with the O-Key:
 * the command was dispatched, its record is on the chain, and the
 * session-bound observation could not be produced. It is an ERROR
 * observation carrying NO device output, which is why this is not the
 * "downgrade to master-key signing" the v2 path forbids: nothing the
 * device returned is being vouched for under the wrong key. The device
 * bytes are simply not delivered, and the message says so.
 *
 * Fixed text first, command last and bounded: whatever is cut off when a
 * long command meets the payload limit, it is never the part that says
 * the command ran.
 *
 * `staged_error` is the v3 wrapper's case where the result it could not
 * wrap was itself an ERROR observation (a refusal, an unknown outcome):
 * the device may NOT have acted, and that text is the only account of
 * what happened, so it is relayed rather than replaced by a claim of
 * execution.
 * ========================================================================= */
static virp_error_t gate_observation_unavailable_obs(onode_state_t *state,
                                    uint32_t node_id,
                                    const char *device_name,
                                    const char *command,
                                    uint8_t obs_tier,
                                    const virp_chain_entry_t *intent,
                                    const char *staged_error,
                                    size_t staged_error_len,
                                    virp_error_t cause,
                                    uint8_t *out_buf, size_t out_buf_len,
                                    size_t *out_len)
{
    const char *what = cause == VIRP_ERR_SESSION_INVALID
        ? "the session ended before a session-bound observation could be "
          "produced"
        : "the signed observation could not be produced";

    char ref[128];
    if (intent)
        snprintf(ref, sizeof(ref), "intent %.16s", intent->chain_entry_hash);
    else
        snprintf(ref, sizeof(ref), "chain session gate-enforce:%.63s",
                 device_name);

    char err_msg[768];
    if (staged_error) {
        snprintf(err_msg, sizeof(err_msg),
                 "ERROR: observation-unavailable: %s (%s) for a request on "
                 "'%s'; this is NOT a statement that nothing happened — the "
                 "result that could not be delivered was: [%.*s] command: "
                 "'%.160s'",
                 what, virp_error_str(cause), device_name,
                 (int)(staged_error_len > 300 ? 300 : staged_error_len),
                 staged_error, command);
    } else {
        snprintf(err_msg, sizeof(err_msg),
                 "ERROR: observation-unavailable: the command was DISPATCHED "
                 "to '%s' and its result is recorded (%s), but %s (%s); the "
                 "device output is NOT in this response and re-running the "
                 "command would execute it a second time — reconcile "
                 "against the chain record or the target. command: '%.200s'",
                 device_name, ref, what, virp_error_str(cause), command);
    }
    fprintf(stderr, "[ERROR-OBS] device=%s executed=%s reason=\"%s\"\n",
            device_name, staged_error ? "see-staged-result" : "yes", err_msg);
    return virp_build_observation_tiered(out_buf, out_buf_len, out_len,
                                  node_id, onode_next_seq(state),
                                  VIRP_OBS_ERROR, VIRP_SCOPE_LOCAL,
                                  obs_tier > VIRP_TIER_RED ? VIRP_TIER_RED
                                                           : obs_tier,
                                  (const uint8_t *)err_msg,
                                  (uint16_t)strlen(err_msg),
                                  &state->okey);
}

virp_error_t onode_apply_obs(onode_state_t *state,
                             const char *proposal_id,
                             uint8_t obs_version,
                             uid_t client_uid,
                             uint8_t *out_buf, size_t out_buf_len,
                             size_t *out_len)
{
    if (!state || !proposal_id || !proposal_id[0] || !out_buf || !out_len)
        return VIRP_ERR_NULL_PTR;

    if (!state->approval_dir[0])
        return VIRP_ERR_APPROVAL_STORE_ABSENT;

    /* The daemon owns the store, so the daemon reads it. The client used
     * to do this and then hand device/command back to us; now neither
     * field reaches this path from the requester at all. */
    virp_proposal_rec_t prop;
    virp_error_t lerr = virp_approval_load_proposal(state->approval_dir,
                                                    proposal_id, &prop);
    if (lerr != VIRP_OK) {
        fprintf(stderr, "[GATE] apply could not resolve proposal=%s from "
                "%s: %s\n", proposal_id, state->approval_dir,
                virp_error_str(lerr));
        return lerr;
    }

    return onode_execute_obs_ex(state, prop.device, prop.command,
                                obs_version, proposal_id, client_uid,
                                out_buf, out_buf_len, out_len);
}


/* Execute-v3 payload profile XO1: 8-byte magic followed by the existing
 * authenticated v1 observation subheader (type, scope, BE16 length) and body.
 * No header/reserved-byte or canonical chain changes. Legacy output is local
 * staging only; it is never returned when v3 was requested. */

/* A consumed approval is an event even though no device I/O follows.
 * The outcome ID is populated only if that outcome actually exists. A crash
 * after intent leaves a null outcome, never an invented successful result. */
static virp_error_t replay_refusal_record(onode_state_t *state,
    const char *device, const char *proposal_id, const char *command,
    uid_t client_uid)
{
    if (!state->chain_enabled) return VIRP_OK;
    char outcome[64], session[96], artifact[96], hash[65];
    snprintf(outcome, sizeof(outcome), "outcome:%s", proposal_id);
    bool exists = false;
    virp_error_t err = virp_chain_artifact_type_exists(&state->chain,
        outcome, "outcome", &exists);
    if (err != VIRP_OK) { onode_mark_evidence_degraded(state, device, "replay lookup"); return err; }
    cJSON *o = cJSON_CreateObject(); if (!o) return VIRP_ERR_BUFFER_TOO_SMALL;
    cJSON_AddStringToObject(o, "schema", "gate_rejection/1");
    cJSON_AddStringToObject(o, "reason", "approval_reused");
    cJSON_AddNumberToObject(o, "error_code", VIRP_ERR_APPROVAL_REUSED);
    cJSON_AddStringToObject(o, "approval_id", proposal_id);
    cJSON_AddStringToObject(o, "proposal_id", proposal_id);
    cJSON_AddStringToObject(o, "device", device);
    cJSON_AddStringToObject(o, "command", command);
    json_add_uid(o, client_uid);      /* who tried the replay (M10) */
    cJSON_AddBoolToObject(o, "executed", false);
    if (exists) cJSON_AddStringToObject(o, "original_outcome_id", outcome);
    else { cJSON_AddNullToObject(o, "original_outcome_id");
        cJSON_AddStringToObject(o, "outcome_status", "not_recorded"); }
    char *body = cJSON_PrintUnformatted(o); cJSON_Delete(o);
    if (!body) return VIRP_ERR_BUFFER_TOO_SMALL;
    gate_sha256_hex(body, strlen(body), hash);
    virp_chain_native_session_name(VIRP_NATIVE_SESSION_GATE_ENFORCE, device,
                                   session, sizeof(session));
    snprintf(artifact, sizeof(artifact), "replay:%s:%u", proposal_id, onode_next_seq(state));
    virp_chain_entry_t ce;
    err = virp_chain_append_with_artifact(&state->chain, session,
        "gate_rejection", artifact, hash, body, &ce);
    cJSON_free(body);
    if (err != VIRP_OK) onode_mark_evidence_degraded(state, device, "replay rejection");
    return err;
}

static virp_error_t onode_execute_legacy(onode_state_t *, const char *,
    const char *, int, const char *, uid_t, uint8_t *, size_t, size_t *);

static _Thread_local struct {
    virp_policy_action_t action;
    virp_policy_t *policy;
    int64_t ticket;
    bool known;
    /* Non-NULL when the owner policy REFUSED this request before any
     * dispatch: the BLACK-nn reason code. `policy` stays NULL in that
     * case — nothing was admitted — and onode_execute_legacy answers
     * with policy_refuse_obs() before it does anything else (M9). */
    const char *refusal;
    uid_t refusal_uid;
    /* What the device did, and (port.config.read only) the port mode the
     * returned stanza shows. Zero = NOT_SENT / UNCAPTURED, which is the
     * truth until the driver has been called. */
    virp_policy_outcome_t outcome;
    virp_port_config_t port_config;
} policy_call;

/* =========================================================================
 * Owner-policy refusal — the chain record and the signed answer
 * (security review M9).
 *
 * A request the owner policy refused — a principal with no rule for the
 * operation, an expired grant, a protected resource, a command outside
 * the closed grammar, or a device this node does not serve — used to end
 * in `return VIRP_ERR_ACTION_FORBIDDEN`. One line on stderr, a bare
 * 4-byte code to the caller, and NOTHING on the chain. Every tier refusal
 * beside it writes a gate_rejection/1 and answers with a signed ERROR
 * observation, so on a policy-mode node the most important refusals —
 * the ones that are the owner's boundary rather than a tier table — were
 * the only ones an audit could not find and a caller could not prove.
 *
 * Shape, deliberately parallel to separator_refuse_chain():
 *
 *  - schema gate_rejection/1 with refusal_stage "owner-policy" and the
 *    policy's own reason code, so a reader does not mistake this for a
 *    tier decision. classified_tier is UNCLASSIFIED for audit honesty:
 *    the driver's classifier never ran.
 *  - NO PROPOSAL. A policy refusal is not approvable — an approval cannot
 *    add a rule the owner did not write (tests/test_policy_daemon.c pins
 *    that a genuine approval still cannot override Observe or a
 *    protected resource) — so no escalation path is offered.
 *  - session "gate-enforce:<device>" for a device this node serves, so
 *    it interleaves with that device's other gate records; the fixed
 *    "gate-enforce:_unknown" otherwise, for M3's reason: the caller does
 *    not get to name a chain session.
 *
 * The command is recorded in full in the chain body (cJSON escapes it).
 * In the observation it is rendered printable and bounded: this refusal
 * runs BEFORE the separator check, so the text may carry control bytes,
 * and a signed payload should not relay them.
 *
 * Best-effort like the other rejection writes: a chain failure is logged
 * and never weakens the refusal, which has already been decided.
 *
 * Returned through onode_execute_legacy rather than straight from
 * onode_execute_obs_ex so that a v3 node wraps it exactly as it wraps
 * every other refusal — a v3 caller never receives a v1 answer.
 * ========================================================================= */
static virp_error_t policy_refuse_obs(onode_state_t *state,
                                      const char *device_name,
                                      const char *command,
                                      const char *why, const char *detail,
                                      uid_t client_uid,
                                      uint8_t *out_buf, size_t out_buf_len,
                                      size_t *out_len)
{
    int dev_idx = find_device(state, device_name);
    bool known = dev_idx >= 0;
    if (!why || !why[0]) why = "BLACK-13";

    char shown[201];
    size_t n = 0;
    for (const unsigned char *p = (const unsigned char *)command;
         *p && n < sizeof(shown) - 1; p++)
        shown[n++] = (*p < 0x20 || *p == 0x7f) ? '?' : (char)*p;
    shown[n] = '\0';

    /* `detail` is set only by the apply-time port check, which refuses
     * AFTER the daemon itself read the port: the command was not
     * dispatched, but it is not true that nothing was. */
    char err_msg[640];
    if (detail)
        snprintf(err_msg, sizeof(err_msg),
                 "ERROR: owner policy refused '%s'%s on '%s' (%s: %s); the "
                 "command was not dispatched",
                 shown, command[n] ? "..." : "", device_name, why, detail);
    else
        snprintf(err_msg, sizeof(err_msg),
                 "ERROR: owner policy refused '%s'%s on '%s' (%s%s); nothing "
                 "was dispatched",
                 shown, command[n] ? "..." : "", device_name, why,
                 known ? "" : ", device not served by this node");

    fprintf(stderr, "[POLICY] %s uid=%ld device=%s: operation refused "
            "before dispatch\n", why,
            (client_uid == (uid_t)-1) ? -1L : (long)client_uid, device_name);

    if (state->chain_enabled) {
        char session_id[96];
        /* From the native session table, like every other producer
         * (issue #34): never formatted by hand. */
        virp_chain_native_session_name(VIRP_NATIVE_SESSION_GATE_ENFORCE,
                 known ? device_name : ONODE_SEPARATOR_UNKNOWN_DEVICE,
                 session_id, sizeof(session_id));

        char *body = NULL;
        cJSON *o = cJSON_CreateObject();
        if (o) {
            cJSON_AddStringToObject(o, "schema", "gate_rejection/1");
            cJSON_AddStringToObject(o, "device", device_name);
            cJSON_AddBoolToObject(o, "device_known", known);
            cJSON_AddStringToObject(o, "refusal_stage", "owner-policy");
            cJSON_AddStringToObject(o, "reason", why);
            if (detail) cJSON_AddStringToObject(o, "detail", detail);
            cJSON_AddStringToObject(o, "command", command);
            cJSON_AddStringToObject(o, "classified_tier", "UNCLASSIFIED");
            cJSON_AddStringToObject(o, "gate_mode", "ENFORCE");
            if (client_uid == (uid_t)-1)
                cJSON_AddNullToObject(o, "uid");
            else
                cJSON_AddNumberToObject(o, "uid", (double)client_uid);
            cJSON_AddStringToObject(o, "message", err_msg);
            cJSON_AddBoolToObject(o, "executed", false);
            body = cJSON_PrintUnformatted(o);
            cJSON_Delete(o);
        }
        char artifact_hash[65];
        const char *commit_src = body ? body : err_msg;
        gate_sha256_hex(commit_src, strlen(commit_src), artifact_hash);
        /* The sequence number keeps two refusals of the same command by
         * the same uid from sharing an artifact id (the body carries no
         * clock). */
        char artifact_id[64];
        snprintf(artifact_id, sizeof(artifact_id), "policyreject-%.16s-%u",
                 artifact_hash, onode_next_seq(state));

        virp_chain_entry_t ce;
        virp_error_t cerr = virp_chain_append_with_artifact(
                                &state->chain, session_id, "gate_rejection",
                                artifact_id, artifact_hash, body, &ce);
        if (cerr == VIRP_OK)
            fprintf(stderr, "[GATE] policy rejection persisted: session=%s "
                    "seq=%lld hash=%.16s reason=%s\n", session_id,
                    (long long)ce.sequence, ce.chain_entry_hash, why);
        else
            fprintf(stderr, "[GATE] policy rejection chain append+store "
                    "failed: %s\n", virp_error_str(cerr));
        if (body) cJSON_free(body);
    }

    log_error_obs(device_name, VIRP_TIER_UNCLASSIFIED, err_msg);
    return virp_build_observation_tiered(out_buf, out_buf_len, out_len,
                                  known ? state->devices[dev_idx].node_id
                                        : state->node_id,
                                  onode_next_seq(state),
                                  VIRP_OBS_ERROR, VIRP_SCOPE_LOCAL,
                                  VIRP_TIER_UNCLASSIFIED,
                                  (const uint8_t *)err_msg,
                                  (uint16_t)strlen(err_msg),
                                  &state->okey);
}

static virp_error_t policy_driver_execute(const virp_driver_t *drv,
    virp_conn_t *conn, const char *command, virp_exec_result_t *result)
{
    policy_call.known = false;
    exec_receipt.dispatched = true;
    if (policy_call.policy) virp_policy_dispatch_enter(&policy_call.action);
    virp_error_t err = drv->execute(conn, command, result);
    virp_policy_dispatch_leave();
    policy_call.known = err == VIRP_OK &&
        (result->no_dispatch || result->disposition == VIRP_DISPOSITION_NOT_SENT ||
         result->disposition == VIRP_DISPOSITION_EXECUTED_CONFIRMED ||
         result->disposition == VIRP_DISPOSITION_EXECUTED_FAILED);
    /* This closes dispatch uncertainty, NOT an application success assertion.
     * Preserve exit_code_trusted and the original disposition in signed evidence. */
    /* The journal additionally records WHAT the device did. Only a
     * confirmed success is ACCEPTED: a restoration is admissible against
     * nothing else (virp_policy_reserve). */
    policy_call.outcome = VIRP_POLICY_NOT_SENT;
    memset(&policy_call.port_config, 0, sizeof(policy_call.port_config));
    if (policy_call.known &&
        !(result->no_dispatch || result->disposition == VIRP_DISPOSITION_NOT_SENT)) {
        policy_call.outcome =
            result->disposition == VIRP_DISPOSITION_EXECUTED_CONFIRMED && result->success
                ? VIRP_POLICY_ACCEPTED : VIRP_POLICY_REJECTED;
        if (policy_call.policy && policy_call.outcome == VIRP_POLICY_ACCEPTED &&
            !result->output_truncated &&
            result->output_len <= sizeof(result->output))
            virp_policy_port_config(&policy_call.action, result->output,
                                    result->output_len,
                                    &policy_call.port_config);
    }
    return err;
}

static virp_error_t onode_execute_policy_impl(onode_state_t *, const char *,
    const char *, int, const char *, uid_t, uint8_t *, size_t, size_t *);

virp_error_t onode_execute_obs_ex(onode_state_t *state,
    const char *device_name, const char *command, int obs_version,
    const char *proposal_id, uid_t client_uid,
    uint8_t *out_buf, size_t out_buf_len, size_t *out_len)
{
    if (!state || !device_name || !command || !out_buf || !out_len)
        return VIRP_ERR_NULL_PTR;
    *out_len = 0;
    if (policy_call.policy) return VIRP_ERR_ACTION_FORBIDDEN; /* no recursion */
    memset(&policy_call, 0, sizeof(policy_call));
    if (state->policy) {
        int idx = find_device(state, device_name);
        const char *why = "BLACK-13";
        if (idx < 0 || virp_policy_check(state->policy, client_uid,
                &state->devices[idx], command, &policy_call.action, &why)) {
            /* REFUSED — but as a record and a signed answer, not a bare
             * code (M9). policy_call.policy stays NULL: nothing was
             * admitted, no reservation is made, and the legacy path
             * answers with policy_refuse_obs() before it does anything
             * else. The caller's ORIGINAL command text is what gets
             * recorded; the policy never produced a normalized form. */
            policy_call.refusal = why ? why : "BLACK-13";
            policy_call.refusal_uid = client_uid;
        } else {
            policy_call.policy = state->policy;
            command = policy_call.action.command;
        }
    }
    virp_error_t err = onode_execute_policy_impl(state, device_name, command,
        obs_version, proposal_id, client_uid, out_buf, out_buf_len, out_len);
    /* Bind the exact frame about to be returned — BEFORE the policy
     * journal is settled and before anything is sent.
     *
     * If the binding cannot be written and the request REACHED THE
     * DEVICE, the frame is withheld: the caller gets an error, never an
     * observation the chain has not bound, and the daemon latches
     * evidence-degraded so the journal entry below settles UNKNOWN
     * (mutations then wait for owner reconciliation) instead of done.
     * The device is not contacted again.
     *
     * If the request never reached the device (a refusal), nothing
     * uncertain happened: the refusal frame is returned as it is, simply
     * unbound, and its receipt says so. Latching the daemon degraded for
     * a refusal would claim a device action that never took place. */
    if (exec_receipt.want_binding && state->chain_enabled &&
        err == VIRP_OK && *out_len > 0) {
        snprintf(exec_receipt.command, sizeof(exec_receipt.command), "%s",
                 command);
        exec_receipt.dev_idx = find_device(state, device_name);
        /* Only for a device this node actually has. device_name is the
         * caller's text; binding a frame under a name that is not a
         * device would let a client create gate sessions at will. Such a
         * request's error frame is simply not bound, and its receipt
         * says so. */
        virp_error_t berr = exec_receipt.dev_idx < 0 ? VIRP_OK :
            gate_emit_frame_binding(state, device_name,
                                    client_uid, out_buf, *out_len);
        if (berr != VIRP_OK && exec_receipt.dispatched) {
            onode_mark_evidence_degraded(state, device_name,
                                         "observation frame binding");
            *out_len = 0;
            err = VIRP_ERR_EVIDENCE_UNAVAILABLE;
        }
    }
    if (policy_call.ticket > 0) {
        pthread_mutex_lock(&state->state_mutex);
        bool degraded = state->evidence_degraded;
        pthread_mutex_unlock(&state->state_mutex);
        if (virp_policy_finish(policy_call.policy, policy_call.ticket,
                policy_call.known && err == VIRP_OK && !degraded,
                policy_call.outcome, &policy_call.port_config))
            err = VIRP_ERR_ACTION_FORBIDDEN; /* durable pending remains */
    }
    memset(&policy_call, 0, sizeof(policy_call));
    return err;
}

static virp_error_t onode_execute_policy_impl(onode_state_t *state,
    const char *device_name, const char *command, int obs_version,
    const char *proposal_id, uid_t client_uid,
    uint8_t *out_buf, size_t out_buf_len, size_t *out_len)
{
    if (!state || !device_name || !command || !out_buf || !out_len)
        return VIRP_ERR_NULL_PTR;
    if (obs_version < 1 || obs_version > 3) return VIRP_ERR_VERSION_MISMATCH;
    if (obs_version != 3 && !state->execute_v3)
        return onode_execute_legacy(state, device_name, command, obs_version,
            proposal_id, client_uid, out_buf, out_buf_len, out_len);
    *out_len = 0;
    /* v3 needs a signed chain and a loaded observation key. It no longer
     * needs them to be the SAME key (security review M21): the daemon
     * used to refuse v3 unless the observation key's public half equalled
     * the chain-signing key's, which made one Ed25519 key sign two
     * unrelated kinds of statement — chain entries and device
     * observations — so that rotating or compromising either meant
     * rotating both. They are separate options now (-S and -O); the same
     * key in both is still accepted, as the configuration deployed before
     * the split. */
    if (!state->chain_enabled || !state->chain.sign_enabled ||
        !state->obskey_loaded)
        return VIRP_ERR_KEY_NOT_LOADED;
    if (out_buf_len < VIRP_MAX_MESSAGE_SIZE) return VIRP_ERR_BUFFER_TOO_SMALL;
    char canonical[512];
    if (virp_canonicalize_command(command, canonical, sizeof(canonical)) < 0)
        return VIRP_ERR_INVALID_LENGTH;
    onode_session_lock(state);
    uint64_t session_generation = state->ctx ? state->ctx->session.generation : 0;
    uint8_t session_id[16] = {0};
    if (state->ctx) memcpy(session_id, state->ctx->session.session_id, sizeof(session_id));
    /* The session must be active AND this caller's (M19): a uid that did
     * not bind it has no session, whatever another uid negotiated. The
     * generation re-check after the legacy stage already refuses a
     * session replaced mid-command, owner included. */
    bool active = state->ctx &&
        virp_session_require_active(state->ctx) == VIRP_OK &&
        state->ctx->session.session_key_valid &&
        onode_session_usable_by(state, client_uid);
    pthread_mutex_unlock(&state->session_mutex);
    if (!active) return VIRP_ERR_SESSION_INVALID;
    uint8_t legacy[VIRP_MAX_MESSAGE_SIZE]; size_t legacy_len = 0;
    execute_wrapping_v3 = true;
    virp_error_t err = onode_execute_legacy(state, device_name, command, 1,
        proposal_id, client_uid, legacy, sizeof(legacy), &legacy_len);
    execute_wrapping_v3 = false;
    if (err != VIRP_OK) return err;
    if (legacy_len < 60 || legacy[0] != 1 ||
        (legacy[56] != VIRP_OBS_DEVICE_OUTPUT && legacy[56] != VIRP_OBS_ERROR))
        return VIRP_ERR_INVALID_LENGTH;
    uint8_t payload[VIRP_MAX_MESSAGE_SIZE];
    size_t payload_len = 8 + legacy_len - 56;
    if (payload_len > VIRP_MAX_MESSAGE_SIZE - VIRP_OBS_V3_MIN_SIZE)
        return VIRP_ERR_MESSAGE_TOO_LARGE;
    memcpy(payload, "VIRP-XO1", 8);
    memcpy(payload + 8, legacy + 56, legacy_len - 56);
    int idx = find_device(state, device_name);
    uint64_t device_id = idx >= 0 ? state->devices[idx].device_id : 0;
    onode_session_lock(state);
    if (!state->ctx || virp_session_require_active(state->ctx) != VIRP_OK ||
        !state->ctx->session.session_key_valid ||
        state->ctx->session.generation != session_generation ||
        memcmp(state->ctx->session.session_id, session_id, sizeof(session_id)))
        err = VIRP_ERR_SESSION_INVALID;
    else err = virp_build_observation_ed25519(state->ctx, &state->obskey,
        state->node_id, device_id, legacy[9],
        ++state->ctx->session.last_seq, command,
        idx >= 0 ? onode_typed_profile(state, idx) : NULL,
        payload, payload_len, out_buf, out_buf_len, out_len);
    pthread_mutex_unlock(&state->session_mutex);
    if (err != VIRP_OK) {
        /* The legacy path has RUN — the request was processed, and for a
         * staged DEVICE_OUTPUT the device acted — and the v3 observation
         * cannot be produced (session gone, or signing failed). A bare
         * error here is indistinguishable from the pre-dispatch
         * SESSION_INVALID above and invites a blind retry (M12). Say
         * what happened, O-Key-signed, with no device bytes. A staged
         * ERROR is relayed as text: it may be the only account of a
         * refusal or of an unknown outcome. */
        bool staged_err = legacy[56] == VIRP_OBS_ERROR;
        virp_error_t ferr = gate_observation_unavailable_obs(state,
            idx >= 0 ? state->devices[idx].node_id : state->node_id,
            device_name, command, legacy[9], NULL,
            staged_err ? (const char *)legacy + 60 : NULL,
            staged_err ? legacy_len - 60 : 0,
            err, out_buf, out_buf_len, out_len);
        if (ferr == VIRP_OK) return VIRP_OK;
        *out_len = 0;
    }
    return err;
}

static virp_error_t onode_execute_legacy(onode_state_t *state,
                                  const char *device_name,
                                  const char *command,
                                  int obs_version,
                                  const char *proposal_id,
                                  uid_t client_uid,
                                  uint8_t *out_buf, size_t out_buf_len,
                                  size_t *out_len)
{
    if (!state || !device_name || !command || !out_buf || !out_len)
        return VIRP_ERR_NULL_PTR;
    if (obs_version != 1 && obs_version != 2)
        return VIRP_ERR_VERSION_MISMATCH;

    /* ── Layer 0: owner-policy refusal (M9) ───────────────────────────
     * onode_execute_obs_ex already decided this request is refused; all
     * that is left is to record it and say so, signed. First thing in
     * this function so nothing below — separator scan, session probe,
     * device or driver lookup — runs for a request the owner's policy
     * has already turned away. */
    if (policy_call.refusal)
        return policy_refuse_obs(state, device_name, command,
                                 policy_call.refusal, NULL,
                                 policy_call.refusal_uid,
                                 out_buf, out_buf_len, out_len);

    /* ── Layer 1: single-command boundary ─────────────────────────────
     * Every classifier prefix-matches from index 0 while the drivers
     * send the WHOLE string to the device, so "show version\nreload"
     * classified GREEN on its first line and the reload reached the wire
     * ungated. Reject separator-carrying commands here, at the TOP:
     *
     *  - This is the one point BOTH request ingresses pass through.
     *    parse_batch_commands() is a second, independent parse that
     *    never touches parse_request(), so a check placed at either
     *    parser would miss the other; both converge here.
     *  - It precedes the v2 canonicalization probe below, so the signed
     *    command hash is never computed over a string we will refuse.
     *  - It precedes gate_classify(), so no classifier in any driver can
     *    tier a multi-command string in the first place.
     *
     * Batch items each arrive here on their own thread, so one bad item
     * yields its own signed rejection while siblings are still examined
     * individually — the per-item contract from af92763.
     *
     * The refusal is a HARD RETURN, not a gate decision. It is NOT
     * mediated by gate_tier_blocks and never reaches
     * gate_effective_mode, so a SHADOW-mode driver cannot log-and-
     * proceed past it — which matters because linux and wazuh run with
     * SHADOW overrides in production. Do not convert this into a
     * gate-tier verdict: SHADOW would then execute the command.
     * (test_onode.c pins this for both SHADOW forms.)
     *
     * The observation carries UNCLASSIFIED purely for audit honesty —
     * the command was never classified. That tier is not what blocks it.
     */
    {
        char why[160];
        if (virp_command_check_separators(command, why, sizeof(why)) != 0) {
            char err_msg[256];
            snprintf(err_msg, sizeof(err_msg),
                     "ERROR: multi-command / illegal separator rejected "
                     "for '%s': %s", device_name, why);
            /* Resolve the device BEFORE recording, so the chain session
             * is one this node owns and not one the caller named (M3).
             * Nothing else about the ordering moves: this is still ahead
             * of the v2 canonicalization probe and of every classifier. */
            const char *session_device =
                find_device(state, device_name) >= 0
                    ? device_name : ONODE_SEPARATOR_UNKNOWN_DEVICE;
            separator_refuse_chain(state, session_device, device_name,
                                   command, why, err_msg, client_uid);
            log_error_obs(device_name, VIRP_TIER_UNCLASSIFIED, err_msg);
            return virp_build_observation_tiered(
                        out_buf, out_buf_len, out_len,
                        state->node_id, onode_next_seq(state),
                        VIRP_OBS_ERROR, VIRP_SCOPE_LOCAL,
                        VIRP_TIER_UNCLASSIFIED,
                        (const uint8_t *)err_msg, (uint16_t)strlen(err_msg),
                        &state->okey);
        }
    }

    /*
     * v2 requires an ACTIVE session BEFORE any device I/O. Checked
     * again at signing time (the session can idle out mid-command),
     * but failing early avoids running a command whose observation
     * could never be delivered in the requested form.
     */
    if (obs_version == 2) {
        onode_session_lock(state);
        /* ... and it must be THIS caller's session (M19). */
        bool ok = state->ctx &&
                  virp_session_require_active(state->ctx) == VIRP_OK &&
                  state->ctx->session.session_key_valid &&
                  onode_session_usable_by(state, client_uid);
        pthread_mutex_unlock(&state->session_mutex);
        if (!ok)
            return VIRP_ERR_SESSION_INVALID;

        /* The v2 header binds SHA-256 of the canonicalized command,
         * which virp_sign_observation_v2 canonicalizes into a 512-byte
         * buffer. Check that limit BEFORE any device I/O — otherwise
         * an over-long command would execute on the device and only
         * then fail signing, leaving a state change with no signed
         * observation of it. */
        char canon_probe[512];
        if (virp_canonicalize_command(command, canon_probe,
                                      sizeof(canon_probe)) < 0)
            return VIRP_ERR_INVALID_LENGTH;
    }

    /* Find device */
    int dev_idx = find_device(state, device_name);
    if (dev_idx < 0) {
        /* Device not found — signed ERROR observation. UNCLASSIFIED is
         * the honest tier: with no device there is no driver, so the
         * command was never classified. */
        char err_msg[256];
        snprintf(err_msg, sizeof(err_msg), "ERROR: device '%s' not found", device_name);
        log_error_obs(device_name, VIRP_TIER_UNCLASSIFIED, err_msg);
        return virp_build_observation_tiered(out_buf, out_buf_len, out_len,
                                      state->node_id, onode_next_seq(state),
                                      VIRP_OBS_ERROR, VIRP_SCOPE_LOCAL,
                                      VIRP_TIER_UNCLASSIFIED,
                                      (const uint8_t *)err_msg, (uint16_t)strlen(err_msg),
                                      &state->okey);
    }

    /*
     * Driver lookup and gate classification happen BEFORE any connection
     * attempt so every error observation below can carry the command's
     * true classified tier. (get_connection() also fails on a missing
     * driver, so hoisting the lookup changes no behavior.)
     */
    const virp_driver_t *drv = virp_driver_lookup(state->devices[dev_idx].vendor);
    if (!drv) {
        char err_msg[256];
        snprintf(err_msg, sizeof(err_msg),
                 "ERROR: no driver for '%s'", device_name);
        log_error_obs(device_name, VIRP_TIER_UNCLASSIFIED, err_msg);
        return virp_build_observation_tiered(out_buf, out_buf_len, out_len,
                                      state->devices[dev_idx].node_id,
                                      onode_next_seq(state),
                                      VIRP_OBS_ERROR, VIRP_SCOPE_LOCAL,
                                      VIRP_TIER_UNCLASSIFIED,
                                      (const uint8_t *)err_msg,
                                      (uint16_t)strlen(err_msg),
                                      &state->okey);
    }
    /* Under owner policy the driver's classifier is STILL consulted (H4):
     * the tier is the stricter of the two, and a driver BLACK stands
     * unless this is the policy's typed reboot. `command` here is
     * policy_call.action.command — onode_execute_obs_ex substituted the
     * policy-normalized form before calling down. */
    virp_trust_tier_t gate_tier = policy_call.policy
        ? gate_policy_tier(drv, &policy_call.action)
        : gate_classify(drv, command);

    /* Approval-apply state: set when a valid, consumed approval admits a
     * gate-blocked command; the post-execution paths then emit the
     * OUTCOME chain entry. */
    bool approved = false;
    virp_approval_rec_t apr;
    memset(&apr, 0, sizeof(apr));

    /* Gate decision, hoisted to function scope so the post-execution paths
     * can record what admitted this command in the gate_execution chain
     * entry. Both are set inside the gate block below, which is
     * unconditional and runs before anything can execute. */
    onode_gate_mode_t gate_mode = GATE_MODE_SHADOW;
    virp_trust_tier_t gate_eff_max = VIRP_TIER_UNCLASSIFIED;

    /*
     * Per-device execution lock — serializes all command execution on
     * this connection so that batch_execute threads targeting the same
     * device do not race on the libssh2 session.
     */
    pthread_mutex_lock(&state->exec_mutex[dev_idx]);

    /* L1: the device is deliberately NOT connected yet. The gate below
     * decides admit/refuse FIRST; only an admitted request connects (just
     * before drv->execute). An over-tier command under ENFORCE is now
     * refused with no connection attempt, no auth, no session allocation
     * and no connect audit noise — the classification alone decides it. */

    /* ── Tier-enforcement gate (Phase B/C) ────────────────────────────
     * Classify at the boundary, decide allow/block against the configured
     * max tier, and log. BLACK is refused unconditionally in BOTH modes;
     * for every other tier SHADOW logs and proceeds while ENFORCE
     * hard-rejects over-tier / unclassified commands before the driver
     * runs. The
     * classified tier (computed above, before the connection attempt) is
     * function-scoped so the success observation below can be stamped
     * with it (Phase C truth-fix). */
    {
        onode_gate_mode_t mode = policy_call.policy ? GATE_MODE_ENFORCE : gate_effective_mode(state, drv->name);
        /* Effective ceiling = the connecting socket client's per-uid
         * entry when it has one, else the node-wide gate_max_tier. A
         * remote requester capped at GREEN thus has YELLOW/RED blocked
         * (and therefore proposal-only) while uids without an entry keep
         * the node-wide ceiling. client_uid == (uid_t)-1 (internal
         * callers) leaves gate_max_tier unchanged. */
        virp_trust_tier_t eff_max = policy_call.policy ? policy_call.action.ceiling : onode_effective_max_tier(state, client_uid);
        bool block = gate_tier_blocks(gate_tier, eff_max);

        gate_mode = mode;
        gate_eff_max = eff_max;

        /* ENFORCE states what it did; only SHADOW speaks hypothetically.
         * The old unconditional "would-block"/"would-allow" wording made
         * an ENFORCE rejection read like a logged-but-executed change.
         * BLACK logs "block" in BOTH modes — its refusal below is
         * unconditional, so there is nothing hypothetical to report.
         * threshold= reports the EFFECTIVE ceiling (the per-uid entry
         * when one applies) so the log shows what actually decided this
         * connection. */
        fprintf(stderr,
                "[GATE] mode=%s device=%s driver=%s tier=%s threshold=%s "
                "uid=%ld decision=%s command=\"%s\"\n",
                mode == GATE_MODE_ENFORCE ? "ENFORCE" : "SHADOW",
                device_name, drv->name,
                gate_tier_name(gate_tier),
                gate_tier_name(eff_max),
                (client_uid == (uid_t)-1) ? -1L : (long)client_uid,
                (gate_tier == VIRP_TIER_BLACK)
                    ? "block"
                : mode == GATE_MODE_ENFORCE
                    ? (block ? "block" : "allow")
                    : (block ? "would-block" : "would-allow"),
                command);

        /* ── BLACK: refuse, always. ───────────────────────────────────
         * BLACK means inexpressible, and inexpressible is not
         * mode-dependent. SHADOW exists to OBSERVE what enforcement
         * would have done for GREEN, YELLOW, RED and UNCLASSIFIED — it
         * must never turn inexpressible into executable. This branch
         * therefore runs BEFORE any mode check, and before the
         * approval-apply path below: BLACK is unapprovable, so an
         * apply reference on a BLACK command is not even examined (and
         * its approval, if one somehow exists, is not consumed). The
         * refusal is recorded exactly like an ENFORCE rejection — same
         * gate_rejection/1 entry, with gate_mode naming the mode that
         * refused — so the chain shows a BLACK was attempted and
         * refused under SHADOW rather than leaving that to be inferred
         * from an absence. Several drivers carry their own BLACK
         * backstop in execute(); this branch is what makes the
         * guarantee driver-independent (PAN-OS had no backstop). */
        if (gate_tier == VIRP_TIER_BLACK) {
            pthread_mutex_unlock(&state->exec_mutex[dev_idx]);
            return gate_refuse_obs(state, device_name, dev_idx, drv,
                                   command, gate_tier, eff_max, mode,
                                   client_uid, obs_version,
                                   out_buf, out_buf_len, out_len);
        }

        if (mode == GATE_MODE_ENFORCE && block &&
            proposal_id && proposal_id[0]) {
            /*
             * APPLY: a re-submission carrying an approval reference.
             * Verification order (each failure a distinct code):
             * signature → command_hash → device → TTL → single-use
             * consume (durable; persist failure fails closed). BLACK
             * stays unapprovable, and an unconfigured approval store
             * verifies nothing (fail closed).
             */
            /*
             * BLACK is unapprovable BY DESIGN, and the unconditional
             * BLACK branch above refuses before this apply path can
             * run — the TIER_VIOLATION arm below is a retained belt,
             * not the primary refusal. The consequence stands: a
             * classifier that returns BLACK makes its commands
             * permanently un-escalatable (the propose→approve→apply
             * path dead-ends), which is the intent for the
             * destructive never-tier; anything merely dangerous
             * belongs in RED (blocked, but approvable).
             */
            virp_error_t aerr;
            if (gate_tier == VIRP_TIER_BLACK)
                aerr = VIRP_ERR_TIER_VIOLATION;
            else if (!state->approval_dir[0] || !state->approvers_loaded)
                aerr = VIRP_ERR_KEY_NOT_LOADED;
            else
                /* VERIFY ONLY — consumption is the gate_intent commit
                 * below (Sep 1 review, 1.1). An approval is spent iff a
                 * committed intent names it; verifying here and consuming
                 * after the intent is durable makes a refused intent
                 * consume nothing. */
                aerr = virp_approval_verify(state->approval_dir,
                                            &state->approvers,
                                            proposal_id,
                                            device_name,
                                            state->devices[dev_idx].node_id,
                                            command,
                                            onode_typed_profile(state, dev_idx),
                                            0, &apr);
            if (aerr == VIRP_OK) {
                approved = true;
                const virp_approver_t *ent = virp_approver_registry_find_any(
                        &state->approvers, apr.approver_key_id);
                fprintf(stderr, "[GATE] approval verified: proposal=%s "
                        "device=%s tier=%s key_id=%s operator=%s — executing\n",
                        proposal_id, device_name,
                        gate_tier_name(gate_tier), apr.approver_key_id,
                        (ent && ent->operator[0]) ? ent->operator : "(unknown)");
                /* fall through: the approved command executes below */
            } else {
                if (aerr == VIRP_ERR_APPROVAL_REUSED) {
                    virp_error_t re = replay_refusal_record(state, device_name, proposal_id, command, client_uid);
                    if (re != VIRP_OK) { pthread_mutex_unlock(&state->exec_mutex[dev_idx]); return re; }
                }
                pthread_mutex_unlock(&state->exec_mutex[dev_idx]);
                char err_msg[384];
                snprintf(err_msg, sizeof(err_msg),
                         "ERROR: apply rejected (%s, err=%d) for proposal "
                         "%s on '%s' (tier=%s max=%s)",
                         virp_approval_err_name(aerr), (int)aerr,
                         proposal_id, device_name,
                         gate_tier_name(gate_tier),
                         gate_tier_name(eff_max));
                fprintf(stderr, "[GATE] apply rejected: proposal=%s "
                        "device=%s code=%d (%s)\n",
                        proposal_id, device_name, (int)aerr,
                        virp_approval_err_name(aerr));
                log_error_obs(device_name, gate_tier, err_msg);
                return virp_build_observation_tiered(out_buf, out_buf_len,
                                              out_len,
                                              state->devices[dev_idx].node_id,
                                              onode_next_seq(state),
                                              VIRP_OBS_ERROR, VIRP_SCOPE_LOCAL,
                                              gate_obs_tier(gate_tier),
                                              (const uint8_t *)err_msg,
                                              (uint16_t)strlen(err_msg),
                                              &state->okey);
            }
        } else if (mode == GATE_MODE_ENFORCE && block) {
            pthread_mutex_unlock(&state->exec_mutex[dev_idx]);
            return gate_refuse_obs(state, device_name, dev_idx, drv,
                                   command, gate_tier, eff_max, mode,
                                   client_uid, obs_version,
                                   out_buf, out_buf_len, out_len);
        }
    }

    /* Admitted by the gate above — allowed, an approved apply, or a
     * SHADOW would-block (never BLACK) that proceeds. ONLY NOW connect
     * (L1): the gate
     * decision above never touched the device, so a refused request cost
     * nothing on the wire. */
    if (policy_call.policy) {
        const char *why = NULL;
        policy_call.ticket = virp_policy_reserve(policy_call.policy, &policy_call.action, &why);
        if (policy_call.ticket <= 0) {
            fprintf(stderr, "[POLICY] %s: pre-dispatch reservation refused\n", why);
            pthread_mutex_unlock(&state->exec_mutex[dev_idx]);
            return gate_refuse_obs(state, device_name, dev_idx, drv, command,
                VIRP_TIER_BLACK, gate_eff_max, GATE_MODE_ENFORCE, client_uid,
                obs_version, out_buf, out_buf_len, out_len);
        }
        policy_call.known = true; /* no dispatch yet; connection failure is NOT_SENT */
    }
    virp_conn_t *conn = get_connection(state, dev_idx);
    if (!conn) {
        pthread_mutex_unlock(&state->exec_mutex[dev_idx]);
        char err_msg[256];
        snprintf(err_msg, sizeof(err_msg),
                 "ERROR: cannot connect to '%s'", device_name);
        log_error_obs(device_name, gate_tier, err_msg);
        return virp_build_observation_tiered(out_buf, out_buf_len, out_len,
                                      state->devices[dev_idx].node_id,
                                      onode_next_seq(state),
                                      VIRP_OBS_ERROR, VIRP_SCOPE_LOCAL,
                                      gate_obs_tier(gate_tier),
                                      (const uint8_t *)err_msg,
                                      (uint16_t)strlen(err_msg),
                                      &state->okey);
    }

    /* ── DEFECT D (2026-09-05): reachable BEFORE spent ────────────────
     *
     * Production burned a RED approval on a command that never ran. The
     * switch's vty had idled out (exec-timeout 10) between the approve
     * and the apply; get_connection() returned the CACHED connection —
     * non-NULL, but dead — the intent commit below spent the approval,
     * and only THEN did the write fail. The retry reported
     * approval_reused (-37) and a human had to approve again.
     *
     * The ordering was already careful about everything it could see: an
     * unreadable store, a missing driver and a NULL connection all refuse
     * above, consuming nothing. What it could not see is a connection
     * object that is alive while its channel is not. So for an APPROVED
     * apply — and only there, because only there is something spent —
     * probe liveness before the consume. This is the brief's third
     * condition: the session must be live enough to attempt the write.
     *
     * Cost: one lightweight read (drivers implement health_check as
     * `show clock` or equivalent) on the approved path only. RED applies
     * are human-approved and rare; an auto-executed GREEN read consumes
     * no approval and is deliberately left alone.
     *
     * This is a REFUSAL, not a retry: the driver is never dispatched, no
     * intent is committed, and the approval stays valid for a re-apply.
     * Recovering the session is defect C's job in the driver; if that
     * fix is present the probe passes straight through, and if it is not
     * the operator re-applies after the watchdog reconnects. Either way
     * the approval survives.
     */
    if (approved && drv->health_check) {
        virp_error_t herr = drv->health_check(conn);
        if (herr != VIRP_OK) {
            drop_connection(state, dev_idx);
            pthread_mutex_unlock(&state->exec_mutex[dev_idx]);
            char err_msg[384];
            snprintf(err_msg, sizeof(err_msg),
                     "ERROR: apply refused for proposal %s on '%s': the "
                     "device session is not live (%s). Nothing was "
                     "dispatched and the approval was NOT consumed — "
                     "re-apply once the device is reachable.",
                     proposal_id, device_name, virp_error_str(herr));
            fprintf(stderr, "[GATE] apply refused: proposal=%s device=%s "
                    "reason=session-not-live (%s) — approval NOT consumed\n",
                    proposal_id, device_name, virp_error_str(herr));
            log_error_obs(device_name, gate_tier, err_msg);
            return virp_build_observation_tiered(out_buf, out_buf_len, out_len,
                                  state->devices[dev_idx].node_id,
                                  onode_next_seq(state),
                                  VIRP_OBS_ERROR, VIRP_SCOPE_LOCAL,
                                  gate_obs_tier(gate_tier),
                                  (const uint8_t *)err_msg,
                                  (uint16_t)strlen(err_msg), &state->okey);
        }
    }

    /* ── APPLY-TIME PORT CHECK (owner policy, port.access) ────────────
     *
     * The reservation bound this change to the port configuration the
     * principal's approved port.config.read saw. Minutes may have passed
     * since — an approval was sought and given — and the port may have
     * been changed out of band. So the daemon itself reads the port
     * again HERE: under this device's execution lock, after the last
     * refusal that needs no device, and before the approval is consumed,
     * before the pre-execution record, before the change is sent.
     *
     * If the stanza is not exactly the one that was approved against —
     * or cannot be read completely — the change is REFUSED: nothing but
     * the read is sent, the approval is not consumed, the reservation
     * settles `not_sent`, and the refusal is recorded and signed like any
     * other owner-policy refusal. No retry; the principal reads the port
     * again and asks again.
     *
     * The read goes straight to the driver. It is not an agent request,
     * returns nothing to the caller, and writes no observation of its
     * own; what it found is recorded only when it refuses. */
    if (policy_call.policy &&
        strcmp(policy_call.action.operation, "port.access") == 0) {
        const char *detail = NULL;
        char read_cmd[160];
        int rn = snprintf(read_cmd, sizeof(read_cmd),
                          "show running-config interface %s",
                          strncmp(policy_call.action.resource, "port:", 5) == 0
                              ? policy_call.action.resource + 5 : "");
        /* The read is the catalog's own port.config.read for this port,
         * in the catalog's canonical spelling — never a command composed
         * here that the owner's grammar would not itself admit. */
        virp_policy_action_t ra;
        virp_exec_result_t *rr = calloc(1, sizeof(*rr));
        if (!rr || rn < 0 || (size_t)rn >= sizeof(read_cmd) ||
            virp_policy_classify(state->devices[dev_idx].vendor, read_cmd,
                                 &ra) != 0 ||
            strcmp(ra.operation, "port.config.read") != 0 ||
            strcasecmp(ra.resource, policy_call.action.resource) != 0) {
            detail = "the port could not be re-read before the change";
        } else {
            virp_error_t rerr = drv->execute(conn, ra.command, rr);
            if (rerr != VIRP_OK || !rr->success || rr->output_truncated ||
                rr->disposition != VIRP_DISPOSITION_EXECUTED_CONFIRMED ||
                rr->output_len > sizeof(rr->output))
                detail = "the port could not be re-read before the change";
            else if (virp_policy_apply_check(policy_call.policy,
                         policy_call.ticket, rr->output, rr->output_len) != 0)
                detail = "port configuration changed since the approved read";
            if (rerr != VIRP_OK) drop_connection(state, dev_idx);
        }
        free(rr);
        if (detail) {
            pthread_mutex_unlock(&state->exec_mutex[dev_idx]);
            fprintf(stderr, "[POLICY] BLACK-13 device=%s: port.access "
                    "refused at apply — %s%s\n", device_name, detail,
                    approved ? "; approval NOT consumed" : "");
            /* policy_call.known is still true and nothing of the change
             * was dispatched: the reservation settles done / not_sent. */
            return policy_refuse_obs(state, device_name, command, "BLACK-13",
                                     detail, client_uid,
                                     out_buf, out_buf_len, out_len);
        }
    }

    /* ── EVIDENCE-REQUIRED (Sep 1 review, Task 5) ─────────────────────
     * The device is connected and the gate has admitted the command;
     * nothing has been sent yet. Commit the pre-execution record NOW,
     * before the driver is called. If it cannot be made durable the
     * operation is refused with a signed ERROR observation — the driver
     * is never dispatched, so "refused" is literally true. The cached
     * connection is left in place: nothing about the device is suspect.
     *
     * An approved apply has been VERIFIED but NOT yet consumed (1.1):
     * the intent commit below IS the consumption event. If the intent
     * append fails, nothing is consumed and the operator simply re-applies
     * the same approval. The invariant: an approval is consumed iff a
     * committed gate_intent names it.
     *
     * evidence_required=false keeps the historical shape: no pre-record,
     * best-effort record after the fact — and says so, at WARNING, on
     * every dispatch, because that is precisely the case where the
     * ledger can miss an action that happened. */
    virp_chain_entry_t intent_ce;
    const virp_chain_entry_t *intent = NULL;
    if (state->evidence_required && approved) {
        /* ── EVIDENCE-REQUIRED, APPROVED APPLY (Sep 1 review, Phase 1) ────
         * The device is connected but nothing has been dispatched. The
         * approval was VERIFIED in the gate but NOT consumed; the
         * gate_intent commit here IS the consumption. Three checks and the
         * commit run under consume_lock so they are atomic against any
         * other consumer of this approval — the guard and the append share
         * one lock (item 1). Nothing is held across connect: get_connection
         * ran above, and consume_lock is taken only now.
         *
         *   item 2  TTL re-check: connect can take seconds on a dead
         *           device, so an approval valid at verify may have expired
         *           by now. Refuse expired here, consuming nothing.
         *   item 1  replay guard: consumed.list, the chain's own APPROVAL
         *           entry for this proposal, and committed gate_intents
         *           naming the proposal or citing that entry (the chain is
         *           the authority; this survives a lost consumed.list
         *           cache write, and a tampered record hash line — H1).
         *           Refuse reused. gate_emit_intent then commits under the
         *           same lock.
         *   item 3  consume: the intent is durable, so update the cache.
         *           A cache-write PERSIST failure AFTER the intent
         *           committed is logged at error level and execution
         *           CONTINUES — the chain already records the consumption
         *           and the replay guard reads the chain, not the cache.
         *           REUSED from that write is a refusal, not a log line. */
        virp_error_t refuse_err = VIRP_OK;
        char refuse_msg[416];
        refuse_msg[0] = '\0';

        virp_approval_consume_lock();

        /* item 2 — TTL at the moment of dispatch. */
        struct timespec nowts;
        clock_gettime(CLOCK_REALTIME, &nowts);
        uint64_t now_ns = (uint64_t)nowts.tv_sec * 1000000000ull +
                          (uint64_t)nowts.tv_nsec;
#ifdef VIRP_FAULT_INJECT
        if (state->evidence_ttl_now_override_ns)
            now_ns = state->evidence_ttl_now_override_ns;
#endif
        uint64_t expiry = apr.approved_at_ns +
                          (uint64_t)apr.ttl_seconds * 1000000000ull;
        if (now_ns > expiry) {
            refuse_err = VIRP_ERR_APPROVAL_EXPIRED;
            snprintf(refuse_msg, sizeof(refuse_msg),
                     "ERROR: apply rejected (%s, err=%d) for proposal %s on "
                     "'%s': approval expired during connect (tier=%s)",
                     virp_approval_err_name(refuse_err), (int)refuse_err,
                     proposal_id, device_name, gate_tier_name(gate_tier));
        }

        /* item 1 — replay guard, atomic with the append below.
         *
         * FOUR KEYS, NOT ONE (security review H1). This used to be a
         * single count keyed on apr.chain_entry_hash, and skipped when
         * that field was empty. But apr.chain_entry_hash is the third
         * line of the on-disk approval record, and the approver's
         * signature covers the canonical payload only — not that line.
         * Whoever can write the approval store could blank it (guard
         * skipped) or alter it (count of a hash nothing cites: 0) and
         * replay a spent approval for as long as its TTL ran. None of the
         * keys below can be steered that way: the proposal id is inside
         * the signed payload and names the record's own path, and the
         * chain entries are daemon-reserved types no client can mint.
         *
         *   (a) consumed.list already names this proposal. Asked HERE,
         *       before the intent, so a spent approval is refused with
         *       nothing committed; it used to be discovered only when the
         *       post-intent cache write returned REUSED, which was logged
         *       and ignored.
         *   (b) the APPROVAL entry the daemon appended for this proposal
         *       must exist on the chain and its hash must equal the
         *       record's. An empty record hash therefore refuses instead
         *       of skipping the guard.
         *   (c) no committed gate_intent may name this proposal id, nor
         *       cite the chain's own approval entry hash. Both, because
         *       either alone leaves a way round: the proposal id survives
         *       a tampered hash line, and the hash survives anything that
         *       is not a gate_intent body field.
         *
         * A store or chain that cannot answer is a refusal, never a pass. */
        char chain_aeh[65];
        chain_aeh[0] = '\0';
        if (refuse_err == VIRP_OK) {
            bool listed = true;
            virp_error_t le = virp_approval_is_consumed_locked(
                    state->approval_dir, proposal_id, &listed);
            if (le != VIRP_OK || listed) {
                refuse_err = VIRP_ERR_APPROVAL_REUSED;
                snprintf(refuse_msg, sizeof(refuse_msg),
                         "ERROR: apply rejected (%s, err=%d) for proposal %s "
                         "on '%s': approval already consumed (tier=%s)",
                         virp_approval_err_name(refuse_err), (int)refuse_err,
                         proposal_id, device_name, gate_tier_name(gate_tier));
                fprintf(stderr, "[GATE] apply rejected: proposal=%s device=%s "
                        "reason=consumed-list (query_rc=%d listed=%d)\n",
                        proposal_id, device_name, (int)le, (int)listed);
            }
        }
        if (refuse_err == VIRP_OK) {
            int approvals = 0;
            virp_error_t ae = virp_chain_approval_entry_hash(
                    &state->chain, proposal_id, chain_aeh, &approvals);
            if (ae != VIRP_OK || approvals != 1 ||
                strlen(apr.chain_entry_hash) != 64 ||
                virp_consttime_eq(apr.chain_entry_hash, chain_aeh, 64) != 1) {
                refuse_err = VIRP_ERR_APPROVAL_NOT_FOUND;
                snprintf(refuse_msg, sizeof(refuse_msg),
                         "ERROR: apply rejected (%s, err=%d) for proposal %s "
                         "on '%s': the approval record does not match the "
                         "APPROVAL entry on the chain (tier=%s)",
                         virp_approval_err_name(refuse_err), (int)refuse_err,
                         proposal_id, device_name, gate_tier_name(gate_tier));
                fprintf(stderr, "[GATE] apply rejected: proposal=%s device=%s "
                        "reason=approval-entry-mismatch (query_rc=%d "
                        "chain_entries=%d record_hash=%s)\n",
                        proposal_id, device_name, (int)ae, approvals,
                        apr.chain_entry_hash[0] ? "present" : "empty");
            }
        }
        if (refuse_err == VIRP_OK) {
            int by_hash = 0, by_proposal = 0;
            virp_error_t qe = virp_chain_count_intents_for_approval(
                    &state->chain, chain_aeh, &by_hash);
            virp_error_t pe = virp_chain_count_intents_for_proposal(
                    &state->chain, proposal_id, &by_proposal);
            if (qe != VIRP_OK || pe != VIRP_OK ||
                by_hash > 0 || by_proposal > 0) {
                refuse_err = VIRP_ERR_APPROVAL_REUSED;
                snprintf(refuse_msg, sizeof(refuse_msg),
                         "ERROR: apply rejected (%s, err=%d) for proposal %s "
                         "on '%s': approval already consumed by a committed "
                         "intent (tier=%s)",
                         virp_approval_err_name(refuse_err), (int)refuse_err,
                         proposal_id, device_name, gate_tier_name(gate_tier));
                fprintf(stderr, "[GATE] apply rejected: proposal=%s device=%s "
                        "reason=intent-already-committed (query_rc=%d/%d "
                        "by_hash=%d by_proposal=%d)\n", proposal_id,
                        device_name, (int)qe, (int)pe, by_hash, by_proposal);
            }
        }

        /* item 1 — the intent commit is the consumption event. */
        virp_error_t ierr = VIRP_OK;
        bool reused_after_intent = false;
        if (refuse_err == VIRP_OK) {
            ierr = gate_emit_intent(state, device_name, drv, command,
                                    gate_tier, gate_eff_max, gate_mode,
                                    client_uid, obs_version, proposal_id,
                                    &apr, &intent_ce);
            if (ierr == VIRP_OK) {
                intent = &intent_ce;
                /* item 3 — cache update. A PERSIST failure is logged, not
                 * fatal: the committed intent is the authority and guard
                 * (c) reads the chain. REUSED is a different thing and is
                 * a REFUSAL (H1): guard (a) read the same list under this
                 * same lock a moment ago and it was not there, so the list
                 * changed underneath the daemon. Something else is
                 * consuming this approval; do not dispatch. */
                virp_error_t ce = virp_approval_commit_consume_locked(
                        state->approval_dir, proposal_id);
                if (ce == VIRP_ERR_APPROVAL_REUSED) {
                    reused_after_intent = true;
                    refuse_err = VIRP_ERR_APPROVAL_REUSED;
                    snprintf(refuse_msg, sizeof(refuse_msg),
                             "ERROR: apply rejected (%s, err=%d) for proposal "
                             "%s on '%s': approval was consumed concurrently; "
                             "nothing was dispatched (tier=%s)",
                             virp_approval_err_name(refuse_err),
                             (int)refuse_err, proposal_id, device_name,
                             gate_tier_name(gate_tier));
                    fprintf(stderr, "[GATE] apply rejected: proposal=%s "
                            "device=%s reason=consumed-list-changed-under-"
                            "lock — refusing AFTER the intent committed\n",
                            proposal_id, device_name);
                } else if (ce != VIRP_OK)
                    fprintf(stderr, "[GATE] ERROR: consumed.list cache write "
                            "failed for proposal=%s (%s) AFTER the intent "
                            "committed; the committed intent is the authority "
                            "and the apply-time chain guard still blocks "
                            "replay — continuing to execute\n",
                            proposal_id, virp_error_str(ce));
            }
        }

        virp_approval_consume_unlock();

        if (refuse_err != VIRP_OK) {
            if (reused_after_intent) {
                /* The intent is on the chain and nothing was dispatched.
                 * Close it, so the verifier does not grade a refusal as
                 * an OPEN execution ("attempted, disposition unknown"):
                 * the outcome names this intent with success=false. A
                 * closer that cannot be written latches evidence-degraded
                 * inside approval_emit_outcome, exactly as it does after
                 * a real dispatch. */
                (void)approval_emit_outcome(state, proposal_id, &apr,
                                            device_name, false, intent);
            }
            if (refuse_err == VIRP_ERR_APPROVAL_REUSED) {
                virp_error_t re = replay_refusal_record(state, device_name, proposal_id, command, client_uid);
                if (re != VIRP_OK) { pthread_mutex_unlock(&state->exec_mutex[dev_idx]); return re; }
            }
            pthread_mutex_unlock(&state->exec_mutex[dev_idx]);
            log_error_obs(device_name, gate_tier, refuse_msg);
            return virp_build_observation_tiered(out_buf, out_buf_len, out_len,
                                  state->devices[dev_idx].node_id,
                                  onode_next_seq(state),
                                  VIRP_OBS_ERROR, VIRP_SCOPE_LOCAL,
                                  gate_obs_tier(gate_tier),
                                  (const uint8_t *)refuse_msg,
                                  (uint16_t)strlen(refuse_msg), &state->okey);
        }
        if (ierr != VIRP_OK) {
            pthread_mutex_unlock(&state->exec_mutex[dev_idx]);
            return gate_refuse_evidence_obs(state, device_name, dev_idx,
                                            command, gate_tier, client_uid,
                                            ierr, out_buf, out_buf_len,
                                            out_len);
        }
    } else if (state->evidence_required) {
        /* ── EVIDENCE-REQUIRED, AUTO-EXECUTE (no approval) ───────────────
         * A GREEN read admitted on its own consumes no approval, so no
         * consume_lock is needed: just the pre-execution intent. */
        virp_error_t ierr = gate_emit_intent(state, device_name, drv,
                                             command, gate_tier,
                                             gate_eff_max, gate_mode,
                                             client_uid, obs_version,
                                             NULL, NULL, &intent_ce);
        if (ierr != VIRP_OK) {
            pthread_mutex_unlock(&state->exec_mutex[dev_idx]);
            return gate_refuse_evidence_obs(state, device_name, dev_idx,
                                            command, gate_tier, client_uid,
                                            ierr, out_buf, out_buf_len,
                                            out_len);
        }
        intent = &intent_ce;
    } else {
        /* evidence_required=false: no intent to be the consumption event,
         * so consume here (the pre-Task-5 point was the gate). Fail closed
         * on a persist failure — without an intent the chain cannot vouch
         * for single-use, so the cache is the only guard. */
        if (approved) {
            virp_error_t ce = virp_approval_commit_consume(state->approval_dir,
                                                           proposal_id);
            if (ce != VIRP_OK) {
                if (ce == VIRP_ERR_APPROVAL_REUSED) {
                    virp_error_t re = replay_refusal_record(state, device_name,
                                                           proposal_id, command,
                                                           client_uid);
                    if (re != VIRP_OK) {
                        pthread_mutex_unlock(&state->exec_mutex[dev_idx]);
                        return re;
                    }
                }
                pthread_mutex_unlock(&state->exec_mutex[dev_idx]);
                char err_msg[384];
                snprintf(err_msg, sizeof(err_msg),
                         "ERROR: apply rejected (%s, err=%d) for proposal "
                         "%s on '%s': approval consume failed",
                         virp_approval_err_name(ce), (int)ce,
                         proposal_id, device_name);
                log_error_obs(device_name, gate_tier, err_msg);
                return virp_build_observation_tiered(out_buf, out_buf_len,
                                      out_len, state->devices[dev_idx].node_id,
                                      onode_next_seq(state),
                                      VIRP_OBS_ERROR, VIRP_SCOPE_LOCAL,
                                      gate_obs_tier(gate_tier),
                                      (const uint8_t *)err_msg,
                                      (uint16_t)strlen(err_msg), &state->okey);
            }
        }
        fprintf(stderr, "[GATE] WARNING: evidence_required=false — "
                "dispatching device=%s tier=%s uid=%ld command=\"%s\" "
                "with NO durable pre-execution record; the only ledger "
                "entry is written after the device has acted, best-effort\n",
                device_name, gate_tier_name(gate_tier),
                (client_uid == (uid_t)-1) ? -1L : (long)client_uid,
                command);
    }

    uint64_t read_generation = 0;
    if (gate_tier == VIRP_TIER_GREEN) {
        pthread_mutex_lock(&state->conn_mutex);
        read_generation = ++state->reconnect[dev_idx].read_generation;
        state->reconnect[dev_idx].last_read_success = 0;
        pthread_mutex_unlock(&state->conn_mutex);
    }
    virp_exec_result_t result;
    memset(&result, 0, sizeof(result));   /* no_dispatch=false unless the
                                             driver proves otherwise */
    VIRP_FI("pre_exec");
    /* The retired passthrough flag stays false; policy_driver_execute
     * supplies only the exact typed reboot capability. */
    virp_exec_passthrough = false;
    virp_error_t err = policy_driver_execute(drv, conn, command, &result);
    virp_exec_passthrough = false;
    /* No driver may supply a length outside the storage it returned.
     * Refuse before body filtering, scrubbing, hashing or signing. */
    if (result.output_len >= sizeof(result.output))
        err = VIRP_ERR_INVALID_LENGTH;
    VIRP_FI("post_exec");
    if (err != VIRP_OK) {
        drop_connection(state, dev_idx);
        pthread_mutex_unlock(&state->exec_mutex[dev_idx]);
        char err_msg[256];
        snprintf(err_msg, sizeof(err_msg),
                 "ERROR: driver execute failed on '%s': %s",
                 device_name, virp_error_str(err));
        /* Executed-but-errored: no result to report, and no proof the
         * command never reached the device. Chain it rather than leave a
         * gap. result=NULL — the driver told us nothing. */
        if (!approved)
            gate_emit_execution(state, device_name, drv, command, gate_tier,
                                gate_eff_max, gate_mode, client_uid,
                                obs_version, intent, NULL, err_msg);
        if (approved) {
            virp_error_t oerr = approval_emit_outcome(state, proposal_id,
                                    &apr, device_name, false, intent);
            /* The device may have acted even on this path — the driver
             * reported a failure, not proof of non-dispatch. An unchained
             * outcome here is reported as unchained-execution, and the
             * message says the response cannot settle what the device did. */
            if (state->evidence_required && intent && oerr != VIRP_OK)
                return gate_unchained_execution_obs(state, dev_idx,
                                    device_name, command, gate_tier, intent,
                                    proposal_id, &apr, oerr,
                                    out_buf, out_buf_len, out_len);
        }
        log_error_obs(device_name, gate_tier, err_msg);
        return virp_build_observation_tiered(out_buf, out_buf_len, out_len,
                                      state->devices[dev_idx].node_id,
                                      onode_next_seq(state),
                                      VIRP_OBS_ERROR, VIRP_SCOPE_LOCAL,
                                      gate_obs_tier(gate_tier),
                                      (const uint8_t *)err_msg,
                                      (uint16_t)strlen(err_msg),
                                      &state->okey);
    }

    /* Retry once with a fresh connection, but ONLY when the driver proved
     * the command was never dispatched (result.no_dispatch). Nothing
     * reached the device, so a second execute is a first execution, not a
     * repeat. Without that proof, absence of a response is not absence of
     * a side effect, and this block used to re-execute generically:
     * authorized once, executed twice. The unprovable case is handled
     * below as a typed OUTCOME_UNKNOWN instead.
     *
     * The old `output_len == 0` conjunct is GONE and must not come back:
     * the linux driver seeds its output buffer with a "<host>$ <cmd>\n"
     * prefix before reading, so that test was always false and silently
     * disabled this branch for that driver (TRANSCRIPT-05). Buffer
     * contents say nothing about whether bytes were dispatched. */
    if (!policy_call.policy && !result.success && result.no_dispatch) {
        drop_connection(state, dev_idx);
        conn = get_connection(state, dev_idx);
        if (conn) {
            if (read_generation) {
                pthread_mutex_lock(&state->conn_mutex);
                read_generation = ++state->reconnect[dev_idx].read_generation;
                pthread_mutex_unlock(&state->conn_mutex);
            }
            memset(&result, 0, sizeof(result));
            virp_exec_passthrough = false;
            err = policy_driver_execute(drv, conn, command, &result);
            virp_exec_passthrough = false;
            if (result.output_len >= sizeof(result.output))
                err = VIRP_ERR_INVALID_LENGTH;
            if (err != VIRP_OK) {
                drop_connection(state, dev_idx);
                pthread_mutex_unlock(&state->exec_mutex[dev_idx]);
                char err_msg[256];
                snprintf(err_msg, sizeof(err_msg),
                         "ERROR: driver execute failed on '%s' (retry): %s",
                         device_name, virp_error_str(err));
                /* One entry per admitted action, not per dispatch attempt:
                 * the first attempt proved non-dispatch, so this retry IS
                 * the execution and this is its only record. */
                if (!approved)
                    gate_emit_execution(state, device_name, drv, command,
                                        gate_tier, gate_eff_max, gate_mode,
                                        client_uid, obs_version, intent, NULL, err_msg);
                if (approved) {
                    virp_error_t oerr = approval_emit_outcome(state,
                                            proposal_id, &apr, device_name,
                                            false, intent);
                    if (state->evidence_required && intent && oerr != VIRP_OK)
                        return gate_unchained_execution_obs(state, dev_idx,
                                            device_name, command, gate_tier,
                                            intent, proposal_id, &apr, oerr,
                                            out_buf, out_buf_len, out_len);
                }
                log_error_obs(device_name, gate_tier, err_msg);
                return virp_build_observation_tiered(
                    out_buf, out_buf_len, out_len,
                    state->devices[dev_idx].node_id,
                    onode_next_seq(state),
                    VIRP_OBS_ERROR, VIRP_SCOPE_LOCAL,
                    gate_obs_tier(gate_tier),
                    (const uint8_t *)err_msg,
                    (uint16_t)strlen(err_msg),
                    &state->okey);
            }
        }
    }

    pthread_mutex_unlock(&state->exec_mutex[dev_idx]);

    /* ── SCRUB-BARRIER ────────────────────────────────────────────────
     * Everything below this line may commit to, or sign, bytes captured
     * from the device. feat/camera-driver inserts
     * virp_scrub_exec_result(&result) exactly HERE (S-1, scrub-at-
     * capture); the marker is placed before that merge so the rebase
     * cannot land the scrub in the wrong place unnoticed.
     *
     * Enforced by scripts/check-obs-build-ordering.sh, which fails the
     * build if a result-carrying gate_emit_execution() or observation
     * constructor appears above it — and which self-tests in both
     * directions, because a guard that cannot fail is the defect it
     * exists to catch. Do not move this marker to make the check pass. */

    /* MERGE 2026-08-29 (313 <-> origin) — BOTH redaction mechanisms that
     * landed at this barrier are kept; neither subsumes the other.
     *
     *   virp_body_filter_apply()   structural, config-driven ALLOWLIST
     *     per (driver, endpoint) REST payload. Drops whole fields the
     *     rule does not name (librenms SNMPv3 credentials, contact PII),
     *     records the removed key NAMES in-body, and withholds a matched
     *     payload that will not parse. Only touches result.output, and
     *     only for a driver/endpoint a rule matches.
     *
     *   virp_scrub_exec_result()   textual, generic KNOWN-SHAPES
     *     redaction of result.output AND result.error_msg, for every
     *     driver. The safety net for a device that unexpectedly echoes a
     *     credential in a recognized format. Fails closed to
     *     [REDACTED: scrub-error].
     *
     * They do not overlap. MEASURED at merge time, not assumed: the S-1
     * ruleset is line- and keyword-shaped for device CLI text and does
     * not match JSON "key":"value" syntax, so on a librenms body it
     * redacts NOTHING — not community, not authpass, not cryptopass,
     * not even an "api_token" key. The allowlist is the only thing
     * protecting that body. Conversely no filter rule matches a non-REST
     * driver, so on cisco/asa/linux CLI output the filter is inert and
     * the scrubber is the only thing protecting it. Nothing is redacted
     * twice, and neither mechanism can be dropped as redundant.
     *
     * ORDER — filter first, scrub second, deliberately:
     *   (a) the scrub must be the LAST transform before any consumer, so
     *       the S-1 contract below holds literally: the redacted form IS
     *       the artifact that gets hashed and signed, with nothing
     *       rewriting it afterwards.
     *   (b) the filter must parse the payload as JSON. A scrub marker
     *       substituted into a value position would break that parse and
     *       turn an ordinary body into a fail-closed WITHHOLD. That
     *       cannot happen with today's ruleset (see above) — this order
     *       is what keeps it from becoming possible if the S-1 rules
     *       ever learn JSON.
     * Do not swap them. */
    virp_body_filter_apply(drv->name, command, &result);

    /* ── SCRUB-AT-CAPTURE (S-1) — this is the ONE insertion point ─────
     * Redact secret-shaped content from the captured result BEFORE
     * anything downstream consumes it. Every consumer sits below this
     * line: the OUTCOME_UNKNOWN and driver-refused ERROR bodies (built
     * from result.error_msg), gate_emit_execution's response_sha256
     * commitment (computed over result.output), and both observation
     * constructors (v1 tiered / v2 session-bound). The redacted form IS
     * the artifact: the hash commits to it, the signature verifies over
     * it, and no unredacted copy is retained anywhere. Fail-closed by
     * contract — on any scrub failure the wrapper substitutes the whole
     * field with [REDACTED: scrub-error], never passes it through raw.
     * This is the generic safety net for a device unexpectedly echoing
     * a credential; the per-driver config scrubs (cisco/asa/fortigate)
     * remain the primary defense for known credential-bearing reads.
     * Moving this call below gate_emit_execution would make the chain
     * commit to unredacted bytes — do not reorder. */
    virp_scrub_exec_result(&result);

    /*
     * Failure without a declared termination and NO proof of non-dispatch: the command
     * may have reached and executed on the device (SSH write completed
     * but the response was lost; REST request timed out after send;
     * output exceeded the evidence limit). Re-executing here is the
     * authorized-once-executed-twice bug; claiming executed=no is a
     * lie. Report the typed UNKNOWN. The connection is dropped — its
     * state is unknowable too. Approval outcome stays the existing
     * binary failure record (a consumed approval cannot be replayed to
     * "try again"); expressing UNKNOWN in the outcome artifact itself
     * is EXECUTION_INTENT territory, deferred with Part B.
     */
    /* Output text is not proof of execution. Legacy failures without a
     * declared disposition stay UNKNOWN even when they include a body. */
    if (result.disposition == VIRP_DISPOSITION_EXECUTED_UNKNOWN ||
        (result.disposition == VIRP_DISPOSITION_UNSET &&
         !result.success && !result.no_dispatch)) {
        result.disposition = VIRP_DISPOSITION_EXECUTED_UNKNOWN;
        pthread_mutex_lock(&state->exec_mutex[dev_idx]);
        drop_connection(state, dev_idx);
        pthread_mutex_unlock(&state->exec_mutex[dev_idx]);
        char err_msg[sizeof(result.error_msg) + 160];
        snprintf(err_msg, sizeof(err_msg),
                 "ERROR: outcome UNKNOWN on '%s': %s — uncertain result after "
                 "possible dispatch; not retried (command may have "
                 "executed)",
                 device_name,
                 result.error_msg[0] ? result.error_msg
                                     : virp_error_str(VIRP_ERR_OUTCOME_UNKNOWN));
        /* The command may well have run — that is what UNKNOWN means. An
         * unknown outcome is the last thing that should be missing from
         * the ledger. */
        if (!approved)
            gate_emit_execution(state, device_name, drv, command, gate_tier,
                                gate_eff_max, gate_mode, client_uid,
                                obs_version, intent, &result, err_msg);
        if (approved) {
            virp_error_t oerr = approval_emit_outcome(state, proposal_id,
                                    &apr, device_name, false, intent);
            /* The device may have acted even on this path — the driver
             * reported a failure, not proof of non-dispatch. An unchained
             * outcome here is reported as unchained-execution, and the
             * message says the response cannot settle what the device did. */
            if (state->evidence_required && intent && oerr != VIRP_OK)
                return gate_unchained_execution_obs(state, dev_idx,
                                    device_name, command, gate_tier, intent,
                                    proposal_id, &apr, oerr,
                                    out_buf, out_buf_len, out_len);
        }
        fprintf(stderr, "[ERROR-OBS] device=%s tier=%s executed=unknown "
                "disposition=%s reason=\"%s\"\n", device_name,
                gate_tier_name(gate_tier),
                virp_disposition_str(result.disposition), err_msg);
        return virp_build_observation_tiered(out_buf, out_buf_len, out_len,
                                      state->devices[dev_idx].node_id,
                                      onode_next_seq(state),
                                      VIRP_OBS_ERROR, VIRP_SCOPE_LOCAL,
                                      gate_obs_tier(gate_tier),
                                      (const uint8_t *)err_msg,
                                      (uint16_t)strlen(err_msg),
                                      &state->okey);
    }

    /*
     * Driver soft-failure with no output: the driver refused the command
     * before any device I/O (VIRP_OK + success=false + error_msg — the
     * shape REST drivers like Wazuh use for invalid or BLACK-tier
     * endpoints). Nothing executed (no_dispatch proven — the unproven
     * case returned above as OUTCOME_UNKNOWN), so this must be a signed
     * ERROR observation carrying the command's true tier — never the
     * DEVICE_OUTPUT / v2 session-bound constructor used for executed
     * output, which downstream renders as a logged change.
     */
    /* ── REFUSAL ROUTING (Defect B, step 1) ───────────────────────────
     * The no_dispatch / NOT_SENT clauses are NEW. This branch previously
     * required output_len == 0, which is the whole defect: five
     * production refusal paths write an explanatory banner into
     * result->output — driver_asa.c:1027, driver_cisco.c:1078,
     * driver_juniper.c:684, driver_juniper.c:996, driver_fortigate.c:802
     * — so they failed this test, fell through to the success path, were
     * recorded "executed":true and signed as DEVICE_OUTPUT. A driver was
     * penalised for explaining itself.
     *
     * The widening is ADDITIVE: output_len == 0 is retained, so nothing
     * that reaches DEVICE_OUTPUT today stops doing so. Only a driver that
     * PROVES non-dispatch is newly routed here.
     *
     * Deliberately NOT keyed on !success alone. success is defined as
     * `disposition == EXECUTED_CONFIRMED` (driver_linux.c:583), so a
     * command that ran cleanly and exited non-zero is EXECUTED_FAILED
     * with success=false — it executed. Keying on !success would route a
     * real device error response here and discard the device's own bytes,
     * narrowing production behaviour. Whether the device was reached is
     * the driver's claim; whether nothing was dispatched is the driver's
     * proof. This branch acts only on the proof.
     *
     * Step 1 supplies the routing; the five drivers do not yet offer the
     * proof, so this is inert for them until step 2 sets it. That is the
     * intended split: routing and signal reviewed separately. */
    if (!result.success && result.error_msg[0] &&
        (result.no_dispatch ||
         result.disposition == VIRP_DISPOSITION_NOT_SENT ||
         result.output_len == 0)) {
        char err_msg[sizeof(result.error_msg) + 96];
        snprintf(err_msg, sizeof(err_msg),
                 "ERROR: driver refused '%s': %s",
                 device_name, result.error_msg);
        /* Recorded even though nothing ran: the gate ADMITTED this action,
         * and "admitted then refused by the driver" is a distinct fact
         * from "never admitted".
         *
         * CORRECTED 2026-08-26 (Defect B): this comment previously read
         * "no_dispatch is proven here, so the entry says executed=false".
         * It never was. This branch tests success/output_len/error_msg and
         * has never tested no_dispatch — whatever the driver set is what
         * gate_emit_execution records. The claim was read as a guarantee
         * and is how the defect survived a fix, a test and a survey. The
         * entry says executed=false only if the DRIVER proved it. */
        if (!approved)
            gate_emit_execution(state, device_name, drv, command, gate_tier,
                                gate_eff_max, gate_mode, client_uid,
                                obs_version, intent, &result, err_msg);
        if (approved) {
            virp_error_t oerr = approval_emit_outcome(state, proposal_id,
                                    &apr, device_name, false, intent);
            /* The device may have acted even on this path — the driver
             * reported a failure, not proof of non-dispatch. An unchained
             * outcome here is reported as unchained-execution, and the
             * message says the response cannot settle what the device did. */
            if (state->evidence_required && intent && oerr != VIRP_OK)
                return gate_unchained_execution_obs(state, dev_idx,
                                    device_name, command, gate_tier, intent,
                                    proposal_id, &apr, oerr,
                                    out_buf, out_buf_len, out_len);
        }
        log_error_obs(device_name, gate_tier, err_msg);
        return virp_build_observation_tiered(out_buf, out_buf_len, out_len,
                                      state->devices[dev_idx].node_id,
                                      onode_next_seq(state),
                                      VIRP_OBS_ERROR, VIRP_SCOPE_LOCAL,
                                      gate_obs_tier(gate_tier),
                                      (const uint8_t *)err_msg,
                                      (uint16_t)strlen(err_msg),
                                      &state->okey);
    }

    /* Account for the wire limit BEFORE recording the execution receipt. */
    size_t capture_limit = execute_wrapping_v3
        ? VIRP_MAX_MESSAGE_SIZE - VIRP_OBS_V3_MIN_SIZE - 12
        : obs_version == 2
        ? VIRP_MAX_MESSAGE_SIZE - VIRP_OBS_V2_HEADER_SIZE - VIRP_OBS_V2_SIG_SIZE
        : VIRP_OBS_V1_MAX_DATA;
    if (result.output_len > capture_limit) {
        result.output_len = capture_limit;
        result.output_truncated = true;
    }

    /* What the device's termination actually told us, recorded before the
     * observation is built so the log and the signed artifact cannot drift. */
    fprintf(stderr, "[EXEC] device=%s disposition=%s success=%s exit=%d "
            "exit_trusted=%s truncated=%s reason=\"%s\"\n",
            device_name, virp_disposition_str(result.disposition),
            result.success ? "true" : "false", result.exit_code,
            result.exit_code_trusted ? "yes" : "no",
            result.output_truncated ? "yes" : "no",
            result.error_msg[0] ? result.error_msg : "-");

    /* SIGN-ORDERING: the device has returned and the chain entry is
     * written HERE — before the observation is built, signed and framed,
     * and therefore before anything is sent back to the caller. A dropped
     * send, a signing failure, or a dead v2 session must never be able to
     * leave an executed action with no ledger entry; the only orderings
     * that guarantee that put the append first. */
    if (!approved) {
        virp_error_t xerr = gate_emit_execution(state, device_name, drv,
                            command, gate_tier, gate_eff_max, gate_mode,
                            client_uid, obs_version, intent, &result, NULL);
        /* UNCHAINED-EXECUTION marker (Sep 1 review, 1.3). The device has
         * acted, but its outcome record did not land. Under
         * evidence_required this is NEVER returned as silence: the caller
         * gets a signed ERROR observation saying the command executed and
         * its outcome could not be committed, naming the open intent to
         * reconcile. gate_emit_execution has already latched the daemon
         * degraded, so the next request refuses at the intent step. */
        /* Wording unchanged — gate_unchained_execution_obs() carries the
         * same format string for the auto-execute case (proposal_id NULL),
         * so tests/test_evidence_fi.c sees exactly the payload it did
         * before. The approved half now shares it. */
        if (state->evidence_required && intent && xerr != VIRP_OK)
            return gate_unchained_execution_obs(state, dev_idx, device_name,
                                    command, gate_tier, intent,
                                    NULL, NULL, xerr,
                                    out_buf, out_buf_len, out_len);
    }

    const uint8_t *obs_data = (const uint8_t *)result.output;
    uint16_t data_len = (uint16_t)result.output_len;

    /* Phase C truth-fix: stamp the observation with the command's real
     * gate-classified tier (clamped to a transmittable tier) instead of a
     * blanket GREEN. show system admin → RED; get system status → GREEN. */
    if (obs_version == 2) {
        /*
         * v2 success path: session-bound observation signed with the
         * HKDF session key. seq_num is per-session monotonic
         * (session.last_seq under session_mutex), which is what the
         * verifier's replay high-water store checks against. If the
         * session died while the command ran, fail — never downgrade
         * to master-key signing on a v2 request. "Fail" is not a bare
         * code, though: the tail of this function turns it into an
         * O-Key-signed ERROR observation that says the command was
         * dispatched and carries none of the device's output (M12).
         */
        onode_session_lock(state);
        if (!state->ctx ||
            virp_session_require_active(state->ctx) != VIRP_OK ||
            !state->ctx->session.session_key_valid ||
            /* Re-checked at signing time like everything else here: the
             * caller's session may have been closed and another uid's
             * bound while the command ran, and this observation must
             * not be signed under that one (M19). */
            !onode_session_usable_by(state, client_uid)) {
            err = VIRP_ERR_SESSION_INVALID;
        } else {
            /* Truncate like the v1 path does rather than erroring:
             * total message (88 hdr + payload + 32 sig) must fit in
             * VIRP_MAX_MESSAGE_SIZE. */
            if ((size_t)data_len > VIRP_MAX_MESSAGE_SIZE -
                                   VIRP_OBS_V2_HEADER_SIZE -
                                   VIRP_OBS_V2_SIG_SIZE)
                data_len = (uint16_t)(VIRP_MAX_MESSAGE_SIZE -
                                      VIRP_OBS_V2_HEADER_SIZE -
                                      VIRP_OBS_V2_SIG_SIZE);
            uint64_t seq = ++state->ctx->session.last_seq;
            /*
             * The command hash binds the approved object to the executed
             * one. For a TYPED-OPERATION driver that binding must be over
             * the exact validated octets, not the whitespace-collapsed
             * canonical form — otherwise a spelling the typed parser
             * REFUSES hashes identically to one it accepts. The profile
             * is a static driver declaration; nothing here inspects the
             * command text to decide. NULL = historic CLI hashing.
             */
            const char *typed_profile = onode_typed_profile(state, dev_idx);

            err = virp_build_observation_v2(state->ctx,
                                     (uint64_t)state->devices[dev_idx].node_id,
                                     state->devices[dev_idx].device_id,
                                     gate_obs_tier(gate_tier), seq, command,
                                     typed_profile,
                                     obs_data, data_len,
                                     out_buf, out_buf_len, out_len);
        }
        pthread_mutex_unlock(&state->session_mutex);
    } else {
        err = virp_build_observation_tiered(out_buf, out_buf_len, out_len,
                                 state->devices[dev_idx].node_id,
                                 onode_next_seq(state),
                                 VIRP_OBS_DEVICE_OUTPUT,
                                 VIRP_SCOPE_LOCAL,
                                 gate_obs_tier(gate_tier),
                                 obs_data, data_len,
                                 &state->okey);
    }

    /* Approved apply reached execution: link PROPOSAL + APPROVAL to the
     * outcome, whatever the device reported. */
    /* The pre_outcome fault point stays exactly where it was, and so does
     * the append below it: the adversarial crash transcript
     * (tests/adversarial/transcripts/02-crash-around-execution.md) pins
     * this ordering, and moving the append ahead of the observation build
     * would change which artefacts survive a kill here. What V39 item 1
     * changes is only what the CALLER is told when the append fails: the
     * observation built above is discarded and replaced by the signed
     * unchained-execution error. The success path is byte-for-byte
     * untouched. */
    VIRP_FI("pre_outcome");
    if (approved) {
        virp_error_t oerr = approval_emit_outcome(state, proposal_id, &apr,
                                    device_name, result.success, intent);
        if (state->evidence_required && intent && oerr != VIRP_OK)
            return gate_unchained_execution_obs(state, dev_idx, device_name,
                                    command, gate_tier, intent,
                                    proposal_id, &apr, oerr,
                                    out_buf, out_buf_len, out_len);
    }

    if (err == VIRP_OK) {
        pthread_mutex_lock(&state->state_mutex);
        state->observations_sent++;
        pthread_mutex_unlock(&state->state_mutex);
        if (result.success && read_generation) {
            pthread_mutex_lock(&state->conn_mutex);
            if (state->connections[dev_idx] &&
                state->reconnect[dev_idx].read_generation == read_generation)
                state->reconnect[dev_idx].last_read_success = time(NULL);
            pthread_mutex_unlock(&state->conn_mutex);
        }
    } else {
        /* The device was dispatched to and the chain has its record
         * (gate_execution above, or the outcome), but the observation
         * could not be built — in practice, a v2 session that died while
         * the command ran. Never a bare code from here (M12): see
         * gate_observation_unavailable_obs. If even that cannot be built
         * the original error stands. */
        virp_error_t ferr = gate_observation_unavailable_obs(state,
                                state->devices[dev_idx].node_id,
                                device_name, command,
                                gate_obs_tier(gate_tier), intent,
                                NULL, 0, err,
                                out_buf, out_buf_len, out_len);
        if (ferr == VIRP_OK)
            return VIRP_OK;
        *out_len = 0;
    }

    return err;
}

virp_error_t onode_heartbeat(onode_state_t *state,
                             uint8_t *out_buf, size_t out_buf_len,
                             size_t *out_len)
{
    if (!state || !out_buf || !out_len)
        return VIRP_ERR_NULL_PTR;

    uint32_t uptime = (uint32_t)(time(NULL) - state->uptime_start);

    /* observations_sent is written by worker threads under state_mutex;
     * read it the same way. */
    pthread_mutex_lock(&state->state_mutex);
    uint32_t sent = state->observations_sent;
    pthread_mutex_unlock(&state->state_mutex);

    /* The wire field is 16 bits. It used to be a bare (uint16_t) cast, so
     * the count WRAPPED: a node that had signed 65,537 observations
     * reported 1. Saturate instead — 65535 reads as "at least this many",
     * which is true; a wrapped count is simply false. */
    uint16_t sent_wire = sent > UINT16_MAX ? UINT16_MAX : (uint16_t)sent;

    /* rnode_ok is FALSE. The O-Node has no channel to the R-Node and no
     * way to know its state; this used to assert true unconditionally,
     * in a message signed with the O-Key — a signed statement about
     * something the signer never observed. false is "not vouched for by
     * this node", which is all the O-Node can say. onode_ok stays true:
     * the process building this message is, at least, running. */
    return virp_build_heartbeat(out_buf, out_buf_len, out_len,
                                state->node_id, onode_next_seq(state),
                                uptime, true, false,
                                sent_wire,
                                0,  /* R-Node tracks proposals */
                                &state->okey);
}

/* =========================================================================
 * List Devices — returns device inventory as observation
 * ========================================================================= */

/* Wire name for a device's vendor class. This is the SAME field the gate
 * dispatches on when choosing a driver/classifier (virp_driver_lookup), so
 * whatever a listing prints here is the class the gate actually governs the
 * device as — never a parallel map that could drift. */
static const char *onode_vendor_name(virp_vendor_t vendor)
{
    switch (vendor) {
    case VIRP_VENDOR_CISCO_IOS:   return "cisco_ios";
    case VIRP_VENDOR_CISCO_IOSXE: return "cisco_iosxe";
    case VIRP_VENDOR_FORTINET:    return "fortinet";
    case VIRP_VENDOR_LINUX:       return "linux";
    case VIRP_VENDOR_JUNIPER:     return "juniper";
    case VIRP_VENDOR_PALOALTO:    return "paloalto";
    case VIRP_VENDOR_WINDOWS:     return "windows";
    case VIRP_VENDOR_PROXMOX:     return "proxmox";
    case VIRP_VENDOR_CISCO_ASA:   return "cisco_asa";
    case VIRP_VENDOR_WAZUH:       return "wazuh";
    case VIRP_VENDOR_LIBRENMS:    return "librenms";
    case VIRP_VENDOR_PBS:         return "pbs";
    case VIRP_VENDOR_ZAMMAD:      return "zammad";
    case VIRP_VENDOR_GNS3:        return "gns3";
    case VIRP_VENDOR_MOCK:        return "mock";
    default:                      return "unknown";
    }
}

static virp_error_t onode_list_devices(onode_state_t *state,
                                       uint8_t *out_buf, size_t out_buf_len,
                                       size_t *out_len)
{
    /*
     * Truncation-safe accumulation. `offset += snprintf(...)` advances by
     * the WOULD-BE length, so a long row could push offset past
     * sizeof(listing); `offset` is then passed as the observation payload
     * length below, which would read past the buffer. The old loop guard
     * (offset < sizeof - 100) was thinner than a worst-case row: hostname
     * and host are 64 bytes each, so a row can reach ~152 bytes.
     */
    char listing[VIRP_OUTPUT_MAX];
    size_t offset = 0;

    int hw = snprintf(listing, sizeof(listing),
                       "VIRP O-Node Device Inventory (%d devices)\n"
                       "%-16s %-16s %-12s %-8s\n"
                       "-----------------------------------------------------\n",
                       state->device_count,
                       "Hostname", "Host", "Vendor", "NodeID");
    if (hw < 0 || (size_t)hw >= sizeof(listing))
        return VIRP_ERR_BUFFER_TOO_SMALL;
    offset = (size_t)hw;

    for (int i = 0; i < state->device_count && offset < sizeof(listing); i++) {
        int rw = snprintf(listing + offset, sizeof(listing) - offset,
                           "%-16s %-16s %-12s %08x\n",
                           state->devices[i].hostname,
                           state->devices[i].host,
                           onode_vendor_name(state->devices[i].vendor),
                           state->devices[i].node_id);
        if (rw < 0 || (size_t)rw >= sizeof(listing) - offset)
            break;                 /* row truncated — stop, keep offset sane */
        offset += (size_t)rw;
    }

    /* Refused config entries (see onode_note_rejected): the NodeID column
     * carries "refused: <reason>" — there is no node id, the entry was
     * never added. */
    for (int i = 0; i < state->rejected_count && i < ONODE_MAX_DEVICES &&
                    offset < sizeof(listing); i++) {
        int rw = snprintf(listing + offset, sizeof(listing) - offset,
                           "%-16s %-16s %-12s refused: %s\n",
                           state->rejected[i].hostname[0]
                               ? state->rejected[i].hostname : "(no hostname)",
                           state->rejected[i].host[0]
                               ? state->rejected[i].host : "-",
                           onode_vendor_name(state->rejected[i].vendor),
                           state->rejected[i].reason);
        if (rw < 0 || (size_t)rw >= sizeof(listing) - offset)
            break;
        offset += (size_t)rw;
    }

    return virp_build_observation(out_buf, out_buf_len, out_len,
                                  state->node_id, onode_next_seq(state),
                                  VIRP_OBS_RESOURCE_STATE, VIRP_SCOPE_LOCAL,
                                  (const uint8_t *)listing, (uint16_t)offset,
                                  &state->okey);
}

/*
 * list_fleet (Item 8): fleet ENUMERATION only — device names, their vendor
 * CLASS, and connection status. Deliberately narrower than list_devices:
 * no host addresses, no node ids, no config bodies. The class column is the
 * gate's own dispatch metadata (onode_vendor_name over the same vendor field
 * that selects the per-class allowlist), added 2026-08-22 so a consumer can
 * tell WHAT each device is without learning where it lives. Still pinned by
 * test to never quietly widen beyond name+class+status.
 */
/* A health action is a fixed, driver-appropriate read through the normal gate.
 * Unsupported classes never inherit a guessed CLI command. */
const char *onode_health_command(virp_vendor_t vendor)
{
    switch (vendor) {
    case VIRP_VENDOR_CISCO_IOS: case VIRP_VENDOR_CISCO_IOSXE:
    case VIRP_VENDOR_CISCO_ASA: case VIRP_VENDOR_JUNIPER:
    case VIRP_VENDOR_MOCK: return "show version";
    case VIRP_VENDOR_FORTINET: return "get system status";
    case VIRP_VENDOR_PALOALTO: return "show system info";
    case VIRP_VENDOR_LINUX: case VIRP_VENDOR_PROXMOX: return "uptime";
    case VIRP_VENDOR_WAZUH: return "GET /manager/status";
    case VIRP_VENDOR_LIBRENMS: return "GET /api/v0/devices";
    case VIRP_VENDOR_PBS: return "pbs op=backup.version.read";
    case VIRP_VENDOR_ZAMMAD: return "GET /api/v1/ticket_states";
    default: return NULL;
    }
}

static virp_error_t onode_list_fleet(onode_state_t *state,
                                     uint8_t *out_buf, size_t out_buf_len,
                                     size_t *out_len)
{
    char listing[VIRP_OUTPUT_MAX];
    size_t offset = 0;

    int hw = snprintf(listing, sizeof(listing),
                      "VIRP Fleet (%d devices)\n"
                      "%-24s %-12s %s\n"
                      "----------------------------------------------\n",
                      state->device_count, "Name", "Class", "Status");
    if (hw < 0 || (size_t)hw >= sizeof(listing))
        return VIRP_ERR_BUFFER_TOO_SMALL;
    offset = (size_t)hw;

    for (int i = 0; i < state->device_count && offset < sizeof(listing); i++) {
        const char *status;
        if (!state->devices[i].enabled) {
            status = "disabled";
        } else {
            pthread_mutex_lock(&state->conn_mutex);
            const onode_reconnect_t *ri = &state->reconnect[i];
            if (!virp_driver_lookup(state->devices[i].vendor) ||
                !onode_health_command(state->devices[i].vendor))
                status = "unsupported";
            else if (state->connections[i]) {
                time_t age = time(NULL) - ri->last_read_success;
                status = !ri->last_read_success ? "connected_unverified" :
                         (age < 0 || age > 300) ? "needs_health_check" : "read_verified";
            } else if (ri->reconnecting) status = "connecting";
            else if (ri->consecutive_fails) status = "connection_failed";
            else status = "not_checked";
            pthread_mutex_unlock(&state->conn_mutex);
        }

        int rw = snprintf(listing + offset, sizeof(listing) - offset,
                          "%-24s %-12s %s\n",
                          state->devices[i].hostname,
                          onode_vendor_name(state->devices[i].vendor),
                          status);
        if (rw < 0 || (size_t)rw >= sizeof(listing) - offset)
            break;                 /* row truncated — stop, keep offset sane */
        offset += (size_t)rw;
    }

    /* Refused config entries: name + class + "refused: <reason>". Still
     * no host address here (Item 8). A device the operator listed but the
     * loader would not govern is part of the fleet's honest state. */
    for (int i = 0; i < state->rejected_count && i < ONODE_MAX_DEVICES &&
                    offset < sizeof(listing); i++) {
        int rw = snprintf(listing + offset, sizeof(listing) - offset,
                          "%-24s %-12s refused: %s\n",
                          state->rejected[i].hostname[0]
                              ? state->rejected[i].hostname : "(no hostname)",
                          onode_vendor_name(state->rejected[i].vendor),
                          state->rejected[i].reason);
        if (rw < 0 || (size_t)rw >= sizeof(listing) - offset)
            break;
        offset += (size_t)rw;
    }

    return virp_build_observation(out_buf, out_buf_len, out_len,
                                  state->node_id, onode_next_seq(state),
                                  VIRP_OBS_RESOURCE_STATE, VIRP_SCOPE_LOCAL,
                                  (const uint8_t *)listing, (uint16_t)offset,
                                  &state->okey);
}

/*
 * Thread creation seam. Production code calls pthread_create; a test
 * that includes this file may define ONODE_PTHREAD_CREATE first to
 * substitute a function that fails on demand, because "the kernel would
 * not give us a thread" is otherwise untestable and is exactly the case
 * the batch path used to get wrong (security review M17).
 */
#ifdef ONODE_PTHREAD_CREATE
/* Declared here rather than by the test, so the test needs no header
 * ahead of this file's feature-test macros. */
static int ONODE_PTHREAD_CREATE(pthread_t *t, const pthread_attr_t *a,
                                void *(*fn)(void *), void *arg);
#else
#define ONODE_PTHREAD_CREATE pthread_create
#endif

/* =========================================================================
 * Batch Parallel Execution (pthread-based)
 *
 * Each device gets its own thread. Connections are per-device indexed,
 * so threads never share connection state. The state_mutex protects
 * seq_num and observations_sent.
 * ========================================================================= */

typedef struct {
    onode_state_t   *state;
    char            device[64];
    char            command[1024];
    int             obs_version;    /* 1 = legacy O-Key, 2 = session-bound */
    uid_t           client_uid;     /* connecting peer, for per-uid ceiling */
    uint8_t         *resp_buf;      /* heap-allocated, VIRP_MAX_MESSAGE_SIZE */
    size_t          resp_len;
    virp_error_t    err;
} batch_thread_arg_t;

static void *batch_execute_thread(void *arg)
{
    batch_thread_arg_t *bta = (batch_thread_arg_t *)arg;
    bta->resp_len = 0;
    /* Call _ex directly (not onode_execute_obs) so the connecting uid
     * reaches the gate on the batch fan-out: these run on child threads
     * that do NOT inherit the parent, which is exactly why the uid is a
     * struct field and not a thread-local. proposal_id is not carried on
     * the batch path (batch APPLY is not offered). */
    bta->err = onode_execute_obs_ex(bta->state, bta->device, bta->command,
                                    bta->obs_version, NULL, bta->client_uid,
                                    bta->resp_buf, VIRP_MAX_MESSAGE_SIZE,
                                    &bta->resp_len);
    return NULL;
}

/*
 * Parse batch commands from JSON "commands" array.
 * Returns count of commands parsed (0 on error/empty).
 */
static int parse_batch_commands(const char *json, size_t json_len,
                                 batch_thread_arg_t *args,
                                 int max_cmds)
{
    /* Same ingress rules as the single path, from the same function —
     * the batch array is exactly where a smuggled NUL, a trailing second
     * object or a repeated key would be cheapest to hide. */
    cJSON *root = onode_parse_root_object(json, json_len, "batch");
    if (!root) return 0;

    cJSON *commands = cJSON_GetObjectItemCaseSensitive(root, "commands");
    if (!cJSON_IsArray(commands)) {
        cJSON_Delete(root);
        return 0;
    }

    int count = 0;
    cJSON *item = NULL;
    cJSON_ArrayForEach(item, commands) {
        if (count >= max_cmds || !cJSON_IsObject(item)) {
            cJSON_Delete(root);
            return 0;
        }

        /* Approval applies are single-command by design. Refuse the
         * whole batch rather than silently dropping the field (the
         * unknown-field standard from the obs_version fix). */
        if (cJSON_GetObjectItemCaseSensitive(item, "proposal_id")) {
            cJSON_Delete(root);
            return 0;
        }

        /* A repeated "device" or "command" inside one item is the same
         * first-vs-last ambiguity as a repeated root key (M1): the daemon
         * would execute the first while a reader of the request sees the
         * last. Refuse the whole batch. */
        if (json_object_has_duplicate_keys(item, ONODE_MAX_ROOT_KEYS)) {
            cJSON_Delete(root);
            return 0;
        }

        if (!json_extract_string_cjson(item, "device", args[count].device,
                                       sizeof(args[count].device)) ||
            !json_extract_string_cjson(item, "command", args[count].command,
                                       sizeof(args[count].command)) ||
            !args[count].device[0] || !args[count].command[0]) {
            cJSON_Delete(root);
            return 0;
        }
        /* Same device-name rule as the single path (M3). */
        if (!onode_canonical_string_ok(args[count].device)) {
            cJSON_Delete(root);
            return 0;
        }
        count++;
    }

    cJSON_Delete(root);
    return count;
}

/* =========================================================================
 * Client Request Handler
 * ========================================================================= */

/* Map a single hex character to its 4-bit value, or -1 if invalid. */
static int hex_nibble(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* =========================================================================
 * Autopilot hard exclusions — device blocklist (CURRENTLY EMPTY)
 *
 * Any address listed below must NEVER appear in a device config this
 * daemon loads. The check is a startup assertion in every config loader:
 * a config carrying a listed address is refused outright — no
 * skip-and-continue, the daemon does not start. That severity is
 * deliberate and unchanged; what changed on 2026-09-08 is that the list
 * is now empty. See the note on the array itself for why, and for the
 * one-line change that re-arms it.
 *
 * Matching is boundary-aware over the raw config text so it catches the
 * address anywhere (host fields, comments, spare keys) without false-
 * positives on neighbors: an occurrence counts only when the preceding
 * character is not [0-9.] and the following character is not a digit,
 * so "10.0.10.12" and "10.0.10.100" do NOT trip the "10.0.10.1" /
 * "10.0.10.10" rules.
 * ========================================================================= */

/*
 * The PRODUCTION list is DELIBERATELY EMPTY as of 2026-09-08. It
 * previously held "10.0.10.1" (the colo FortiGate 200G) and "10.0.10.10"
 * (pve1).
 *
 * WHY IT WENT: the exclusion was written when this daemon was an
 * unattended observer, where the worst case is an autopilot cycle
 * reconfiguring the path its own packets take and locking the node out.
 * Under AI-driven management those two boxes — the edge firewall and the
 * hypervisor — are the devices that need config MOST days, so a rule
 * that permanently fences off exactly them makes the system unable to do
 * the job it now exists to do. The self-lockout risk is real but it is a
 * TIER question, not a device question: every `config ...` on the
 * FortiGate is RED — by the explicit { "config", RED } row in
 * driver_fortigate.c's route table, and a command that table does not
 * list at all is RED too (fg_route_command's fail-closed default; both
 * pinned by tests/test_driver_route_defaults.c). So a change already
 * requires a signed human approval rather than an autopilot decision.
 * That argument covers the FortiGate only: pve1 is governed by the
 * linux driver's gate, not by this table.
 *
 * A NULL pointer with count 0 rather than an empty initializer: a
 * zero-length array initializer is a constraint violation under
 * -std=c11 -pedantic -Werror. Re-arming is a one-line change — point
 * this at a static array and set the count.
 */
static const char *const *const ONODE_BLOCKED_ADDRS = NULL;
static const size_t ONODE_BLOCKED_ADDRS_N = 0;

/*
 * The matcher takes its list explicitly so the boundary-aware scan stays
 * under test independently of what production happens to block. Testing
 * the scan through the production list would mean the tests only cover
 * the matcher while that list is non-empty — exactly backwards, since an
 * empty list is when a silent matcher bug is least likely to be noticed.
 */
const char *virp_config_blocked_address_in(const char *text,
                                           const char *const *addrs,
                                           size_t n_addrs)
{
    if (!text || !addrs) return NULL;

    for (size_t i = 0; i < n_addrs; i++) {
        const char *addr = addrs[i];
        if (!addr)
            continue;
        size_t alen = strlen(addr);
        for (const char *p = strstr(text, addr); p;
             p = strstr(p + 1, addr)) {
            char prev = (p == text) ? '\0' : p[-1];
            char next = p[alen];
            bool prev_extends = (prev >= '0' && prev <= '9') || prev == '.';
            bool next_extends = (next >= '0' && next <= '9');
            if (!prev_extends && !next_extends)
                return addr;
        }
    }
    return NULL;
}

const char *virp_config_blocked_address(const char *text)
{
    return virp_config_blocked_address_in(text, ONODE_BLOCKED_ADDRS,
                                          ONODE_BLOCKED_ADDRS_N);
}

/* File variant for the config loaders: reads up to 1 MiB of the config
 * and scans it. An unreadable file returns NULL — the loader's own
 * open/parse error handling covers that case. */
const char *virp_config_file_blocked(const char *path)
{
    if (!path) return NULL;
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;

    static const size_t MAX_CFG = 1024 * 1024;
    char *buf = malloc(MAX_CFG + 1);
    if (!buf) { fclose(f); return NULL; }

    size_t n = fread(buf, 1, MAX_CFG, f);
    fclose(f);
    buf[n] = '\0';

    const char *blocked = virp_config_blocked_address(buf);
    free(buf);
    return blocked;   /* points at a static table entry, or NULL */
}

/* Decode hex string to bytes. Returns number of bytes written, or -1 on error.
 * Rejects any non-[0-9a-fA-F] character (no whitespace, signs, or 0x prefixes). */
int virp_hex_decode(const char *hex, uint8_t *out, size_t out_len)
{
    size_t hex_len = strlen(hex);
    if (hex_len % 2 != 0 || hex_len / 2 > out_len)
        return -1;
    for (size_t i = 0; i < hex_len; i += 2) {
        int hi = hex_nibble(hex[i]);
        int lo = hex_nibble(hex[i + 1]);
        if (hi < 0 || lo < 0)
            return -1;
        out[i / 2] = (uint8_t)((hi << 4) | lo);
    }
    return (int)(hex_len / 2);
}

/* Encode bytes to lowercase hex. buf must hold 2*len+1 bytes. */
static void hex_encode(char *buf, size_t buf_size, const uint8_t *data, size_t len)
{
    for (size_t i = 0; i < len; i++)
        snprintf(buf + i * 2, buf_size - i * 2, "%02x", data[i]);
    buf[len * 2] = '\0';
}

/* =========================================================================
 * Socket Framing (v2)
 *
 * Wire format:
 *   [4 bytes: big-endian payload length (covers payload only, NOT the prefix)]
 *   [1 byte:  VIRP_FRAME_VERSION (0x02)]
 *   [N bytes: request payload (JSON)]
 *
 * The length prefix is payload-only. A 100-byte JSON request has
 * length = 101 (1 version byte + 100 payload bytes), and 105 bytes
 * on the wire (4 prefix + 101 frame).
 *
 * v1 detection: if the first byte is non-zero (e.g. '{' = 0x7B from
 * raw JSON), this is a v1 unframed client. The server responds with
 * a raw 4-byte VIRP_ERR_PROTOCOL_VERSION and closes.
 * ========================================================================= */

static int64_t onode_monotonic_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/*
 * Read exactly `len` bytes from fd into buf, all of them before
 * `deadline_ms` (CLOCK_MONOTONIC milliseconds).
 * Returns 0 on success, -1 on EOF, error, or the deadline passing.
 *
 * ONE DEADLINE FOR THE WHOLE REQUEST (security review M14). This used to
 * be recv() under SO_RCVTIMEO, and that timeout restarts on every byte:
 * a peer that sent one byte every four seconds never tripped the
 * five-second limit and could hold a worker for the days a 128 KiB frame
 * takes at that rate. The pool is 32 workers and the peer needs only to
 * be on the allowlist, so a single slow — or merely stuck — client
 * library could starve every other principal. The caller computes the
 * deadline once, before the length prefix, and passes the same value for
 * the payload: what is bounded is the request, not each read.
 *
 * poll() carries the wait so the bound holds however the bytes dribble
 * in; the recv is MSG_DONTWAIT so a spurious wakeup cannot block past
 * the deadline. CLOCK_MONOTONIC, so a wall-clock step neither stretches
 * nor collapses it.
 */
static int recv_exact(int fd, void *buf, size_t len, int64_t deadline_ms)
{
    size_t got = 0;
    while (got < len) {
        int64_t left = deadline_ms - onode_monotonic_ms();
        if (left <= 0)
            return -1;      /* request deadline passed */
        struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
        int pr = poll(&pfd, 1, left > INT32_MAX ? INT32_MAX : (int)left);
        if (pr < 0) {
            if (errno == EINTR)
                continue;   /* signal interrupted — re-check the deadline */
            return -1;
        }
        if (pr == 0)
            return -1;      /* deadline passed while waiting */

        ssize_t n = recv(fd, (uint8_t *)buf + got, len - got, MSG_DONTWAIT);
        if (n > 0) {
            got += (size_t)n;
        } else if (n == 0) {
            /* EOF — peer closed */
            return -1;
        } else {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)
                continue;   /* nothing there after all — poll again */
            return -1;      /* other error */
        }
    }
    return 0;
}

/*
 * Send exactly `len` bytes to fd — symmetric counterpart to recv_exact().
 *
 * SOCK_STREAM permits partial writes even on Unix domain sockets (most
 * visibly when a signal lands mid-send), and a partially written 4-byte
 * length prefix permanently desynchronizes framing for the connection.
 * So: loop until every byte is out, retry on EINTR.
 *
 * EAGAIN/EWOULDBLOCK is fatal by design. Client fds here are blocking
 * with SO_SNDTIMEO set (handle_client, M14), so EAGAIN means the peer
 * stopped reading for the whole send timeout — and a frame cannot be
 * resumed after a mid-frame timeout. On a hypothetical non-blocking fd,
 * retrying without poll() would spin. Either way the framing on this
 * connection is unrecoverable: return -1 and let the caller treat it as
 * dead.
 *
 * MSG_NOSIGNAL on every daemon send: a client that closes before
 * reading its response would otherwise raise SIGPIPE, whose default
 * action kills the whole daemon. Both mains also SIG_IGN SIGPIPE; the
 * per-send flag keeps the guarantee even if a future entry path
 * forgets (send returns -1/EPIPE instead and we report failure — the
 * peer is gone and the caller closes the fd).
 *
 * Returns 0 on success, -1 on failure. On failure the connection must
 * be closed, never written to again: any bytes already sent are a torn
 * frame. Non-static so tests/test_onode.c can drive it directly over a
 * socketpair.
 */
int send_all(int fd, const void *buf, size_t len)
{
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(fd, (const uint8_t *)buf + sent, len - sent,
                         MSG_NOSIGNAL);
        if (n <= 0) {
            if (n < 0 && errno == EINTR)
                continue;   /* signal interrupted — retry */
            return -1;      /* EAGAIN, EPIPE, 0-byte write: dead */
        }
        sent += (size_t)n;
    }
    return 0;
}

/*
 * Send a framed response: [4-byte big-endian length][payload].
 * Length covers the payload only, not the 4-byte prefix itself.
 *
 * Returns 0 on success, -1 on failure. On failure the connection is
 * dead (see send_all) — callers must not attempt further sends on it;
 * every handle_client path closes the fd before returning.
 *
 * Non-static so tests/test_onode.c can drive the framing path itself
 * under forced short writes — same precedent as send_all above.
 */
int send_framed(int fd, const void *buf, size_t len)
{
    uint32_t net_len = htonl((uint32_t)len);
    if (send_all(fd, &net_len, 4) < 0)
        return -1;
    if (len > 0 && send_all(fd, buf, len) < 0)
        return -1;
    return 0;
}

/*
 * Send a framed 4-byte error code. Same failure contract as send_framed.
 */
static int send_framed_error(int fd, virp_error_t err)
{
    uint32_t err_code = htonl((uint32_t)err);
    return send_framed(fd, &err_code, 4);
}

/*
 * Is this exactly a SHA-256 digest in hex — 64 chars, hex only?
 *
 * sign_intent and sign_outcome exist to witness a digest the CALLER
 * already computed. Their contract has always been "64 hex chars", but
 * it lived only in a comment: the handlers checked that req.command was
 * non-empty and then HMAC'd whatever was there with the O-Key.
 * req.command is char[1024], so that was a signing oracle — a caller
 * could obtain an O-Key-authenticated, GREEN-tier observation over up
 * to 1023 bytes of its own choosing, which is precisely the "text that
 * looks like an observation vs. an actual observation" distinction the
 * protocol exists to make unforgeable.
 *
 * Enforcing the digest shape removes the attacker's choice of content:
 * a 64-hex string is a commitment to a preimage, not a message. Note
 * this deliberately does NOT try to prove the digest corresponds to any
 * real intent — the O-Node cannot know that. It only guarantees the
 * signed bytes carry no attacker-authored text.
 *
 * Non-static so tests/test_onode.c can assert the predicate directly in
 * addition to driving both handlers over the socket.
 */
bool onode_is_sha256_hex(const char *s)
{
    if (!s) return false;
    return strlen(s) == 64 &&
           strspn(s, "0123456789abcdefABCDEF") == 64;
}

/*
 * SO_PEERCRED accept-path gate.
 *
 * Checks the connected peer's UID against state->socket_allowed_uids.
 * On success returns true and writes cred info to *out_uid / *out_pid
 * for logging. On failure returns false; the caller must close the fd.
 */
static bool peer_uid_allowed(onode_state_t *state, int client_fd,
                             uid_t *out_uid, pid_t *out_pid)
{
    struct ucred cred;
    socklen_t len = sizeof(cred);
    memset(&cred, 0, sizeof(cred));
    if (getsockopt(client_fd, SOL_SOCKET, SO_PEERCRED, &cred, &len) < 0) {
        /* If we cannot read creds, fail closed — do not leak capability. */
        perror("[O-Node] getsockopt SO_PEERCRED");
        if (out_uid) *out_uid = (uid_t)-1;
        if (out_pid) *out_pid = 0;
        return false;
    }
    if (out_uid) *out_uid = cred.uid;
    if (out_pid) *out_pid = cred.pid;

    for (size_t i = 0; i < state->socket_allowed_uids_count; i++) {
        if (state->socket_allowed_uids[i] == cred.uid)
            return true;
    }
    return false;
}

/*
 * GATE 3 — observation signature binding, fail-closed, all three wire
 * formats.
 *
 * Before this gate, artifact_type="observation" accepted ANY bytes that
 * hashed to their declared commitment. GATE 2 binds hash-to-body; it
 * says nothing about who produced the body. A socket client could hand
 * the daemon a fabricated device output, and the entry it got back
 * carried a K_chain HMAC indistinguishable from a daemon-minted one.
 * That is the "CHAIN_APPEND is not a signing oracle" property finished:
 * GATE 1 reserved the type namespace, GATE 2 bound the bytes to the
 * commitment, and GATE 3 binds the bytes to a signing key.
 *
 * Dispatch is on byte 0 of the DECODED body and is explicit, never
 * heuristic. An unknown version is refused rather than guessed at.
 *
 *   v1  — HMAC under the O-Key. The daemon always holds it, and every
 *         observation in the production chain today is v1.
 *   v2  — HMAC under a derived SESSION key. The daemon holds exactly one
 *         session at a time, so the message's own session_id must match
 *         the active session; anything else cannot be checked and is
 *         refused. Signature-only: replay/freshness/command binding are
 *         an accepting endpoint's rules, and re-applying replay
 *         rejection here would refuse the very message being registered.
 *   v3  — Ed25519 under the O-Node's observation key. Verification needs
 *         only the PUBLIC half, but the daemon must have the keypair
 *         loaded to know which key to trust; with none loaded a v3 body
 *         is refused, not recorded unverified.
 *
 * WHAT THIS GATE DOES NOT CLOSE: a commitment-only append (no body)
 * cannot be signature-checked, because there are no bytes to check.
 * Those stay legal for compatibility with producers using the historical
 * 8192-byte artifact field; larger full observations now fit, and absent bodies
 * are honestly graded: every reader reports an entry with no stored
 * body as UNVERIFIABLE, never as a passing signature. A caller can
 * still register an arbitrary hash; what it cannot do is obtain an
 * entry that any verifier will report as authentic.
 */

/*
 * Extract a fed_outcome's "observation_sha256" into out_hex.
 *
 * The body is PARSED (cJSON — the same parser every request field
 * already goes through) and the citation must be EXACTLY ONE root-level
 * member named observation_sha256 whose value is a 64-character
 * lowercase-hex string. Anything else returns false and the caller
 * refuses: body not a JSON object, key absent, JSON null or non-string,
 * wrong length, non-hex byte, the key appearing only inside a nested
 * object, or the key appearing MORE THAN ONCE at the root.
 *
 * Sep 1 review, Task 3 — this used to be a strstr() scan of the raw
 * bytes, and a byte scan is not a reader: it matched the key inside a
 * nested object (which no consumer treats as the outcome's citation),
 * and with duplicate root keys it took the FIRST value while every JSON
 * reader downstream returns the LAST, so the gate could vouch for a
 * hash nobody would ever read. Duplicates are refused outright rather
 * than resolved either way: an ambiguous citation is not a citation.
 *
 * Parses the literal body bytes. fed_outcome bodies are plain JSON (the
 * base64: form is for signed wire messages), so no decode step is
 * needed and none is done — a decoder here could disagree with the one
 * GATE 2 hashed with, and then the field checked would not be the
 * field stored. Fail-closed throughout: a body this cannot read is a
 * body whose citation cannot be checked, which is the case the gate
 * exists to stop. The same goes for a root-level "executed" that is
 * repeated or is not a JSON boolean (H2): FED_CITE_NONE, and the caller
 * refuses the outcome.
 */
/* Which body a fed_outcome says it is backed by. Exactly one citation
 * may be present: an outcome cannot be backed by signed evidence AND by
 * an account of why there is no signed evidence. */
typedef enum {
    FED_CITE_NONE = 0,
    FED_CITE_OBSERVATION,  /* observation_sha256 -> observation types  */
    FED_CITE_ERROR         /* error_sha256       -> fed_error          */
} fed_cite_kind_t;

/* Read one root-level member as a 64-hex string. Root-level and
 * exactly-once by design: a nested or repeated field would let an
 * outcome carry a citation an auditor reading the top of the body does
 * not see. */
static bool fed_hash_member(const cJSON *root, const char *name,
                            char out_hex[65])
{
    const cJSON *cite = NULL;
    int matches = 0;
    for (const cJSON *m = root->child; m; m = m->next) {
        if (m->string && strcmp(m->string, name) == 0) {
            matches++;
            cite = m;
        }
    }
    if (matches != 1 || !cJSON_IsString(cite) || !cite->valuestring)
        return false;
    const char *v = cite->valuestring;
    if (strlen(v) != 64) return false;
    for (size_t i = 0; i < 64; i++) {
        char c = v[i];
        bool hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
        if (!hex) return false;
        out_hex[i] = c;
    }
    out_hex[64] = '\0';
    return true;
}

static fed_cite_kind_t fed_outcome_citation(const char *body,
                                            char out_hex[65],
                                            bool *claims_executed)
{
    if (claims_executed) *claims_executed = false;
    if (!body) return FED_CITE_NONE;
    cJSON *root = cJSON_Parse(body);
    if (!root) return FED_CITE_NONE;

    fed_cite_kind_t kind = FED_CITE_NONE;
    if (cJSON_IsObject(root)) {
        char obs[65], err[65];
        bool has_obs = fed_hash_member(root, "observation_sha256", obs);
        bool has_err = fed_hash_member(root, "error_sha256", err);
        /* Both present is not "more evidence", it is an outcome that
         * cannot be graded — refused, same as neither. */
        if (has_obs && !has_err) {
            memcpy(out_hex, obs, 65);
            kind = FED_CITE_OBSERVATION;
        } else if (has_err && !has_obs) {
            memcpy(out_hex, err, 65);
            kind = FED_CITE_ERROR;
        }
        /* "executed" is held to the same standard as the citation it
         * qualifies (security review H2): at most ONE root-level member,
         * and a JSON boolean when present. It used to be read with
         * cJSON_GetObjectItemCaseSensitive + cJSON_IsTrue, which takes
         * the FIRST member of that name and treats everything that is not
         * the literal `true` as "does not claim execution". So
         *     {"executed":false, ..., "executed":true}
         * passed the error-backed check on its first value while every
         * JSON reader downstream returns the last, and `"executed":1` or
         * `"executed":"true"` — which a loosely typed consumer reads as
         * truthy — passed as no claim at all. An ambiguous or mistyped
         * claim is not a claim this gate can grade: the outcome is
         * refused, exactly like an ambiguous citation. Absent is fine and
         * means no execution is claimed. */
        const cJSON *ex = NULL;
        int ex_count = 0;
        for (const cJSON *m = root->child; m; m = m->next) {
            if (m->string && strcmp(m->string, "executed") == 0) {
                ex_count++;
                ex = m;
            }
        }
        if (ex_count > 1 || (ex_count == 1 && !cJSON_IsBool(ex)))
            kind = FED_CITE_NONE;
        /* An execution claim is reported ONLY together with a citation.
         * It used to be set whenever a lone boolean `executed` was
         * present, citation or not, so a body with no usable citation
         * could still come back "claims executed". The one caller
         * refuses FED_CITE_NONE before it looks at the flag, so nothing
         * was reachable — but a result that says "nothing is cited, and
         * it executed" is a trap for the next caller. Found by
         * tests/fuzz_onode_parsers.c on its first run. */
        else if (claims_executed && kind != FED_CITE_NONE)
            *claims_executed = cJSON_IsTrue(ex);
    }
    cJSON_Delete(root);
    return kind;
}

/*
 * Is this chain session id one of the daemon's own? (security review M5)
 *
 * GATE 1 reserves the daemon's artifact TYPES, so a socket client cannot
 * mint a gate_intent or an approval. It did not reserve the daemon's
 * SESSIONS. A client could append an entry of a perfectly legal type —
 * an evidence_item, a fed_request — into "gate-enforce:<device>", and
 * validate_turn would append its `validation` entry into whatever session
 * id the caller's manifest named. Either lands, with a genuine K_chain
 * HMAC and the next sequence number, in the middle of the daemon's own
 * record of what it refused and executed on that device: a reader walking
 * that session sees caller-chosen entries interleaved with the gate's,
 * and with a native epoch configured the chain rewrites the id into the
 * daemon's epoch namespace as well.
 *
 * The four prefixes are every session the daemon writes for itself
 * (gate_emit_*, separator_refuse_chain, virp_approval.c,
 * onode_emit_node_config). The epoch test covers what the review called
 * the "native-epoch prefix": there is no such prefix — the epoch is a
 * SUFFIX, "<session>@<epoch>", applied by chain_append_locked — so the
 * equivalent refusal is an id that ends in the configured epoch marker.
 *
 * READ paths (chain_verify, chain_verify_session, list_sessions) are
 * deliberately not restricted: auditing these sessions is the point.
 */
static bool onode_session_id_is_daemon_reserved(const onode_state_t *state,
                                                const char *session_id)
{
    if (!session_id) return false;
    /* Every "<prefix>:" in the native session table (virp_chain.c) — the
     * one list of sessions the daemon writes for itself — whatever
     * follows the colon, well-formed or not. Read from the table rather
     * than repeated here, so a kind added there is reserved here. */
    for (int k = 0; k < VIRP_NATIVE_SESSION_KIND_COUNT; k++) {
        const virp_native_session_def_t *d =
            virp_chain_native_session_def((virp_native_session_kind_t)k);
        if (!d) continue;
        size_t pl = strlen(d->prefix);
        if (strncmp(session_id, d->prefix, pl) == 0 && session_id[pl] == ':')
            return true;
    }

    const char *epoch = state->chain_enabled ? state->chain.native_epoch : "";
    if (epoch[0]) {
        size_t sl = strlen(session_id), el = strlen(epoch);
        if (sl > el && session_id[sl - el - 1] == '@' &&
            strcmp(session_id + sl - el, epoch) == 0)
            return true;
    }
    return false;
}

/*
 * WHAT artifact_hash COMMITS TO — decided, not incidental (F2 follow-up).
 *
 * The commitment is over the FULL submitted message bytes, not over the
 * canonical signed span. Every client computes it that way
 * (autopilot/virp_autopilot.py sha256(raw_obs), and the same in
 * virp_evidence.py / virp_config_backup.py / virp-tool), GATE 2
 * recomputes it that way, and this gate verifies THOSE bytes.
 *
 * That is only safe because the full message is not malleable, which
 * is exactly what commit 61a92e9b bought. Before it, a v3 message's 32
 * HMAC bytes sat outside the Ed25519 signed span, so one attested
 * observation had unlimited valid byte strings and therefore unlimited
 * distinct artifact_hashes. Now the signed span is
 * header || payload || hmac, so the ONLY region of a v3 message outside
 * the signature is the 64-byte signature itself — and that is pinned
 * too: libsodium refuses a non-canonical S, and the byte-by-byte sweep
 * in tests/test_obs_ed25519_forge.c walks the signature bytes as well
 * as the signed span. v2 refuses any byte its declared payload length
 * does not account for, and v1 does too now that
 * virp_validate_message() requires hdr.length == msg_len exactly —
 * before that check, a v1 frame could carry an unauthenticated suffix
 * behind a valid HMAC while artifact_hash committed to the whole
 * thing (crypto review 2026-08-31, finding 1).
 *
 * Consequence to hold on to: hash-over-full-message is load-bearing on
 * that non-malleability. Any future format that puts an unsigned or
 * attacker-writable region inside the message must either sign it or
 * move the commitment to the canonical span.
 */
/* =========================================================================
 * Intent store / get — body handling (security review M4)
 *
 * An intent carries three caller-supplied JSON texts: intent_json,
 * proposed_actions and constraints. The INTENT_FETCHED response used to
 * be built with snprintf, pasting those three in as raw JSON VALUES and
 * intent_id / confidence in between quotes, unescaped. Nothing ever
 * checked that the texts were JSON. So a client that stored
 *
 *     "constraints": "{},\"signature_hmac\":\"<64 hex of its choosing>\""
 *
 * got back — in an observation signed with the O-Key — an object with
 * two signature_hmac members, and a confidence of `x","max_commands":0`
 * rewrote the fields after it. The daemon was signing a document whose
 * structure the caller wrote.
 *
 * The rules now:
 *   - at STORE, each of the three must parse as JSON, entire string, of
 *     the documented shape (proposed_actions an array, constraints an
 *     object; intent_json any value). intent_id and confidence must pass
 *     the canonical-string check. intent_hash must be 64 lowercase hex
 *     and equal sha256(intent_json): the daemon HMACs intent_hash, and
 *     an HMAC over a hash that does not commit to the stored body
 *     vouches for nothing.
 *   - proposed_actions and constraints are stored RE-SERIALIZED by
 *     cJSON, so what is kept is the parse, not the caller's bytes.
 *     intent_json is stored byte-for-byte: intent_hash commits to those
 *     exact bytes, and re-serializing would break the commitment the
 *     line above just checked.
 *   - every response is built with cJSON. On GET the three are embedded
 *     as PARSED values, so the response is well-formed whatever is in
 *     the database; a legacy row whose text does not parse is refused
 *     rather than signed.
 *
 * Nanosecond timestamps and the sequence are emitted as raw integer
 * tokens (cJSON_AddRawToObject over a %lld): the same bytes the snprintf
 * produced, where cJSON_AddNumberToObject would round a 1.79e18 value
 * through a double. Member order is unchanged (alphabetical).
 * ========================================================================= */

/* Parse `text` as one complete JSON value. NULL unless the whole string
 * is consumed (trailing whitespace allowed). */
static cJSON *intent_parse_json_text(const char *text)
{
    if (!text || !text[0]) return NULL;
    return cJSON_ParseWithLengthOpts(text, strlen(text) + 1, NULL, 1);
}

static bool intent_add_int64(cJSON *o, const char *key, long long v)
{
    char num[32];
    snprintf(num, sizeof(num), "%lld", v);
    return cJSON_AddRawToObject(o, key, num) != NULL;
}

/* Embed a stored JSON text as a parsed value. An EMPTY text is JSON null
 * (the field was never supplied). A non-empty text that does not parse
 * is a refusal: false. */
static bool intent_add_json_text(cJSON *o, const char *key, const char *text)
{
    if (!text || !text[0])
        return cJSON_AddNullToObject(o, key) != NULL;
    cJSON *v = intent_parse_json_text(text);
    if (!v) return false;
    if (!cJSON_AddItemToObject(o, key, v)) {
        cJSON_Delete(v);
        return false;
    }
    return true;
}

/* Print `o` into buf, or refuse. A truncated JSON response is refused,
 * never signed over a would-be length. Consumes `o`. */
static int intent_print_json(cJSON *o, bool ok, char *json_buf, size_t cap)
{
    char *txt = ok ? cJSON_PrintUnformatted(o) : NULL;
    cJSON_Delete(o);
    int jlen = -1;
    if (txt) {
        size_t n = strlen(txt);
        if (n < cap) {
            memcpy(json_buf, txt, n + 1);
            jlen = (int)n;
        }
        cJSON_free(txt);
    }
    if (jlen < 0 && cap) json_buf[0] = '\0';
    return jlen;
}

/* INTENT_FETCHED body. Returns the length, or -1 (json_buf emptied) if it
 * does not fit or a stored field cannot be embedded. */
static int intent_format_json(const virp_intent_entry_t *ie, char *json_buf,
                      size_t cap)
{
    cJSON *o = cJSON_CreateObject();
    if (!o) { if (cap) json_buf[0] = '\0'; return -1; }
    bool ok =
        cJSON_AddNumberToObject(o, "commands_executed",
                                (double)ie->commands_executed) &&
        cJSON_AddStringToObject(o, "confidence", ie->confidence) &&
        intent_add_json_text(o, "constraints", ie->constraints) &&
        intent_add_int64(o, "created_at_ns", (long long)ie->created_at_ns) &&
        intent_add_int64(o, "expires_at_ns", (long long)ie->expires_at_ns) &&
        cJSON_AddStringToObject(o, "intent_hash", ie->intent_hash) &&
        cJSON_AddStringToObject(o, "intent_id", ie->intent_id) &&
        intent_add_json_text(o, "intent_json", ie->intent_json) &&
        cJSON_AddNumberToObject(o, "max_commands",
                                (double)ie->max_commands) &&
        intent_add_json_text(o, "proposed_actions", ie->proposed_actions) &&
        cJSON_AddStringToObject(o, "signature_hmac", ie->signature_hmac) &&
        intent_add_int64(o, "signature_seq", (long long)ie->signature_seq) &&
        intent_add_int64(o, "signature_timestamp_ns",
                         (long long)ie->signature_timestamp_ns);
    return intent_print_json(o, ok, json_buf, cap);
}

/* INTENT_STORED body. */
static int intent_format_stored_json(const virp_intent_entry_t *ie,
                                     char *json_buf, size_t cap)
{
    cJSON *o = cJSON_CreateObject();
    if (!o) { if (cap) json_buf[0] = '\0'; return -1; }
    bool ok =
        cJSON_AddNumberToObject(o, "commands_executed",
                                (double)ie->commands_executed) &&
        cJSON_AddStringToObject(o, "intent_id", ie->intent_id) &&
        cJSON_AddNumberToObject(o, "max_commands",
                                (double)ie->max_commands) &&
        cJSON_AddStringToObject(o, "signature_hmac", ie->signature_hmac) &&
        intent_add_int64(o, "signature_seq", (long long)ie->signature_seq) &&
        intent_add_int64(o, "signature_timestamp_ns",
                         (long long)ie->signature_timestamp_ns);
    return intent_print_json(o, ok, json_buf, cap);
}

/* INTENT_EXECUTED body. */
static int intent_format_executed_json(const virp_intent_entry_t *ie,
                                       char *json_buf, size_t cap)
{
    cJSON *o = cJSON_CreateObject();
    if (!o) { if (cap) json_buf[0] = '\0'; return -1; }
    bool ok =
        cJSON_AddNumberToObject(o, "commands_executed",
                                (double)ie->commands_executed) &&
        cJSON_AddStringToObject(o, "intent_id", ie->intent_id) &&
        cJSON_AddNumberToObject(o, "max_commands",
                                (double)ie->max_commands);
    return intent_print_json(o, ok, json_buf, cap);
}

/*
 * Validate an intent_store request and fill *ie from it (see the block
 * comment above for each rule). Returns VIRP_OK, or the error the handler
 * sends: INVALID_LENGTH for a non-conformant id/confidence/hash,
 * INVALID_TYPE for a text that is not JSON of the documented shape,
 * CHAIN_BROKEN for an intent_hash that does not commit to intent_json
 * (the same code GATE 2 uses for a body/hash disagreement), and
 * BUFFER_TOO_SMALL if a re-serialized text no longer fits its field.
 */
static virp_error_t intent_from_request(const onode_request_t *req,
                                        virp_intent_entry_t *ie)
{
    memset(ie, 0, sizeof(*ie));

    if (!onode_canonical_string_ok(req->intent_id) ||
        !onode_canonical_string_ok(req->confidence))
        return VIRP_ERR_INVALID_LENGTH;
    if (!virp_chain_artifact_hash_ok(req->intent_hash))
        return VIRP_ERR_INVALID_LENGTH;

    char computed[65];
    gate_sha256_hex(req->intent_json, strlen(req->intent_json), computed);
    if (virp_consttime_eq(computed, req->intent_hash, 64) != 1)
        return VIRP_ERR_CHAIN_BROKEN;

    cJSON *ij = intent_parse_json_text(req->intent_json);
    if (!ij) return VIRP_ERR_INVALID_TYPE;
    cJSON_Delete(ij);

    static const struct {
        const char *name; size_t req_off; size_t ie_off; size_t ie_size;
        bool want_array;
    } NORMALIZED[] = {
        { "proposed_actions", offsetof(onode_request_t, proposed_actions),
          offsetof(virp_intent_entry_t, proposed_actions),
          sizeof(((virp_intent_entry_t *)0)->proposed_actions), true },
        { "constraints", offsetof(onode_request_t, constraints),
          offsetof(virp_intent_entry_t, constraints),
          sizeof(((virp_intent_entry_t *)0)->constraints), false },
    };
    for (size_t i = 0; i < sizeof(NORMALIZED) / sizeof(NORMALIZED[0]); i++) {
        const char *src = (const char *)req + NORMALIZED[i].req_off;
        char *dst = (char *)ie + NORMALIZED[i].ie_off;
        if (!src[0]) continue;                 /* not supplied */
        cJSON *v = intent_parse_json_text(src);
        bool shape = v && (NORMALIZED[i].want_array ? cJSON_IsArray(v)
                                                    : cJSON_IsObject(v));
        if (!shape) {
            if (v) cJSON_Delete(v);
            return VIRP_ERR_INVALID_TYPE;
        }
        char *txt = cJSON_PrintUnformatted(v);
        cJSON_Delete(v);
        if (!txt) return VIRP_ERR_BUFFER_TOO_SMALL;
        size_t n = strlen(txt);
        if (n >= NORMALIZED[i].ie_size) {
            cJSON_free(txt);
            return VIRP_ERR_BUFFER_TOO_SMALL;
        }
        memcpy(dst, txt, n + 1);
        cJSON_free(txt);
    }

    snprintf(ie->intent_id, sizeof(ie->intent_id), "%s", req->intent_id);
    snprintf(ie->intent_hash, sizeof(ie->intent_hash), "%s", req->intent_hash);
    snprintf(ie->intent_json, sizeof(ie->intent_json), "%s", req->intent_json);
    snprintf(ie->confidence, sizeof(ie->confidence), "%s", req->confidence);
    ie->expires_at_ns = req->expires_at_ns;
    ie->max_commands = req->max_commands;
    return VIRP_OK;
}

static virp_error_t chain_append_verify_observation(
    onode_state_t *state, const char *artifact_content, const char **why)
{
    /* Per-call, NOT static: this runs on concurrent connection-worker
     * threads, and a shared buffer let one request's bytes be verified
     * against another's decode (external review 2026-08-17). 64KB is
     * fine on the default worker stack. */
    uint8_t raw[VIRP_MAX_MESSAGE_SIZE];
    size_t raw_len = 0;

    virp_error_t err = virp_chain_artifact_bytes(artifact_content, raw,
                                                 sizeof(raw), &raw_len);
    if (err != VIRP_OK) { *why = "body does not decode"; return err; }
    if (raw_len < 1) { *why = "empty body"; return VIRP_ERR_INVALID_LENGTH; }

    switch (raw[0]) {
    case VIRP_VERSION: {          /* v1 */
        virp_header_t hdr;
        err = virp_validate_message(raw, raw_len, &state->okey, &hdr);

        /*
         * ROTATION GRACE WINDOW. The current key is always tried first;
         * only its failure reaches here. An observation minted before a
         * rotation and registered after it is signed under the previous
         * key, and without this it would be refused and lost — no client
         * retries a registration.
         *
         * Bounded three ways: the key must have been explicitly loaded,
         * the deadline must not have passed, and it is verify-only —
         * this is the sole read of prev_okey in the daemon.
         */
        if (err != VIRP_OK && state->prev_okey_loaded) {
            struct timespec now;
            clock_gettime(CLOCK_REALTIME, &now);
            uint64_t now_ns = (uint64_t)now.tv_sec * 1000000000ULL +
                              (uint64_t)now.tv_nsec;
            if (now_ns < state->prev_okey_deadline_ns) {
                virp_error_t perr = virp_validate_message(raw, raw_len,
                                                          &state->prev_okey,
                                                          &hdr);
                if (perr == VIRP_OK) {
                    unsigned accepts =
                        atomic_fetch_add(&state->prev_okey_accepts, 1) + 1;
                    fprintf(stderr, "[O-Node] chain_append: observation "
                            "verified under the PREVIOUS O-Key (rotation "
                            "grace window, %u accepted so far; %llu s of "
                            "window left). This is expected only while "
                            "in-flight observations from before a rotation "
                            "drain.\n",
                            accepts,
                            (unsigned long long)
                              ((state->prev_okey_deadline_ns - now_ns)
                               / 1000000000ULL));
                    err = VIRP_OK;
                }
            }
        }

        if (err != VIRP_OK) { *why = "v1 O-Key signature invalid"; return err; }
        if (hdr.type != VIRP_MSG_OBSERVATION) {
            *why = "v1 message is not an OBSERVATION";
            return VIRP_ERR_INVALID_TYPE;
        }
        virp_observation_t observation;
        const uint8_t *body;
        uint16_t body_len;
        err = virp_parse_observation(raw + VIRP_HEADER_SIZE,
                    raw_len - VIRP_HEADER_SIZE, &observation, &body, &body_len);
        if (err != VIRP_OK) { *why = "invalid observation payload"; return err; }
        if (observation.obs_type != VIRP_OBS_DEVICE_OUTPUT &&
            observation.obs_type != VIRP_OBS_ERROR) {
            *why = "only device output or device error may be registered as observation";
            return VIRP_ERR_INVALID_TYPE;
        }
        return VIRP_OK;
    }
    case VIRP_VERSION_2: {
        virp_obs_header_v2_t vh;
        onode_session_lock(state);
        if (!state->ctx || virp_session_state(state->ctx) != VIRP_SESSION_ACTIVE
            || !state->ctx->session.session_key_valid) {
            *why = "v2 body but no active session key to verify it under";
            pthread_mutex_unlock(&state->session_mutex);
            return VIRP_ERR_SESSION_INVALID;
        }
        /* The message must belong to the session we actually hold. */
        if (raw_len >= VIRP_OBS_V2_HEADER_SIZE &&
            !virp_consttime_eq(raw + 28, state->ctx->session.session_id, 16)) {
            *why = "v2 body belongs to a different session";
            pthread_mutex_unlock(&state->session_mutex);
            return VIRP_ERR_SESSION_INVALID;
        }
        err = virp_verify_observation_v2_signature(
                  state->ctx->session.session_key, raw, raw_len, &vh);
        pthread_mutex_unlock(&state->session_mutex);
        if (err != VIRP_OK) { *why = "v2 session-HMAC invalid"; return err; }
        return VIRP_OK;
    }
    case VIRP_VERSION_3: {
        if (!state->obskey_loaded) {
            *why = "v3 body but no observation-signing key is loaded";
            return VIRP_ERR_KEY_NOT_LOADED;
        }
        err = virp_verify_observation_ed25519(state->obskey.public_key,
                                              raw, raw_len, NULL, NULL, NULL);
        if (err != VIRP_OK) { *why = "v3 Ed25519 signature invalid"; return err; }
        return VIRP_OK;
    }
    default:
        *why = "unknown observation wire version";
        return VIRP_ERR_VERSION_MISMATCH;
    }
}

/*
 * The payload of a CHAIN_VERIFY / CHAIN_VERIFY_SESSION response
 * (security review M11). One builder for both, so the two actions cannot
 * drift apart in what they tell a caller.
 *
 * WHAT WAS MISSING. The response carried `valid`, the range and two
 * counts, and nothing else the verifier had worked out. In particular:
 *
 *   verifier_error / verifier_error_detail
 *       A storage or IO failure during the walk sets valid=false. Without
 *       this flag the socket caller could not tell "the verifier could
 *       not read the store" from "the chain has been tampered with" —
 *       the exact conflation the field was added to the result struct to
 *       end (HAM item 13), surviving at the one place operators read it.
 *   sig_era / valid_signed / sig_checked
 *       `valid` means the chain is INTACT, not that signatures were
 *       checked; an unsigned-era session reads valid:true. valid_signed
 *       is the flag a clean bill of health should be gated on.
 *   hmac_checked / head_authenticated
 *       whether K_chain HMACs were verified and whether the head's
 *       length claim was authenticated.
 *   artifacts_bound / artifacts_unverifiable / executions_closed
 *       the binding and execution grades behind the verdict.
 *
 * All additive; every member that existed keeps its name, type and
 * meaning, and members stay in alphabetical order. error_detail is now
 * present for both actions (it was session-only).
 *
 * Built with cJSON. The session variant used to paste error_detail into
 * a format string on the argument that "no quotes or control bytes
 * reach it" — true of the session id, which is validated at ingress,
 * but the detail strings also quote artifact ids, types and hashes read
 * back from the DATABASE, which is the thing being verified and is not
 * trusted to be well-formed. Sequence numbers are raw integer tokens so
 * a caller-supplied to_sequence above 2^53 is echoed exactly.
 *
 * Returns the length, or -1 (json_buf emptied) if it does not fit.
 */
static int chain_verify_result_json(const virp_chain_verify_result_t *r,
                                    char *json_buf, size_t cap)
{
    cJSON *o = cJSON_CreateObject();
    if (!o) { if (cap) json_buf[0] = '\0'; return -1; }
    bool ok =
        intent_add_int64(o, "artifacts_bound", (long long)r->artifacts_bound) &&
        intent_add_int64(o, "artifacts_unverifiable",
                         (long long)r->artifacts_unverifiable) &&
        intent_add_int64(o, "entries_checked", (long long)r->entries_checked) &&
        cJSON_AddStringToObject(o, "error_detail", r->error_detail) &&
        intent_add_int64(o, "executions_closed",
                         (long long)r->executions_closed) &&
        intent_add_int64(o, "executions_open", (long long)r->executions_open) &&
        intent_add_int64(o, "first_broken", (long long)r->first_broken) &&
        intent_add_int64(o, "from_sequence", (long long)r->from_sequence) &&
        cJSON_AddBoolToObject(o, "head_authenticated", r->head_authenticated) &&
        cJSON_AddBoolToObject(o, "hmac_checked", r->hmac_checked) &&
        cJSON_AddBoolToObject(o, "sig_checked", r->sig_checked) &&
        cJSON_AddStringToObject(o, "sig_era",
                                virp_chain_sig_era_name(r->sig_era)) &&
        intent_add_int64(o, "to_sequence", (long long)r->to_sequence) &&
        cJSON_AddBoolToObject(o, "valid", r->valid) &&
        cJSON_AddBoolToObject(o, "valid_signed", r->valid_signed) &&
        cJSON_AddBoolToObject(o, "verifier_error", r->verifier_error) &&
        cJSON_AddStringToObject(o, "verifier_error_detail",
                                r->verifier_error_detail);
    return intent_print_json(o, ok, json_buf, cap);
}

/*
 * Per-uid action-allowlist decision for a SOCKET request. Returns true if
 * the request MUST be refused (the caller then sends a typed error and
 * closes — zero dispatch). Non-static so the fail-open regression can
 * drive it directly. Two fail-CLOSED refusal reasons:
 *
 *   1. UNKNOWN IDENTITY — client_uid == (uid_t)-1. The daemon has no peer
 *      credential for this socket. This must NEVER fall through to
 *      node-wide policy: the earlier bug re-read SO_PEERCRED in the worker
 *      and, on a failed read, set (uid_t)-1, which is absent from the
 *      per-uid map and so simply SKIPPED it — handing the node-wide
 *      ceiling and the full action switch to an unidentified caller. The
 *      accept path validates a real uid and it is now threaded in, so this
 *      cannot arise in normal flow; if it ever does, unknown identity
 *      means NO action.
 *   2. ACTION NOT ALLOWED — a uid present in socket_uid_action_allow may
 *      request only its listed actions. A uid ABSENT from the map is
 *      unrestricted HERE — which is why onode_start() refuses to run
 *      when an explicitly configured allowlist names a uid the map does
 *      not (Sep 1 review, Task 2): for any principal that can actually
 *      connect, this fall-through is unreachable.
 */
bool onode_uid_request_refused(const onode_state_t *state,
                               uid_t client_uid, onode_action_t action)
{
    if (!state)
        return true;
    if (client_uid == (uid_t)-1)
        return true;                    /* unknown identity — no action */
    for (size_t i = 0; i < state->uid_action_count; i++) {
        if (state->uid_action_uids[i] != client_uid)
            continue;
        for (size_t k = 0; k < state->uid_action_set_counts[i]; k++)
            if (state->uid_action_sets[i][k] == action)
                return false;           /* listed — allowed */
        return true;                    /* in map, action not listed — refuse */
    }
    return false;                       /* uid not in map — unrestricted */
}

/*
 * EXECUTION RECEIPT — the second frame of an execute response that asked
 * for one (`"evidence_receipt": true`). Always produced when asked, so the
 * client's framing never depends on the outcome.
 *
 *   {"recorded":true,  "artifact_type":"gate_execution", "session_id",
 *    "sequence", "artifact_hash", "chain_entry_hash",
 *    "observation":{"bound":true, "artifact_type":"gate_frame",
 *                   "frame_sha256", "frame_len", "session_id",
 *                   "sequence", "artifact_hash", "chain_entry_hash"}}
 *
 * `recorded` says whether this request wrote a gate_execution record
 * (false for a refusal, a pre-dispatch failure, or an approved apply,
 * whose closer is an outcome record). `observation.bound` says whether
 * the FIRST frame's exact bytes are committed by a gate_frame record; a
 * consumer checks frame_sha256 against the bytes it received.
 *
 * WHO CAN VERIFY IT. A v3 request (or a node in the v3 profile) gets a
 * v3 frame: Ed25519, verifiable with the node's PUBLIC key alone, bound
 * to the same session, device and command as the observation, with the
 * payload tagged "VIRP-XR1". Any other request gets a v1 observation of
 * type VIRP_OBS_EXECUTION_RECEIPT authenticated by the O-Key HMAC, which
 * only a holder of that symmetric key can verify. The two are not
 * equivalent and a consumer must not treat an unverified receipt of
 * either kind as authoritative.
 */
static int exec_receipt_json(char *json, size_t cap)
{
    char obs[512];
    int on;
    if (exec_receipt.frame_bound)
        on = snprintf(obs, sizeof(obs),
            "{\"bound\":true,\"artifact_type\":\"gate_frame\","
            "\"frame_sha256\":\"%s\",\"frame_len\":%zu,"
            "\"session_id\":\"%s\",\"sequence\":%lld,"
            "\"artifact_hash\":\"%s\",\"chain_entry_hash\":\"%s\"}",
            exec_receipt.frame_sha256, exec_receipt.frame_len,
            exec_receipt.frame_session_id,
            (long long)exec_receipt.frame_sequence,
            exec_receipt.frame_artifact_hash, exec_receipt.frame_entry_hash);
    else
        on = snprintf(obs, sizeof(obs), "{\"bound\":false}");
    if (on < 0 || (size_t)on >= sizeof(obs)) return -1;

    int n;
    if (exec_receipt.valid)
        n = snprintf(json, cap,
            "{\"recorded\":true,"
            "\"artifact_type\":\"gate_execution\","
            "\"session_id\":\"%s\","
            "\"sequence\":%lld,"
            "\"artifact_hash\":\"%s\","
            "\"chain_entry_hash\":\"%s\","
            "\"observation\":%s}",
            exec_receipt.session_id, (long long)exec_receipt.sequence,
            exec_receipt.artifact_hash, exec_receipt.chain_entry_hash, obs);
    else
        n = snprintf(json, cap, "{\"recorded\":false,\"observation\":%s}", obs);
    if (n < 0 || (size_t)n >= cap) return -1;
    return n;
}

static virp_error_t exec_receipt_build(onode_state_t *state, bool v3,
                                       uint8_t *out, size_t out_cap,
                                       size_t *out_len)
{
    char json[1280];
    int n = exec_receipt_json(json, sizeof(json));
    if (n < 0) return VIRP_ERR_BUFFER_TOO_SMALL;
    *out_len = 0;

    if (!v3)
        return virp_build_observation(out, out_cap, out_len,
                   state->node_id, onode_next_seq(state),
                   VIRP_OBS_EXECUTION_RECEIPT, VIRP_SCOPE_LOCAL,
                   (const uint8_t *)json, (uint16_t)n, &state->okey);

    /* v3: only for a frame that was itself bound, so the receipt has a
     * command and device to carry. Anything else has no v3 form and is
     * an error rather than an unsigned or downgraded receipt. */
    if (!exec_receipt.frame_bound || exec_receipt.dev_idx < 0 ||
        !state->obskey_loaded)
        return VIRP_ERR_EVIDENCE_UNAVAILABLE;
    uint8_t payload[8 + sizeof(json)];
    memcpy(payload, "VIRP-XR1", 8);
    memcpy(payload + 8, json, (size_t)n);
    int idx = exec_receipt.dev_idx;
    virp_error_t e;
    onode_session_lock(state);
    if (!state->ctx || virp_session_require_active(state->ctx) != VIRP_OK ||
        !state->ctx->session.session_key_valid)
        e = VIRP_ERR_SESSION_INVALID;
    else
        e = virp_build_observation_ed25519(state->ctx, &state->obskey,
                state->node_id, state->devices[idx].device_id,
                (uint8_t)VIRP_TIER_GREEN,
                ++state->ctx->session.last_seq, exec_receipt.command,
                onode_typed_profile(state, idx),
                payload, 8 + (size_t)n, out, out_cap, out_len);
    pthread_mutex_unlock(&state->session_mutex);
    return e;
}

/*
 * In-process form of an execute that asks for a receipt: runs the
 * request, binds the returned frame, and builds the receipt. This is
 * exactly what the socket handler does for `"evidence_receipt": true`.
 * The return value is the EXECUTE's; *receipt_len is 0 if no receipt
 * could be built (receipt_err says why).
 */
virp_error_t onode_execute_receipted(onode_state_t *state,
    const char *device_name, const char *command, int obs_version,
    const char *proposal_id, uid_t client_uid,
    uint8_t *out_buf, size_t out_buf_len, size_t *out_len,
    uint8_t *receipt, size_t receipt_cap, size_t *receipt_len,
    virp_error_t *receipt_err)
{
    if (!state || !receipt || !receipt_len || !receipt_err)
        return VIRP_ERR_NULL_PTR;
    exec_receipt_clear();
    exec_receipt.want_binding = true;
    virp_error_t err = onode_execute_obs_ex(state, device_name, command,
        obs_version, proposal_id, client_uid, out_buf, out_buf_len, out_len);
    bool v3 = (obs_version == 3 || state->execute_v3);
    *receipt_err = exec_receipt_build(state, v3, receipt, receipt_cap,
                                      receipt_len);
    if (*receipt_err != VIRP_OK) *receipt_len = 0;
    exec_receipt_clear();
    return err;
}

static void send_execution_receipt(onode_state_t *state, int client_fd,
                                   int obs_version)
{
    uint8_t buf[VIRP_HEADER_SIZE + 4 + 2048];
    size_t len = 0;
    bool v3 = (obs_version == 3 || state->execute_v3);
    virp_error_t e = exec_receipt_build(state, v3, buf, sizeof(buf), &len);
    if (e == VIRP_OK && len > 0)
        send_framed(client_fd, buf, len);
    else
        send_framed_error(client_fd, e != VIRP_OK ? e : VIRP_ERR_CRYPTO);
}

static void handle_client(onode_state_t *state, int client_fd,
                          uid_t client_uid)
{
    char recv_buf[ONODE_MAX_REQUEST_SIZE];
    uint8_t resp_buf[VIRP_MAX_MESSAGE_SIZE];
    size_t resp_len = 0;

    /* ── Client I/O bounds (M14) ──────────────────────────────────────
     * Receive: one absolute deadline for the whole request frame, fixed
     * NOW and enforced by recv_exact() — not a per-recv() timeout, which
     * a slow sender resets with every byte.
     *
     * Send: SO_SNDTIMEO. Nothing bounded the response before: a peer
     * that asked for a large answer (a 16-item batch is up to 1 MiB) and
     * then stopped reading left its worker blocked in send() until the
     * daemon restarted, holding its pool slot and — at shutdown — the
     * drain. send_all() already treats the resulting EAGAIN as fatal
     * for the connection. A failed setsockopt is not ignored: an
     * unbounded send is the defect, so the connection is refused. */
    /* 0 means "not configured" (a state that did not come from
     * onode_init), never "no limit": fall back to the compiled bounds. */
    const uint32_t deadline_ms = state->request_deadline_ms
        ? state->request_deadline_ms : ONODE_RECV_TIMEOUT_SEC * 1000u;
    const uint32_t send_ms = state->send_timeout_ms
        ? state->send_timeout_ms : ONODE_SEND_TIMEOUT_SEC * 1000u;
    const int64_t recv_deadline = onode_monotonic_ms() + (int64_t)deadline_ms;
    {
        struct timeval stv = {
            .tv_sec  = (time_t)(send_ms / 1000),
            .tv_usec = (suseconds_t)((send_ms % 1000) * 1000),
        };
        if (setsockopt(client_fd, SOL_SOCKET, SO_SNDTIMEO, &stv,
                       sizeof(stv)) != 0) {
            perror("[O-Node] setsockopt SO_SNDTIMEO");
            close(client_fd);
            return;
        }
    }

    /* client_uid is the peer uid the ACCEPT loop validated via SO_PEERCRED
     * (peer_uid_allowed) and threaded in through worker_arg. There is
     * deliberately NO second SO_PEERCRED read here: the previous code
     * re-read it and, on a failed read, fell back to (uid_t)-1 — which is
     * absent from socket_uid_action_allow and so SKIPPED the per-uid map,
     * handing the request the node-wide ceiling and the full action switch.
     * That was fail-OPEN relative to per-uid controls, not fail-closed as
     * its comment claimed. With the uid threaded there is no read to fail;
     * and an unknown identity (client_uid == (uid_t)-1) is refused by
     * onode_uid_request_refused() below rather than defaulting to node-wide
     * policy. Carried explicitly into every execute path, including the
     * batch fan-out. */

    /* ── v2 framed receive ───────────────────────────────────────────
     * Read 4-byte big-endian length prefix. If the first byte is
     * non-zero, the client is sending raw JSON (v1) — reject cleanly. */
    uint8_t len_buf[4];
    if (recv_exact(client_fd, len_buf, 4, recv_deadline) < 0) {
        close(client_fd);
        return;
    }

    if (len_buf[0] != 0x00) {
        /* v1 client: first byte is part of JSON (e.g. '{' = 0x7B).
         * Send unframed error so the v1 client can read it. */
        uint32_t err_code = htonl((uint32_t)VIRP_ERR_PROTOCOL_VERSION);
        /* send_all carries MSG_NOSIGNAL: this send fires before the
         * client is trusted — a peer that connects and instantly closes
         * must not SIGPIPE the daemon. Failure needs no handling beyond
         * the close below; the courtesy error just didn't arrive. */
        (void)send_all(client_fd, &err_code, 4);
        close(client_fd);
        return;
    }

    uint32_t frame_len = ((uint32_t)len_buf[0] << 24) |
                         ((uint32_t)len_buf[1] << 16) |
                         ((uint32_t)len_buf[2] <<  8) |
                         ((uint32_t)len_buf[3]);

    if (frame_len < 2) {
        /* Too small — need at least the version byte + 1 payload byte. */
        send_framed_error(client_fd, VIRP_ERR_INVALID_LENGTH);
        close(client_fd);
        return;
    }
    if (frame_len > sizeof(recv_buf) - 1) {
        /*
         * Reject oversize frames with MESSAGE_TOO_LARGE so clients can
         * distinguish "you sent junk" from "your payload won't fit".
         * Bound check happens before we read a single payload byte.
         */
        send_framed_error(client_fd, VIRP_ERR_MESSAGE_TOO_LARGE);
        close(client_fd);
        return;
    }

    /* Read exactly frame_len bytes */
    char frame_buf[ONODE_MAX_REQUEST_SIZE];
    if (recv_exact(client_fd, frame_buf, frame_len, recv_deadline) < 0) {
        close(client_fd);
        return;
    }

    /* Check frame version byte */
    if ((uint8_t)frame_buf[0] != VIRP_FRAME_VERSION) {
        send_framed_error(client_fd, VIRP_ERR_PROTOCOL_VERSION);
        close(client_fd);
        return;
    }

    /* Extract JSON payload (skip version byte) */
    size_t json_len = frame_len - 1;
    memcpy(recv_buf, frame_buf + 1, json_len);
    recv_buf[json_len] = '\0';

    /* Parse request. json_len is passed down so the parser can refuse a
     * payload whose text is shorter than the frame said it was (M1). */
    onode_request_t req;
    if (!parse_request(recv_buf, json_len, &req)) {
        /* Bad request — send error code */
        send_framed_error(client_fd, VIRP_ERR_INVALID_TYPE);
        close(client_fd);
        return;
    }

    virp_error_t err;

    /*
     * Per-uid action allowlist (Item 8) — checked ONCE, here, before the
     * dispatch switch, via onode_uid_request_refused(). It refuses an
     * unknown identity (uid == (uid_t)-1) and a uid whose
     * socket_uid_action_allow set does not list req.action; a uid absent
     * from the map takes the switch exactly as before. The refusal is a
     * typed policy error and the daemon carries on. Zero dispatch: the
     * action switch below never runs for a refused request.
     */
    if (onode_uid_request_refused(state, client_uid, req.action)) {
        fprintf(stderr, "[O-Node] POLICY REFUSAL: uid %ld action '%s' "
                "refused — unknown identity or not in the uid's "
                "socket_uid_action_allow set\n",
                (client_uid == (uid_t)-1) ? -1L : (long)client_uid,
                onode_action_name(req.action));
        send_framed_error(client_fd, VIRP_ERR_ACTION_FORBIDDEN);
        close(client_fd);
        return;
    }

    if (state->policy && (req.action == ONODE_ACTION_SHUTDOWN ||
        req.action == ONODE_ACTION_SIGN_INTENT || req.action == ONODE_ACTION_SIGN_OUTCOME ||
        (req.action == ONODE_ACTION_CHAIN_APPEND &&
         !virp_policy_can_append(state->policy, client_uid, req.artifact_type)) ||
        req.action == ONODE_ACTION_INTENT_STORE ||
        req.action == ONODE_ACTION_INTENT_EXECUTE)) {
        send_framed_error(client_fd, VIRP_ERR_ACTION_FORBIDDEN);
        close(client_fd);
        return;
    }

    switch (req.action) {
    case ONODE_ACTION_EXECUTE:
        /* Store split (2026-09-05): an APPLY names only a proposal_id.
         * The daemon resolves device+command from its own store rather
         * than trusting the client's copy — which is what lets `virp
         * apply` stop reading /var/lib/virp/approvals and stop needing
         * `sudo -u virp`. No new wire verb, deliberately: apply already
         * travels as an `execute` (submit_execute has always set
         * action=execute with proposal_id), so no uid gains a capability
         * and no per-uid action allowlist has to grow — which matters,
         * because ONODE_MAX_UID_ACTIONS is 8 on the deployed home-node
         * binary and its uids already sit at exactly 8. */
        exec_receipt_clear();
        exec_receipt.want_binding = req.evidence_receipt;
        if (req.device[0] == '\0' && req.command[0] == '\0' &&
            req.proposal_id[0] != '\0') {
            err = onode_apply_obs(state, req.proposal_id, req.obs_version,
                                  client_uid,
                                  resp_buf, sizeof(resp_buf), &resp_len);
            if (err == VIRP_OK && resp_len > 0)
                send_framed(client_fd, resp_buf, resp_len);
            else
                send_framed_error(client_fd, err);
            if (req.evidence_receipt)
                send_execution_receipt(state, client_fd, req.obs_version);
            break;
        }
        if (req.device[0] == '\0' || req.command[0] == '\0') {
            send_framed_error(client_fd, VIRP_ERR_NULL_PTR);
            if (req.evidence_receipt)
                send_execution_receipt(state, client_fd, req.obs_version);
            break;
        }
        err = onode_execute_obs_ex(state, req.device, req.command,
                                req.obs_version,
                                req.proposal_id[0] ? req.proposal_id : NULL,
                                client_uid,
                                resp_buf, sizeof(resp_buf), &resp_len);
        if (err == VIRP_OK && resp_len > 0)
            send_framed(client_fd, resp_buf, resp_len);
        else {
            send_framed_error(client_fd, err);
        }
        /* Opt-in second frame; a request that did not ask gets exactly
         * the single frame it always has. */
        if (req.evidence_receipt)
            send_execution_receipt(state, client_fd, req.obs_version);
        break;

    case ONODE_ACTION_HEALTH:
        if (req.device[0] == '\0') {
            send_framed_error(client_fd, VIRP_ERR_NULL_PTR);
            break;
        }
        /*
         * Health check — execute a simple command.
         *
         * This runs a CLIENT-CHOSEN device through the gate, so it is a
         * device read like any other and must be judged under the
         * connecting client's own ceiling. It used to call the plain
         * onode_execute_obs(), which hardcodes (uid_t)-1; that made
         * onode_effective_max_tier() return the node-wide gate_max_tier
         * and skip the per-uid entry entirely. A uid pinned tighter than
         * the node silently got the looser node-wide ceiling on this one
         * path — found live 2026-09-07 on 10.0.10.211, where a GREEN-capped
         * seat saw "(tier=RED max=YELLOW)" come back from its own socket.
         * Pass client_uid explicitly, exactly as the execute paths do.
         */
        int health_idx = find_device(state, req.device);
        const char *health_command = health_idx < 0 ? "show version" :
            onode_health_command(state->devices[health_idx].vendor);
        if (!health_command) {
            send_framed_error(client_fd, VIRP_ERR_INVALID_TYPE);
            break;
        }
        err = onode_execute_obs_ex(state, req.device, health_command,
                                   req.obs_version, NULL, client_uid,
                                   resp_buf, sizeof(resp_buf), &resp_len);
        if (err == VIRP_OK && resp_len > 0)
            send_framed(client_fd, resp_buf, resp_len);
        else {
            send_framed_error(client_fd, err);
        }
        break;

    /* These three used to send NOTHING when the builder failed: the
     * client saw the connection close with no frame and could not tell a
     * refused request from a crashed daemon. Every action answers, and a
     * failure answers with its framed error code. */
    case ONODE_ACTION_HEARTBEAT:
        err = onode_heartbeat(state, resp_buf, sizeof(resp_buf), &resp_len);
        if (err == VIRP_OK && resp_len > 0)
            send_framed(client_fd, resp_buf, resp_len);
        else
            send_framed_error(client_fd,
                              err != VIRP_OK ? err : VIRP_ERR_NULL_PTR);
        break;

    case ONODE_ACTION_LIST:
        err = onode_list_devices(state, resp_buf, sizeof(resp_buf), &resp_len);
        if (err == VIRP_OK && resp_len > 0)
            send_framed(client_fd, resp_buf, resp_len);
        else
            send_framed_error(client_fd,
                              err != VIRP_OK ? err : VIRP_ERR_NULL_PTR);
        break;

    case ONODE_ACTION_LIST_FLEET:
        err = onode_list_fleet(state, resp_buf, sizeof(resp_buf), &resp_len);
        if (err == VIRP_OK && resp_len > 0)
            send_framed(client_fd, resp_buf, resp_len);
        else
            send_framed_error(client_fd,
                              err != VIRP_OK ? err : VIRP_ERR_NULL_PTR);
        break;

    case ONODE_ACTION_SIGN_INTENT:
        if (req.command[0] == '\0') {
            send_framed_error(client_fd, VIRP_ERR_NULL_PTR);
            break;
        }
        /*
         * ENFORCE the 64-hex contract before signing (audit §4.1).
         * Documented since the handler was written, checked only from
         * here on: without it this is a signing oracle over up to 1023
         * caller-chosen bytes.
         */
        if (!onode_is_sha256_hex(req.command)) {
            fprintf(stderr, "[O-Node] sign_intent rejected: command is not "
                            "a 64-char SHA-256 hex digest (len=%zu)\n",
                    strlen(req.command));
            send_framed_error(client_fd, VIRP_ERR_INVALID_LENGTH);
            break;
        }
        /* req.command contains SHA256 hex of intent JSON (64 chars) */
        err = virp_build_observation(resp_buf, sizeof(resp_buf), &resp_len,
                                      state->node_id, onode_next_seq(state),
                                      VIRP_OBS_INTENT_SIGNED, VIRP_SCOPE_LOCAL,
                                      (const uint8_t *)req.command,
                                      (uint16_t)strlen(req.command),
                                      &state->okey);
        if (err == VIRP_OK && resp_len > 0) {
            if (send_framed(client_fd, resp_buf, resp_len) == 0)
                onode_inc_observations(state);
        } else {
            send_framed_error(client_fd, err);
        }
        break;

    case ONODE_ACTION_SIGN_OUTCOME:
        if (req.command[0] == '\0') {
            send_framed_error(client_fd, VIRP_ERR_NULL_PTR);
            break;
        }
        /* Same oracle, same enforcement — see SIGN_INTENT above (§4.1). */
        if (!onode_is_sha256_hex(req.command)) {
            fprintf(stderr, "[O-Node] sign_outcome rejected: command is not "
                            "a 64-char SHA-256 hex digest (len=%zu)\n",
                    strlen(req.command));
            send_framed_error(client_fd, VIRP_ERR_INVALID_LENGTH);
            break;
        }
        /* req.command contains SHA256 hex of outcome JSON (64 chars) */
        err = virp_build_observation(resp_buf, sizeof(resp_buf), &resp_len,
                                      state->node_id, onode_next_seq(state),
                                      VIRP_OBS_OUTCOME_SIGNED, VIRP_SCOPE_LOCAL,
                                      (const uint8_t *)req.command,
                                      (uint16_t)strlen(req.command),
                                      &state->okey);
        if (err == VIRP_OK && resp_len > 0) {
            if (send_framed(client_fd, resp_buf, resp_len) == 0)
                onode_inc_observations(state);
        } else {
            send_framed_error(client_fd, err);
        }
        break;

    case ONODE_ACTION_CHAIN_APPEND:
        if (!state->chain_enabled) {
            send_framed_error(client_fd, VIRP_ERR_CHAIN_DB);
            break;
        }
        /*
         * Item 8 type-narrowing: a uid in the action allowlist map is
         * a restricted federated principal — its chain_append reach is
         * the three federation types and NOTHING else. Even types every
         * other client may submit (observation, evidence_item, …) are
         * refused here; the action allowlist above already admitted the
         * chain_append ACTION, this guard narrows the TYPE. Uids absent
         * from the map are untouched.
         *
         * fed_observation was added 2026-08-16. The original narrowing
         * admitted only fed_request/fed_outcome, which cut the middle
         * append out of the bridge's three-step protocol (request →
         * body → outcome): the daemon refused the signed observation
         * while still accepting the outcome whose observation_sha256
         * named it, so from 2026-08-11 17:44 UTC every federated read
         * recorded a pointer to a body that was never stored. Naming
         * the body fed_observation rather than readmitting the reserved
         * "observation" keeps Item 8's actual point — a restricted
         * principal cannot submit a daemon-minted semantic type — while
         * letting the evidence land. GATE 3 below verifies its
         * signature, so the name is a namespace, not a waiver.
         */
        /*
         * v0.2.1 per-uid chain_append TYPE policy. A uid carrying an
         * explicit socket_uid_chain_append_types list may append only
         * those types. This replaces the v0.2.0 "any mapped uid is
         * federated -> fed_* only" inference: the netclaw bridge (993)
         * now gets its fed_* reach as a policy ROW, and the local service
         * accounts get their real types (observation, evidence_item,
         * no_drift, comparator_verd, ...) instead of a silent refusal.
         * A uid with no policy is unrestricted here — the onode_start
         * boot invariant guarantees every allowlisted uid that may
         * chain_append has one, so at runtime a policy is always present
         * for a mapped appender.
         */
        if (onode_uid_has_capp_policy(state, client_uid) &&
            !onode_uid_capp_type_allowed(state, client_uid,
                                         req.artifact_type)) {
            fprintf(stderr, "[O-Node] POLICY REFUSAL: uid %u chain_append "
                    "artifact_type '%s' — not in this uid's "
                    "socket_uid_chain_append_types policy (session=%s "
                    "id=%s)\n", (unsigned)client_uid, req.artifact_type,
                    req.session_id, req.artifact_id);
            send_framed_error(client_fd, VIRP_ERR_ACTION_FORBIDDEN);
            break;
        }
        if (req.session_id[0] == '\0' || req.artifact_type[0] == '\0' ||
            req.artifact_id[0] == '\0' || req.artifact_hash[0] == '\0') {
            send_framed_error(client_fd, VIRP_ERR_NULL_PTR);
            break;
        }
        /*
         * CHAIN_APPEND is not a signing oracle (adversarial audit
         * 2026-08-06). Everything below this point gets a K_chain HMAC,
         * so a caller holding no key could otherwise induce an
         * authenticated entry a reader cannot tell from a daemon-minted
         * one. Two gates, both fail-closed, both on the EXTERNAL path
         * only — internal callers reach the chain writer directly and
         * mint their own hashes from bodies they built.
         */

        /* GATE 0 — session namespace (M5). The daemon's own sessions are
         * not appendable from the socket, whatever the type. Checked
         * before the type gate so the refusal names the real reason. */
        if (onode_session_id_is_daemon_reserved(state, req.session_id)) {
            fprintf(stderr, "[O-Node] chain_append REJECTED: session '%s' "
                    "is one of the daemon's own (gate / approval / "
                    "node-config records) and may not be appended to by a "
                    "socket client (uid=%u type=%s id=%s)\n",
                    req.session_id, (unsigned)client_uid, req.artifact_type,
                    req.artifact_id);
            send_framed_error(client_fd, VIRP_ERR_ACTION_FORBIDDEN);
            break;
        }

        /* GATE 1 — type namespace. Daemon-minted semantic types are
         * refused outright, and unknown types are refused rather than
         * recorded as if they meant something. */
        if (virp_chain_type_is_daemon_reserved(req.artifact_type)) {
            fprintf(stderr, "[O-Node] chain_append REJECTED: artifact_type "
                    "'%s' is daemon-generated and may not be submitted by a "
                    "socket client (session=%s id=%s)\n",
                    req.artifact_type, req.session_id, req.artifact_id);
            send_framed_error(client_fd, VIRP_ERR_INVALID_TYPE);
            break;
        }
        if (!virp_chain_type_is_external_allowed(req.artifact_type)) {
            fprintf(stderr, "[O-Node] chain_append REJECTED: unknown "
                    "artifact_type '%s' (session=%s id=%s)\n",
                    req.artifact_type, req.session_id, req.artifact_id);
            send_framed_error(client_fd, VIRP_ERR_INVALID_TYPE);
            break;
        }

        /* GATE 2 — body binding. When a body is submitted the daemon
         * recomputes SHA-256 over the exact received bytes and refuses a
         * declared hash that does not match, constant-time.
         *
         * The INDIRECT types are the one exception and are NOT a hole
         * left open for convenience: their artifact_hash commits to a
         * signed observation the chain does not retain (the autopilot
         * comparator and chainwalk register the verdict JSON as the body
         * while committing to the signed message), so sha256(body) can
         * never match by design. They still must supply a non-empty body,
         * and the verifier grades them UNVERIFIABLE rather than passing
         * them silently. With GATE 1 above reserving every semantic type,
         * the exception is exactly two non-semantic type names wide.
         *
         * DEFERRED: making the indirection explicit as a commitment_mode
         * field inside the HMAC'd canonical object would let both modes
         * be verified instead of one being UNVERIFIABLE. That changes the
         * canonical form, so it belongs with the provenance field in a
         * chain-format change window. */
        if (req.artifact_content[0] != '\0') {
            if (virp_chain_type_is_indirect(req.artifact_type)) {
                /* body present is all that can be required here */
            } else {
                char computed[65];
                virp_error_t derr = virp_chain_artifact_digest(
                                        req.artifact_content, computed);
                if (derr != VIRP_OK) {
                    fprintf(stderr, "[O-Node] chain_append REJECTED: "
                            "artifact_content is not decodable (session=%s "
                            "id=%s)\n", req.session_id, req.artifact_id);
                    send_framed_error(client_fd, derr);
                    break;
                }
                if (strlen(req.artifact_hash) != 64 ||
                    virp_consttime_eq(computed, req.artifact_hash, 64) != 1) {
                    fprintf(stderr, "[O-Node] chain_append REJECTED: declared "
                            "artifact_hash does not match sha256 of the "
                            "submitted body (session=%s id=%s type=%s)\n",
                            req.session_id, req.artifact_id,
                            req.artifact_type);
                    send_framed_error(client_fd, VIRP_ERR_CHAIN_BROKEN);
                    break;
                }

                /* GATE 3 — an "observation" must actually be a signed
                 * observation. Runs only once GATE 2 has proved the body
                 * is the one the commitment names, so what gets verified
                 * is exactly what gets recorded.
                 *
                 * fed_observation is held to the identical standard. It
                 * carries the same signed wire message under a name a
                 * restricted principal is allowed to use; if it could
                 * skip this gate, the rename would have converted a
                 * verified type into an unverified one and handed the
                 * bridge a way to store arbitrary bytes as evidence. */
                if (strcmp(req.artifact_type, "observation") == 0 ||
                    strcmp(req.artifact_type, "fed_observation") == 0) {
                    const char *why = "unspecified";
                    virp_error_t verr = chain_append_verify_observation(
                                            state, req.artifact_content, &why);
                    if (verr != VIRP_OK) {
                        fprintf(stderr, "[O-Node] chain_append REJECTED: "
                                "observation body failed signature "
                                "verification — %s (session=%s id=%s err=%s)\n",
                                why, req.session_id, req.artifact_id,
                                virp_error_str(verr));
                        send_framed_error(client_fd, verr);
                        break;
                    }
                }
            }
        } else if (virp_chain_type_is_indirect(req.artifact_type)) {
            fprintf(stderr, "[O-Node] chain_append REJECTED: artifact_type "
                    "'%s' commits indirectly and must carry a body "
                    "(session=%s id=%s)\n",
                    req.artifact_type, req.session_id, req.artifact_id);
            send_framed_error(client_fd, VIRP_ERR_NULL_PTR);
            break;
        }

        /* GATE 4 — a fed_outcome may not cite evidence the chain cannot
         * produce. The outcome's observation_sha256 is the single link
         * from "this command ran and here is what came back" to the
         * signed bytes that prove it; an outcome whose cited body is not
         * in artifacts is an unbacked claim that still reads, to every
         * downstream consumer, exactly like a backed one.
         *
         * This is the fail-closed half of the 2026-08-16 fix. The Item 8
         * narrowing above silently removed the bridge's ability to store
         * that body while leaving its ability to cite it intact, and the
         * mismatch ran for five days because nothing on the write path
         * checked. Refusing here means the same class of breakage stops
         * the outcome instead of recording a dangling pointer.
         *
         * ORDERING CONTRACT: the body must be appended BEFORE the
         * outcome that names it. That is already the bridge's protocol
         * (fed_request → fed_observation → fed_outcome); this gate makes
         * it enforced rather than assumed. A bridge that reversed the
         * two would now be told so on the second append.
         *
         * Scoped to fed_outcome. Other types are unaffected, and an
         * outcome with no body at all is refused too: an outcome that
         * cites nothing is the unbacked claim in its purest form (16
         * such rows exist on the live chain, all inside the window).
         *
         * THE QUESTION IS TYPE-BOUND (Sep 1 review, Task 3): does a
         * chain entry OF AN OBSERVATION TYPE (observation /
         * fed_observation) commit to the cited hash? That single probe
         * — virp_chain_entry_commits_to() — is the whole gate. It used
         * to be the FALLBACK behind a type-blind "is a body with this
         * hash in artifacts" probe, so a fed_request body with hash H
         * satisfied an outcome citing H: request bodies are stored in
         * artifacts too, and the type-restricted check never ran for a
         * hash that was stored. Whether the observation's
         * BYTES were retained is deliberately not asked here: a
         * commitment-only (oversized) observation is backed by its
         * signed entry and its outcome must land (2026-08-18
         * regression, correlations 42b7b9dc / c5373129); a reader
         * grades the un-retained body UNVERIFIABLE, not PASS.
         *
         * TWO CITATIONS, ONE RULE (2026-09-03). An outcome is backed by
         * an observation (`observation_sha256`) or by a fed_error
         * (`error_sha256`), never both and never neither — and the
         * error-backed form may not claim execution. The rule that
         * matters has not moved: an outcome must name a body the chain
         * actually commits to, of the type its claim requires. What
         * changed is that "the exchange ended before an observation
         * existed" is now a claim the bridge can make ON the chain
         * instead of a pair it has to leave open. */
        if (strcmp(req.artifact_type, "fed_outcome") == 0) {
            char cited[65];
            bool claims_executed = false;
            fed_cite_kind_t kind = FED_CITE_NONE;
            if (req.artifact_content[0] != '\0')
                kind = fed_outcome_citation(req.artifact_content, cited,
                                            &claims_executed);
            if (kind == FED_CITE_NONE) {
                fprintf(stderr, "[O-Node] chain_append REJECTED: fed_outcome "
                        "carries no readable citation — an outcome must name "
                        "the body it reports on as exactly ONE root-level "
                        "64-hex string, either observation_sha256 (the "
                        "signed observation) or error_sha256 (the fed_error "
                        "saying why there is none), never both and never "
                        "null; and \"executed\", when present, exactly once "
                        "as a JSON boolean (session=%s id=%s)\n",
                        req.session_id, req.artifact_id);
                send_framed_error(client_fd, VIRP_ERR_ACTION_FORBIDDEN);
                break;
            }

            /* An error-backed outcome may report that something did NOT
             * happen and why. It may not report that something DID.
             *
             * This is the whole reason fed_error is safe to admit. The
             * bridge holds no key and can never produce signed evidence;
             * without this line it could nonetheless write "executed:
             * true" into the chain backed by nothing but its own account
             * of a failure, and a reader joining outcomes to observations
             * would see a completed command with no observation and no
             * way to tell that from a retention gap. Execution is a claim
             * only a signed observation can carry. */
            if (kind == FED_CITE_ERROR && claims_executed) {
                fprintf(stderr, "[O-Node] chain_append REJECTED: fed_outcome "
                        "cites error_sha256 %s but claims executed:true — an "
                        "outcome backed only by a fed_error may not claim a "
                        "command ran; that claim requires a signed "
                        "observation (session=%s id=%s)\n",
                        cited, req.session_id, req.artifact_id);
                send_framed_error(client_fd, VIRP_ERR_ACTION_FORBIDDEN);
                break;
            }

            bool committed = false;
            virp_error_t eerr =
                (kind == FED_CITE_ERROR)
                    ? virp_chain_error_entry_commits_to(&state->chain, cited,
                                                        &committed)
                    : virp_chain_entry_commits_to(&state->chain, cited,
                                                  &committed);
            if (eerr != VIRP_OK) {
                fprintf(stderr, "[O-Node] chain_append REJECTED: could "
                        "not check whether the chain commits to "
                        "fed_outcome's cited %s %s (session=%s "
                        "id=%s err=%s)\n",
                        kind == FED_CITE_ERROR ? "error body" : "observation",
                        cited, req.session_id,
                        req.artifact_id, virp_error_str(eerr));
                send_framed_error(client_fd, eerr);
                break;
            }
            if (!committed) {
                fprintf(stderr, "[O-Node] chain_append REJECTED: "
                        "fed_outcome cites %s, which no %s entry "
                        "commits to — append the %s before the outcome "
                        "that names it; a request or any other type "
                        "carrying that hash does not count "
                        "(session=%s id=%s)\n",
                        cited,
                        kind == FED_CITE_ERROR ? "fed_error" : "observation",
                        kind == FED_CITE_ERROR ? "fed_error"
                                               : "fed_observation",
                        req.session_id, req.artifact_id);
                send_framed_error(client_fd, VIRP_ERR_ACTION_FORBIDDEN);
                break;
            }
        }

        /* GATE 5 — federation retry idempotency — is NOT checked here.
         * It used to be: a virp_chain_artifact_id_conflict() probe ran
         * at this point, but a probe outside the append transaction is
         * check-then-act — two concurrent submissions of the same
         * correlation id with different bytes could both pass it and
         * both store (F4, external review 2026-08-17). The enforcing
         * query now runs inside chain_append_locked's own BEGIN
         * IMMEDIATE, and the append below returns
         * VIRP_ERR_DUPLICATE_MISMATCH — distinct from -18 (the
         * submission disagreeing with itself) and -50 (policy) — for a
         * federation id reused with different bytes. */
        {
            /* Entry and (optional) raw content commit in one transaction.
             * A content-store failure now fails the whole request with a
             * typed error instead of acking an entry whose committed body
             * was silently dropped. Content-less appends remain valid:
             * commitment-only is a caller choice, not a failure mode. */
            /* GATE 6 — one observation, one registration (M6) — is not
             * checked here either, for the same reason: it is enforced
             * inside the append transaction, which is why this is the
             * _external append. The same signed observation may not be
             * registered a second time under another id or in another
             * session; that too comes back as DUPLICATE_MISMATCH. */
            virp_chain_entry_t chain_entry;
            err = virp_chain_append_external(&state->chain,
                                     req.session_id,
                                     req.artifact_type, req.artifact_id,
                                     req.artifact_hash,
                                     req.artifact_content[0] != '\0'
                                         ? req.artifact_content : NULL,
                                     &chain_entry);
            if (err != VIRP_OK) {
                if (err == VIRP_ERR_DUPLICATE_MISMATCH)
                    fprintf(stderr, "[O-Node] chain_append REJECTED: "
                            "duplicate mismatch — either federation "
                            "artifact_id '%s' is already stored with a "
                            "different body hash (a retry must resend "
                            "identical bytes, or mint a new correlation), "
                            "or this observation's hash is already "
                            "registered under another artifact_id or "
                            "session (one observation, one registration) "
                            "(session=%s type=%s)\n",
                            req.artifact_id, req.session_id,
                            req.artifact_type);
                send_framed_error(client_fd, err);
                break;
            }
            /* JSON-encode the chain entry as observation payload */
            char json_buf[2048];
            int jlen = snprintf(json_buf, sizeof(json_buf),
                "{\"chain_entry_hash\":\"%s\","
                "\"previous_entry_hash\":\"%s\","
                "\"sequence\":%lld,"
                "\"session_id\":\"%s\","
                "\"signer_node_id\":%u,"
                "\"signer_org_id\":\"%s\"}",
                chain_entry.chain_entry_hash,
                chain_entry.previous_entry_hash,
                (long long)chain_entry.sequence,
                chain_entry.session_id,
                chain_entry.signer_node_id,
                chain_entry.signer_org_id);
            if (jlen < 0 || (size_t)jlen >= sizeof(json_buf)) {
                send_framed_error(client_fd, VIRP_ERR_BUFFER_TOO_SMALL);
                break;
            }
            err = virp_build_observation(resp_buf, sizeof(resp_buf), &resp_len,
                                          state->node_id, onode_next_seq(state),
                                          VIRP_OBS_CHAIN_ENTRY, VIRP_SCOPE_LOCAL,
                                          (const uint8_t *)json_buf, (uint16_t)jlen,
                                          &state->okey);
            if (err == VIRP_OK && resp_len > 0) {
                if (send_framed(client_fd, resp_buf, resp_len) == 0)
                    onode_inc_observations(state);
            } else {
                send_framed_error(client_fd, err);
            }
        }
        break;

    case ONODE_ACTION_CHAIN_VERIFY:
        if (!state->chain_enabled) {
            send_framed_error(client_fd, VIRP_ERR_CHAIN_DB);
            break;
        }
        if (req.session_id[0] == '\0') {
            send_framed_error(client_fd, VIRP_ERR_NULL_PTR);
            break;
        }
        /* RANGE CAP (M15). The walk holds the chain lock for its whole
         * range, and every execution needs that lock — while holding its
         * device's exec_mutex — to commit a pre-dispatch intent. One
         * request with to_sequence = INT64_MAX used to stall every device
         * for the length of the session. Unsigned arithmetic: both ends
         * are already bounded to [0, INT64_MAX] by the parser, and an
         * inverted range (to < from) is left to the verifier, which
         * reports it as invalid. */
        if (req.to_sequence >= req.from_sequence &&
            (uint64_t)req.to_sequence - (uint64_t)req.from_sequence
                >= (uint64_t)ONODE_CHAIN_VERIFY_MAX_RANGE) {
            fprintf(stderr, "[O-Node] chain_verify REFUSED: range %lld..%lld "
                    "covers more than %d entries (uid=%u session=%s) — page "
                    "the range, or use chain_verify_session\n",
                    (long long)req.from_sequence, (long long)req.to_sequence,
                    ONODE_CHAIN_VERIFY_MAX_RANGE, (unsigned)client_uid,
                    req.session_id);
            send_framed_error(client_fd, VIRP_ERR_MESSAGE_TOO_LARGE);
            break;
        }
        {
            /* PER-UID BUDGET (M15): one verify in flight per uid, and a
             * bounded share of each window spent holding the chain lock. */
            int64_t v0 = onode_monotonic_ms();
            if (!onode_verify_enter(state, client_uid, v0)) {
                fprintf(stderr, "[O-Node] chain_verify RATE LIMITED: uid %u "
                        "has a verify in flight or has used its %d ms of "
                        "verify time for this %d s window\n",
                        (unsigned)client_uid, ONODE_VERIFY_BUDGET_MS,
                        ONODE_VERIFY_WINDOW_SEC);
                send_framed_error(client_fd, VIRP_ERR_RATE_LIMITED);
                break;
            }
            virp_chain_verify_result_t vresult;
            err = virp_chain_verify(&state->chain, req.session_id,
                                     req.from_sequence, req.to_sequence,
                                     &vresult);
            onode_verify_leave(state, client_uid, onode_monotonic_ms() - v0);
            if (err != VIRP_OK) {
                send_framed_error(client_fd, err);
                break;
            }
            /* Everything the verifier concluded, not just `valid` (M11). */
            char json_buf[2048];
            int jlen = chain_verify_result_json(&vresult, json_buf,
                                                sizeof(json_buf));
            if (jlen < 0) {
                send_framed_error(client_fd, VIRP_ERR_BUFFER_TOO_SMALL);
                break;
            }
            err = virp_build_observation(resp_buf, sizeof(resp_buf), &resp_len,
                                          state->node_id, onode_next_seq(state),
                                          VIRP_OBS_CHAIN_VERIFY, VIRP_SCOPE_LOCAL,
                                          (const uint8_t *)json_buf, (uint16_t)jlen,
                                          &state->okey);
            if (err == VIRP_OK && resp_len > 0) {
                if (send_framed(client_fd, resp_buf, resp_len) == 0)
                    onode_inc_observations(state);
            } else {
                send_framed_error(client_fd, err);
            }
        }
        break;

    case ONODE_ACTION_LIST_SESSIONS:
        /* Read-only enumeration of chain sessions (2026-09-15), so a
         * client that may not open chain.db — the operator shell at uid
         * 988 — can discover what to chain_verify. Names, sequence range,
         * entry count and last write time ONLY: no hashes, no bodies, no
         * device output. Signed like every other reply. */
        if (!state->chain_enabled) {
            send_framed_error(client_fd, VIRP_ERR_CHAIN_DB);
            break;
        }
        {
            static _Thread_local char ls_buf[32768];
            size_t ls_len = 0;
            err = virp_chain_list_sessions(&state->chain, (int)req.limit,
                                           ls_buf, sizeof(ls_buf), &ls_len);
            if (err != VIRP_OK) {
                send_framed_error(client_fd, err);
                break;
            }
            err = virp_build_observation(resp_buf, sizeof(resp_buf), &resp_len,
                                          state->node_id, onode_next_seq(state),
                                          VIRP_OBS_RESOURCE_STATE, VIRP_SCOPE_LOCAL,
                                          (const uint8_t *)ls_buf, (uint16_t)ls_len,
                                          &state->okey);
            if (err == VIRP_OK && resp_len > 0) {
                if (send_framed(client_fd, resp_buf, resp_len) == 0)
                    onode_inc_observations(state);
            } else {
                send_framed_error(client_fd, err);
            }
        }
        break;

    case ONODE_ACTION_CHAIN_VERIFY_SESSION:
        /* Whole-session verification against the signed head record.
         * Unlike CHAIN_VERIFY, the caller supplies NO range — the range
         * comes from the authenticated head, so a caller cannot be fooled
         * by deriving max sequence from the same (possibly truncated)
         * database it is auditing. Same response obs type and the same
         * payload members as CHAIN_VERIFY (chain_verify_result_json), so
         * existing consumers parse it unchanged; error_detail matters
         * most here because the failure mode (truncated vs missing head
         * vs forged head) is the point of the check. */
        if (!state->chain_enabled) {
            send_framed_error(client_fd, VIRP_ERR_CHAIN_DB);
            break;
        }
        if (req.session_id[0] == '\0') {
            send_framed_error(client_fd, VIRP_ERR_NULL_PTR);
            break;
        }
        {
            /* No range to cap here — the whole session against its signed
             * head is the point — so this is bounded by the per-uid
             * verify budget alone (M15). */
            int64_t v0 = onode_monotonic_ms();
            if (!onode_verify_enter(state, client_uid, v0)) {
                fprintf(stderr, "[O-Node] chain_verify_session RATE LIMITED: "
                        "uid %u has a verify in flight or has used its %d ms "
                        "of verify time for this %d s window\n",
                        (unsigned)client_uid, ONODE_VERIFY_BUDGET_MS,
                        ONODE_VERIFY_WINDOW_SEC);
                send_framed_error(client_fd, VIRP_ERR_RATE_LIMITED);
                break;
            }
            virp_chain_verify_result_t vresult;
            err = virp_chain_verify_session(&state->chain, req.session_id,
                                            &vresult);
            onode_verify_leave(state, client_uid, onode_monotonic_ms() - v0);
            if (err != VIRP_OK) {
                send_framed_error(client_fd, err);
                break;
            }
            /* Same builder as CHAIN_VERIFY (M11). */
            char json_buf[2048];
            int jlen = chain_verify_result_json(&vresult, json_buf,
                                                sizeof(json_buf));
            if (jlen < 0) {
                send_framed_error(client_fd, VIRP_ERR_BUFFER_TOO_SMALL);
                break;
            }
            err = virp_build_observation(resp_buf, sizeof(resp_buf), &resp_len,
                                          state->node_id, onode_next_seq(state),
                                          VIRP_OBS_CHAIN_VERIFY, VIRP_SCOPE_LOCAL,
                                          (const uint8_t *)json_buf, (uint16_t)jlen,
                                          &state->okey);
            if (err == VIRP_OK && resp_len > 0) {
                if (send_framed(client_fd, resp_buf, resp_len) == 0)
                    onode_inc_observations(state);
            } else {
                send_framed_error(client_fd, err);
            }
        }
        break;

    case ONODE_ACTION_INTENT_STORE:
        if (!state->chain_enabled) {
            send_framed_error(client_fd, VIRP_ERR_CHAIN_DB);
            break;
        }
        if (req.intent_id[0] == '\0' || req.intent_hash[0] == '\0' ||
            req.intent_json[0] == '\0') {
            send_framed_error(client_fd, VIRP_ERR_NULL_PTR);
            break;
        }
        {
            virp_intent_entry_t ie;
            err = intent_from_request(&req, &ie);
            if (err != VIRP_OK) {
                fprintf(stderr, "[O-Node] intent_store REJECTED: intent "
                        "fields failed validation (%s) — id, confidence and "
                        "hash must be well-formed, intent_hash must equal "
                        "sha256(intent_json), and intent_json / "
                        "proposed_actions / constraints must be JSON\n",
                        virp_error_str(err));
                send_framed_error(client_fd, err);
                break;
            }

            /* Sequence for the observation response */
            uint32_t seq = onode_next_seq(state);
            ie.signature_seq = seq;

            /* HMAC + timestamps computed inside virp_chain_intent_store */
            err = virp_chain_intent_store(&state->chain, &ie);
            if (err != VIRP_OK) {
                send_framed_error(client_fd, err);
                break;
            }
            /* Store intent content as artifact. The return was ignored
             * (M4): a failed body store still answered INTENT_STORED, so
             * the client held a signed receipt for an intent whose body
             * the daemon never kept. Now a failure is the answer. The
             * intent ROW is already written — the two stores are separate
             * statements, and making them one transaction needs a chain
             * API that does not exist yet (see REVIEW-NOTES.md) — so the
             * journal says so by name. intent_json is non-empty here:
             * the caller and intent_from_request both required it. */
            {
                virp_error_t aerr = virp_chain_artifact_store(&state->chain,
                    ie.intent_id, "intent",
                    ie.intent_json, ie.intent_hash,
                    req.session_id[0] != '\0' ? req.session_id : "intent");
                if (aerr != VIRP_OK) {
                    fprintf(stderr, "[O-Node] ERROR: intent '%s' was stored "
                            "but its body could not be (%s); refusing to "
                            "acknowledge it — the intent row exists without "
                            "an artifact body\n", ie.intent_id,
                            virp_error_str(aerr));
                    send_framed_error(client_fd, aerr);
                    break;
                }
            }

            char json_buf[512];
            int jlen = intent_format_stored_json(&ie, json_buf,
                                                 sizeof(json_buf));
            if (jlen < 0) {
                send_framed_error(client_fd, VIRP_ERR_BUFFER_TOO_SMALL);
                break;
            }
            err = virp_build_observation(resp_buf, sizeof(resp_buf), &resp_len,
                                          state->node_id, seq,
                                          VIRP_OBS_INTENT_STORED, VIRP_SCOPE_LOCAL,
                                          (const uint8_t *)json_buf, (uint16_t)jlen,
                                          &state->okey);
            if (err == VIRP_OK && resp_len > 0) {
                if (send_framed(client_fd, resp_buf, resp_len) == 0)
                    onode_inc_observations(state);
            } else {
                send_framed_error(client_fd, err);
            }
        }
        break;

    case ONODE_ACTION_INTENT_GET:
        if (!state->chain_enabled) {
            send_framed_error(client_fd, VIRP_ERR_CHAIN_DB);
            break;
        }
        if (req.intent_id[0] == '\0') {
            send_framed_error(client_fd, VIRP_ERR_NULL_PTR);
            break;
        }
        {
            /* The id is a lookup key here, but it is also echoed into the
             * signed response — same rule as at store (M4). */
            if (!onode_canonical_string_ok(req.intent_id)) {
                send_framed_error(client_fd, VIRP_ERR_INVALID_LENGTH);
                break;
            }
            virp_intent_entry_t ie;
            err = virp_chain_intent_get(&state->chain, req.intent_id, &ie);
            if (err != VIRP_OK) {
                send_framed_error(client_fd, err);
                break;
            }

            /* Return full intent data as JSON. -1 covers both "does not
             * fit" and "a stored text is not JSON" (a row written before
             * M4): either way nothing is signed. */
            char json_buf[6144];
            int jlen = intent_format_json(&ie, json_buf, sizeof(json_buf));
            if (jlen < 0) {
                fprintf(stderr, "[O-Node] intent_get REFUSED for '%s': the "
                        "stored intent cannot be rendered as well-formed "
                        "JSON within the response limit\n", req.intent_id);
                send_framed_error(client_fd, VIRP_ERR_BUFFER_TOO_SMALL);
                break;
            }
            err = virp_build_observation(resp_buf, sizeof(resp_buf), &resp_len,
                                          state->node_id, onode_next_seq(state),
                                          VIRP_OBS_INTENT_FETCHED, VIRP_SCOPE_LOCAL,
                                          (const uint8_t *)json_buf, (uint16_t)jlen,
                                          &state->okey);
            if (err == VIRP_OK && resp_len > 0) {
                if (send_framed(client_fd, resp_buf, resp_len) == 0)
                    onode_inc_observations(state);
            } else {
                send_framed_error(client_fd, err);
            }
        }
        break;

    case ONODE_ACTION_INTENT_EXECUTE:
        if (!state->chain_enabled) {
            send_framed_error(client_fd, VIRP_ERR_CHAIN_DB);
            break;
        }
        if (req.intent_id[0] == '\0') {
            send_framed_error(client_fd, VIRP_ERR_NULL_PTR);
            break;
        }
        {
            virp_intent_entry_t ie;
            err = virp_chain_intent_execute(&state->chain, req.intent_id, &ie);
            if (err != VIRP_OK) {
                send_framed_error(client_fd, err);
                break;
            }

            char json_buf[512];
            int jlen = intent_format_executed_json(&ie, json_buf,
                                                   sizeof(json_buf));
            if (jlen < 0) {
                send_framed_error(client_fd, VIRP_ERR_BUFFER_TOO_SMALL);
                break;
            }
            err = virp_build_observation(resp_buf, sizeof(resp_buf), &resp_len,
                                          state->node_id, onode_next_seq(state),
                                          VIRP_OBS_INTENT_EXECUTED, VIRP_SCOPE_LOCAL,
                                          (const uint8_t *)json_buf, (uint16_t)jlen,
                                          &state->okey);
            if (err == VIRP_OK && resp_len > 0) {
                if (send_framed(client_fd, resp_buf, resp_len) == 0)
                    onode_inc_observations(state);
            } else {
                send_framed_error(client_fd, err);
            }
        }
        break;

    case ONODE_ACTION_BATCH_EXECUTE: {
        /* Parse batch commands from JSON array */
        batch_thread_arg_t args[ONODE_MAX_BATCH];
        memset(args, 0, sizeof(args));

        int cmd_count = parse_batch_commands(recv_buf, json_len, args,
                                             ONODE_MAX_BATCH);
        if (cmd_count <= 0) {
            send_framed_error(client_fd, VIRP_ERR_NULL_PTR);
            break;
        }

        /*
         * Multiple batch items may target the same device. The per-device
         * exec_mutex in onode_execute serializes access to the shared
         * connection, so this is safe. Commands to different devices run
         * in parallel; commands to the same device run sequentially.
         */

        /* Allocate per-thread response buffers */
        bool alloc_ok = true;
        for (int i = 0; i < cmd_count; i++) {
            args[i].state = state;
            /* Top-level obs_version applies to every batch item — a
             * batch that asked for session binding must never be
             * silently served master-key v1 observations. */
            args[i].obs_version = req.obs_version;
            /* Same connecting uid for every item in this batch — one
             * connection, one peer — so per-uid ceilings apply to batch
             * items exactly as they do to a single execute. */
            args[i].client_uid = client_uid;
            args[i].resp_buf = malloc(VIRP_MAX_MESSAGE_SIZE);
            if (!args[i].resp_buf) { alloc_ok = false; break; }
        }
        if (!alloc_ok) {
            for (int i = 0; i < cmd_count; i++)
                free(args[i].resp_buf);
            send_framed_error(client_fd, VIRP_ERR_NULL_PTR);
            break;
        }

        /* Launch one thread per item.
         *
         * pthread_create's return was ignored (M17). When it failed —
         * thread or memory limits, which is to say under exactly the
         * load a 16-item batch creates — three things went wrong at
         * once: the loop below joined a pthread_t that was never
         * written (undefined behaviour, in practice a crash or a join
         * on a stale id); the item's `err` was still the zero from the
         * memset, i.e. VIRP_OK; and with no response bytes the encoder
         * emitted it as a 4-byte code of 0. The caller was told an item
         * succeeded that never ran.
         *
         * Now: each item records whether its thread exists, only those
         * are joined, and an item with no thread carries a real error.
         * RATE_LIMITED is the honest one — nothing was dispatched for
         * it, the daemon was out of a bounded resource, retry later —
         * and the items that did start are unaffected. */
        pthread_t threads[ONODE_MAX_BATCH];
        bool started[ONODE_MAX_BATCH];
        /* Explicit stack size — see ONODE_THREAD_STACK_BYTES. Each item
         * runs the whole execute path on its own thread. If the attribute
         * cannot be set the default is used, as before. */
        pthread_attr_t battr;
        bool battr_ok = pthread_attr_init(&battr) == 0;
        if (battr_ok)
            (void)pthread_attr_setstacksize(&battr, ONODE_THREAD_STACK_BYTES);
        for (int i = 0; i < cmd_count; i++) {
            int rc = ONODE_PTHREAD_CREATE(&threads[i],
                                          battr_ok ? &battr : NULL,
                                          batch_execute_thread, &args[i]);
            started[i] = (rc == 0);
            if (!started[i]) {
                args[i].err = VIRP_ERR_RATE_LIMITED;
                args[i].resp_len = 0;
                fprintf(stderr, "[O-Node] batch item %d (%s): could not "
                        "start a worker thread (%s) — NOT dispatched, "
                        "reported to the caller as an error\n",
                        i, args[i].device, strerror(rc));
            }
        }

        if (battr_ok)
            pthread_attr_destroy(&battr);

        /* Wait for the threads that exist. */
        for (int i = 0; i < cmd_count; i++)
            if (started[i])
                pthread_join(threads[i], NULL);

        /* Accumulate batch response into a buffer, then send as one frame.
         * Format: 4-byte count, then per-result (4-byte len + data). */
        {
            size_t batch_cap = 4; /* count */
            for (int i = 0; i < cmd_count; i++)
                batch_cap += 4 + (args[i].err == VIRP_OK ? args[i].resp_len : 4);
            uint8_t *batch_buf = malloc(batch_cap);
            if (!batch_buf) {
                send_framed_error(client_fd, VIRP_ERR_NULL_PTR);
                for (int i = 0; i < cmd_count; i++)
                    free(args[i].resp_buf);
                break;
            }
            size_t off = 0;
            uint32_t net_count = htonl((uint32_t)cmd_count);
            memcpy(batch_buf + off, &net_count, 4); off += 4;
            for (int i = 0; i < cmd_count; i++) {
                if (args[i].err == VIRP_OK && args[i].resp_len > 0) {
                    uint32_t net_len = htonl((uint32_t)args[i].resp_len);
                    memcpy(batch_buf + off, &net_len, 4); off += 4;
                    memcpy(batch_buf + off, args[i].resp_buf, args[i].resp_len);
                    off += args[i].resp_len;
                } else {
                    /* A 4-byte item is an ERROR code, so it must never be
                     * 0: "VIRP_OK and no bytes" is not a result any
                     * caller can act on, and reads as success (M17). */
                    if (args[i].err == VIRP_OK)
                        args[i].err = VIRP_ERR_NULL_PTR;
                    uint32_t net_len = htonl(4);
                    memcpy(batch_buf + off, &net_len, 4); off += 4;
                    uint32_t err_code = htonl((uint32_t)args[i].err);
                    memcpy(batch_buf + off, &err_code, 4); off += 4;
                }
            }
            send_framed(client_fd, batch_buf, off);
            free(batch_buf);
        }

        /* Cleanup */
        for (int i = 0; i < cmd_count; i++)
            free(args[i].resp_buf);

        break;
    }

    case ONODE_ACTION_VALIDATE_TURN: {
        /*
         * Response validator (CT 211 side).
         *
         * Request JSON shape:
         *   {
         *     "action": "validate_turn",
         *     "session_id": "...",          // fallback if manifest unparseable
         *     "prose": "...",
         *     "manifest": { ...sidecar... }
         *   }
         *
         * The manifest is a nested JSON object, not a string. We
         * re-parse recv_buf here because it doesn't fit the flat
         * onode_request_t schema — same approach as batch_execute.
         *
         * Response is a signed VIRP OBSERVATION with VIRP_OBS_VALIDATION_DECISION
         * and a JSON payload describing the decision. The O-Key signature on
         * the observation is the trust boundary: CT 210 cannot forge a PASS.
         */
        if (!state->chain_enabled) {
            send_framed_error(client_fd, VIRP_ERR_CHAIN_DB);
            break;
        }

        /* Same structural gate as the first parse of this frame, so the
         * two cannot read different requests out of one buffer. */
        cJSON *root = onode_parse_root_object(recv_buf, json_len,
                                              "validate_turn");
        if (!root) {
            send_framed_error(client_fd, VIRP_ERR_INVALID_TYPE);
            break;
        }

        cJSON *mani  = cJSON_GetObjectItemCaseSensitive(root, "manifest");
        cJSON *prose = cJSON_GetObjectItemCaseSensitive(root, "prose");

        /* CITE, NOT WRITE (M5 x issue #34).
         *
         * The manifest's session_id — and the request's, as its fallback
         * — may NAME one of the daemon's own sessions: that is where the
         * executions a turn cites are recorded, and #34 requires every
         * name the daemon emits to be accepted. What M5 forbids is the
         * validator's `validation` entry LANDING there. The validator
         * records a decision under validator_decision_session(): for a
         * well-formed native name that is "validation:<subject>", never
         * the session named.
         *
         * So the check is on where the decision WOULD BE WRITTEN. A name
         * that is reserved but would be written to as-is — a plain token
         * ending in this node's "@<epoch>", or a native prefix with a
         * subject the table does not accept — is still refused. The
         * manifest's field is read the way validator_parse_manifest reads
         * it: a root-level string member. */
        {
            const cJSON *msid = cJSON_IsObject(mani)
                ? cJSON_GetObjectItemCaseSensitive(mani, "session_id") : NULL;
            const char *named[2] = {
                req.session_id,
                (cJSON_IsString(msid) && msid->valuestring)
                    ? msid->valuestring : NULL };
            const char *bad = NULL;
            for (int i = 0; i < 2 && !bad; i++) {
                if (!named[i] ||
                    !onode_session_id_is_daemon_reserved(state, named[i]))
                    continue;
                char target[VALIDATOR_SESSION_ID_MAX];
                virp_native_session_parts_t tp;
                if (validator_decision_session(named[i], target,
                                               sizeof(target)) != 0 ||
                    !virp_chain_native_session_parse(target, &tp) ||
                    tp.kind != VIRP_NATIVE_SESSION_VALIDATION)
                    bad = named[i];
            }
            if (bad) {
                fprintf(stderr, "[O-Node] validate_turn REJECTED: the "
                        "session it would record under ('%s') is one of "
                        "the daemon's own (uid=%u)\n", bad,
                        (unsigned)client_uid);
                cJSON_Delete(root);
                send_framed_error(client_fd, VIRP_ERR_ACTION_FORBIDDEN);
                break;
            }
        }

        char *mani_json = NULL;
        size_t mani_len = 0;
        if (cJSON_IsObject(mani)) {
            mani_json = cJSON_PrintUnformatted(mani);
            if (mani_json) mani_len = strlen(mani_json);
        }

        const char *prose_str = cJSON_IsString(prose) ? prose->valuestring : "";
        size_t prose_len = strlen(prose_str);

        const char *fallback_sid = (req.session_id[0] != '\0')
                                   ? req.session_id : "unknown";

        validator_result_t vr;
        virp_error_t verr = validator_run_turn(&state->chain,
                                                mani_json, mani_len,
                                                prose_str, prose_len,
                                                fallback_sid, &vr);
        if (mani_json) cJSON_free(mani_json);
        cJSON_Delete(root);

        if (verr != VIRP_OK) {
            send_framed_error(client_fd, verr);
            break;
        }

        /*
         * Build JSON payload: up to VALIDATOR_MAX_ASSERTIONS per-assertion
         * objects plus the envelope.
         *
         * Sized from the cap rather than a fixed 8KB. When
         * VALIDATOR_MAX_ASSERTIONS rose from 32 to 1024, the old 8KB
         * buffer stopped fitting a full-size manifest (~45 bytes per
         * assertion, so ~46KB): the guarded loop below would have failed
         * a maximal turn with BUFFER_TOO_SMALL — safely, but it would
         * have failed — which is exactly the full-topology case the
         * raised cap exists to allow.
         */
        /* The bound is defined beside the other capacity limits in
         * virp_validator.h. It must fit ONE v1 observation payload, whose
         * length field is 16 bits: checked here at compile time so that
         * raising VALIDATOR_MAX_ASSERTIONS cannot silently produce a
         * response whose length wraps. */
        _Static_assert(VALIDATOR_RESPONSE_BOUND <= VIRP_OBS_V1_MAX_DATA,
                       "validate_turn response must fit one observation");
        _Static_assert(VIRP_HEADER_SIZE + 4 + VALIDATOR_RESPONSE_BOUND
                       <= VIRP_MAX_MESSAGE_SIZE,
                       "validate_turn response must fit the reply buffer");
        char json_buf[VALIDATOR_RESPONSE_BOUND];
        int joff = snprintf(json_buf, sizeof(json_buf),
            "{\"verdict_version\":%d,"
            "\"verdict\":\"%s\","
            "\"guarantee\":\"evidence_binding_only\","
            "\"prose_verified\":false,"
            "\"claims_checked\":%zu,"
            "\"claims_bound\":%zu,"
            "\"decision\":\"%s\","
            "\"turn_violation\":%d,"
            "\"chain_sequence\":%lld,"
            "\"chain_entry_hash\":\"%s\","
            "\"artifact_hash\":\"%s\","
            "\"assertions\":[",
            VALIDATOR_VERDICT_VERSION,
            validator_verdict_str(vr.verdict),
            vr.per_assertion_count,
            vr.claims_bound,
            validator_decision_str(vr.decision),
            (int)vr.turn_violation,
            (long long)vr.chain_sequence,
            vr.chain_entry_hash,
            vr.artifact_hash);

        for (size_t i = 0; i < vr.per_assertion_count; i++) {
            int jw = snprintf(json_buf + joff, sizeof(json_buf) - (size_t)joff,
                "%s{\"decision\":\"%s\",\"violation\":%d}",
                (i == 0) ? "" : ",",
                validator_decision_str(vr.per_assertion[i].decision),
                (int)vr.per_assertion[i].violation);
            if (jw < 0 || (size_t)jw >= sizeof(json_buf) - (size_t)joff) {
                send_framed_error(client_fd, VIRP_ERR_BUFFER_TOO_SMALL);
                goto validate_turn_done;
            }
            joff += jw;
        }
        {
            int tw = snprintf(json_buf + joff, sizeof(json_buf) - (size_t)joff,
                              "]}");
            if (tw < 0 || (size_t)tw >= sizeof(json_buf) - (size_t)joff) {
                send_framed_error(client_fd, VIRP_ERR_BUFFER_TOO_SMALL);
                goto validate_turn_done;
            }
            joff += tw;
        }

        if (joff < 0 || (size_t)joff > VIRP_OBS_V1_MAX_DATA) {
            send_framed_error(client_fd, VIRP_ERR_MESSAGE_TOO_LARGE);
            goto validate_turn_done;
        }
        err = virp_build_observation(resp_buf, sizeof(resp_buf), &resp_len,
                                      state->node_id, onode_next_seq(state),
                                      VIRP_OBS_VALIDATION_DECISION, VIRP_SCOPE_LOCAL,
                                      (const uint8_t *)json_buf, (uint16_t)joff,
                                      &state->okey);
        if (err == VIRP_OK && resp_len > 0) {
            if (send_framed(client_fd, resp_buf, resp_len) == 0)
                onode_inc_observations(state);
        } else {
            send_framed_error(client_fd, err);
        }

    validate_turn_done:
        break;
    }

    case ONODE_ACTION_APPROVAL_CHALLENGE:
        if (req.proposal_id[0] == '\0') {
            send_framed_error(client_fd, VIRP_ERR_NULL_PTR);
            break;
        }
        err = onode_approval_challenge(state, req.proposal_id,
                                       resp_buf, sizeof(resp_buf), &resp_len);
        if (err == VIRP_OK && resp_len > 0) {
            if (send_framed(client_fd, resp_buf, resp_len) == 0)
                onode_inc_observations(state);
        } else {
            send_framed_error(client_fd, err);
        }
        break;

    case ONODE_ACTION_APPROVAL_SUBMIT:
        if (req.proposal_id[0] == '\0' || req.signature[0] == '\0' ||
            req.key_id[0] == '\0') {
            send_framed_error(client_fd, VIRP_ERR_NULL_PTR);
            break;
        }
        err = onode_approval_submit(state, req.proposal_id, req.key_id,
                                    req.signature,
                                    resp_buf, sizeof(resp_buf), &resp_len);
        if (err == VIRP_OK && resp_len > 0) {
            if (send_framed(client_fd, resp_buf, resp_len) == 0)
                onode_inc_observations(state);
        } else {
            send_framed_error(client_fd, err);
        }
        break;

    case ONODE_ACTION_SESSION_HELLO: {
        if (req.client_id[0] == '\0') {
            send_framed_error(client_fd, VIRP_ERR_NULL_PTR);
            break;
        }
        /* No protocol context means no session machinery at all (a main()
         * that never assigned state->ctx). Say so rather than hand the
         * handshake a NULL. */
        if (!state->ctx) {
            send_framed_error(client_fd, VIRP_ERR_SESSION_INVALID);
            break;
        }

        /* Build SESSION_HELLO from request fields */
        virp_session_hello_t hello;
        memset(&hello, 0, sizeof(hello));
        hello.msg_type = VIRP_MSG_SESSION_HELLO;
        snprintf(hello.client_id, sizeof(hello.client_id), "%s", req.client_id);

        /* Parse versions: comma-separated string e.g. "2,1". A list that
         * does not parse cleanly refuses the handshake (M2) — it is what
         * the negotiation is negotiated FROM. */
        if (req.versions[0]) {
            int nv = parse_u8_csv(req.versions, hello.versions,
                                  VIRP_MAX_VERSIONS);
            if (nv < 0) {
                send_framed_error(client_fd, VIRP_ERR_INVALID_LENGTH);
                break;
            }
            hello.version_count = (uint8_t)nv;
        } else {
            hello.versions[0] = 2;
            hello.versions[1] = 1;
            hello.version_count = 2;
        }

        /* Parse algorithms: comma-separated string, same strictness. */
        if (req.algorithms[0]) {
            int na = parse_u8_csv(req.algorithms, hello.algorithms,
                                  VIRP_MAX_ALGORITHMS);
            if (na < 0) {
                send_framed_error(client_fd, VIRP_ERR_INVALID_LENGTH);
                break;
            }
            hello.algorithm_count = (uint8_t)na;
        } else {
            hello.algorithms[0] = VIRP_ALG_HMAC_SHA256;
            hello.algorithm_count = 1;
        }

        hello.supported_channels = (uint32_t)req.supported_channels;

        /* Parse client_nonce from hex (8 bytes = 16 hex chars). When the
         * client supplies one it must be EXACTLY that: a short, odd or
         * non-hex value used to leave hello.client_nonce part-decoded or
         * all zero and the handshake went ahead anyway (M2). Absent is
         * still accepted — the client chose to contribute no nonce, and
         * the server's own is what keeps the session id fresh. */
        if (req.client_nonce[0] &&
            !hex_decode_exact(req.client_nonce, hello.client_nonce, 8)) {
            send_framed_error(client_fd, VIRP_ERR_INVALID_LENGTH);
            break;
        }

        {
            struct timespec ts;
            clock_gettime(CLOCK_REALTIME, &ts);
            hello.timestamp_ns =
                (uint64_t)ts.tv_sec * 1000000000ULL + ts.tv_nsec;
        }

        /* Process handshake — serialized: only one handshake may drive
         * the shared ctx at a time. */
        virp_session_hello_ack_t ack;
        onode_session_lock(state);
        err = virp_handle_hello(state->ctx, &hello, &ack);
        pthread_mutex_unlock(&state->session_mutex);
        if (err != VIRP_OK) {
            send_framed_error(client_fd, err);
            break;
        }

        /* Return HELLO_ACK as JSON */
        char sid_hex[33], cn_hex[17], sn_hex[17];
        hex_encode(sid_hex, sizeof(sid_hex), ack.session_id, 16);
        hex_encode(cn_hex, sizeof(cn_hex), ack.client_nonce, 8);
        hex_encode(sn_hex, sizeof(sn_hex), ack.server_nonce, 8);

        char json_resp[1024];
        int jlen = snprintf(json_resp, sizeof(json_resp),
            "{\"msg_type\":%u,"
            "\"server_id\":\"%s\","
            "\"selected_version\":%u,"
            "\"selected_algorithm\":%u,"
            "\"accepted_channels\":%u,"
            "\"session_id\":\"%s\","
            "\"client_nonce\":\"%s\","
            "\"server_nonce\":\"%s\"}",
            ack.msg_type, ack.server_id,
            ack.selected_version, ack.selected_algorithm,
            ack.accepted_channels,
            sid_hex, cn_hex, sn_hex);

        /* snprintf returns the WOULD-BE length. Unchecked, a response
         * that did not fit would have been "sent" with that length —
         * reading past json_resp. server_id is the only variable-width
         * member and is bounded well inside the buffer today; the check
         * is what keeps a wider field from turning into an over-read. */
        if (jlen < 0 || (size_t)jlen >= sizeof(json_resp)) {
            send_framed_error(client_fd, VIRP_ERR_BUFFER_TOO_SMALL);
            break;
        }
        send_framed(client_fd, json_resp, (size_t)jlen);
        break;
    }

    case ONODE_ACTION_SESSION_BIND: {
        /* state->ctx is dereferenced a few lines down (server_id) before
         * any handshake function gets the chance to refuse a NULL: a
         * daemon without a protocol context would have crashed here on
         * the first bind. */
        if (!state->ctx) {
            send_framed_error(client_fd, VIRP_ERR_SESSION_INVALID);
            break;
        }
        /* Build SESSION_BIND from request fields */
        virp_session_bind_t bind_msg;
        memset(&bind_msg, 0, sizeof(bind_msg));
        bind_msg.msg_type = VIRP_MSG_SESSION_BIND;

        snprintf(bind_msg.client_id, sizeof(bind_msg.client_id),
                 "%s", req.client_id);

        /* The BIND transcript must carry the identities the derived key
         * claims to bind. server_id used to be left zero-filled here, so
         * the transcript bound a blank server identity (crypto review
         * 2026-08-31, finding 7). Set once at session_init, read-only
         * afterwards, so reading it outside session_mutex is fine. */
        snprintf(bind_msg.server_id, sizeof(bind_msg.server_id),
                 "%s", state->ctx->session.server_id);

        /* session_id (16 bytes = 32 hex, reusing req.session_id) and both
         * nonces (8 bytes = 16 hex each) are what BIND confirms, so all
         * three are REQUIRED here and must decode to their exact lengths
         * (M2). They used to be decoded only "if present" with the result
         * ignored: a missing, short or malformed value left zero or
         * part-decoded bytes for virp_handle_session_bind to compare,
         * which refused it — but only because zeros happened not to
         * match. Refuse it for what it is. */
        if (!hex_decode_exact(req.session_id, bind_msg.session_id, 16) ||
            !hex_decode_exact(req.client_nonce, bind_msg.client_nonce, 8) ||
            !hex_decode_exact(req.server_nonce, bind_msg.server_nonce, 8)) {
            send_framed_error(client_fd, VIRP_ERR_INVALID_LENGTH);
            break;
        }

        {
            struct timespec ts;
            clock_gettime(CLOCK_REALTIME, &ts);
            bind_msg.timestamp_ns =
                (uint64_t)ts.tv_sec * 1000000000ULL + ts.tv_nsec;
        }

        /* BIND + derive_key must happen atomically against ctx so a
         * concurrent HELLO on another worker can't observe a half-
         * bound session. */
        onode_session_lock(state);
        err = virp_handle_session_bind(state->ctx, &bind_msg);
        if (err == VIRP_OK) {
            err = virp_session_derive_key(state->ctx, state->okey.key.key);
        }
        if (err == VIRP_OK) {
            /* The session now belongs to the uid that bound it (M19).
             * Recorded under the same lock as the bind, against this
             * session's generation. */
            state->session_owner_set = true;
            state->session_owner_uid = client_uid;
            state->session_owner_generation =
                state->ctx->session.generation;
        }
        pthread_mutex_unlock(&state->session_mutex);
        if (err != VIRP_OK) {
            fprintf(stderr, "[O-Node] session bind/derive failed: %d\n",
                    (int)err);
            send_framed_error(client_fd, err);
            break;
        }

        const char *ok_resp = "{\"status\":\"bound\",\"active\":true}";
        send_framed(client_fd, ok_resp, strlen(ok_resp));
        break;
    }

    case ONODE_ACTION_SESSION_CLOSE: {
        /* Only the uid that bound the session may close it (M19). A
         * session that is not active — never bound, idled out, already
         * closed — has no owner to protect, and closing it is the
         * harmless reset it always was. */
        onode_session_lock(state);
        bool live = state->ctx &&
                    virp_session_state(state->ctx) == VIRP_SESSION_ACTIVE;
        bool mine = onode_session_usable_by(state, client_uid);
        if (!live || mine) {
            if (state->ctx) virp_handle_session_close(state->ctx);
            state->session_owner_set = false;
        }
        pthread_mutex_unlock(&state->session_mutex);
        if (live && !mine) {
            fprintf(stderr, "[O-Node] session_close REFUSED: uid %ld did "
                    "not bind the active session\n",
                    (client_uid == (uid_t)-1) ? -1L : (long)client_uid);
            send_framed_error(client_fd, VIRP_ERR_ACTION_FORBIDDEN);
            break;
        }
        fprintf(stderr, "[O-Node] Session closed by client\n");
        {
            const char *close_resp = "{\"status\":\"closed\"}";
            send_framed(client_fd, close_resp, strlen(close_resp));
        }
        break;
    }

    case ONODE_ACTION_SHUTDOWN:
        fprintf(stderr, "[O-Node] Shutdown requested by uid %ld\n",
                (client_uid == (uid_t)-1) ? -1L : (long)client_uid);
        /* Acknowledge FIRST, then ask (M18). The caller used to get a
         * bare EOF, indistinguishable from the daemon dying or the
         * request being dropped. And the order matters: once shutdown
         * is requested the drain shuts down every worker's client
         * socket, this one included, so an acknowledgement sent
         * afterwards may never leave. The send is bounded by
         * SO_SNDTIMEO, so a caller that does not read cannot delay the
         * shutdown it asked for. onode_shutdown() wakes the accept loop
         * through the same eventfd a signal uses. */
        {
            const char *ack = "{\"status\":\"shutting_down\"}";
            (void)send_framed(client_fd, ack, strlen(ack));
        }
        onode_shutdown(state);
        break;
    }

    close(client_fd);
}

/* =========================================================================
 * Auto-Reconnect Watchdog
 *
 * Background thread that periodically checks all device connections.
 * If a connection is NULL (dropped or never established) and the device
 * is enabled, it attempts to reconnect with exponential backoff:
 *   5s → 10s → 30s → 60s (max)
 *
 * If an existing connection fails health_check(), it drops and reconnects.
 * This means sessions recover without a full service restart.
 * ========================================================================= */

static int next_backoff(int current)
{
    if (current <= 5)  return 10;
    if (current <= 10) return 30;
    return ONODE_RECONNECT_BACKOFF_MAX;
}

/*
 * Attempt to connect a single device. Called by the watchdog for both
 * initial startup connections and reconnections after drops.
 * Caller must NOT hold conn_mutex.
 */
static void watchdog_try_connect(onode_state_t *state, int dev_idx,
                                 const virp_driver_t *drv, bool is_initial)
{
    const virp_device_t *dev = &state->devices[dev_idx];
    onode_reconnect_t *ri = &state->reconnect[dev_idx];

    if (is_initial) {
        fprintf(stderr, "[Watchdog] Connecting: %s (%s)\n",
                dev->hostname, dev->host);
    } else {
        fprintf(stderr, "[Watchdog] Reconnecting: %s (attempt %d, backoff was %ds)\n",
                dev->hostname, ri->consecutive_fails + 1, ri->backoff_sec);
    }

    /* connect() may block — runs outside the lock */
    virp_conn_t *new_conn = drv->connect(dev);

    pthread_mutex_lock(&state->conn_mutex);
    ri->reconnecting = false;

    /* Another thread may have connected while we were blocked */
    if (state->connections[dev_idx]) {
        pthread_mutex_unlock(&state->conn_mutex);
        if (new_conn)
            drv->disconnect(new_conn);
        return;
    }

    if (new_conn) {
        state->connections[dev_idx] = new_conn;
        ri->backoff_sec = 0;
        ri->consecutive_fails = 0;
        ri->last_success = time(NULL);
        pthread_mutex_unlock(&state->conn_mutex);

        pthread_mutex_lock(&state->state_mutex);
        if (!is_initial)
            state->reconnects++;
        pthread_mutex_unlock(&state->state_mutex);

        fprintf(stderr, "[Watchdog] Connected: %s\n", dev->hostname);
    } else {
        ri->consecutive_fails++;
        ri->last_attempt = time(NULL);
        ri->backoff_sec = (ri->backoff_sec == 0)
            ? ONODE_RECONNECT_BACKOFF_INIT
            : next_backoff(ri->backoff_sec);
        pthread_mutex_unlock(&state->conn_mutex);

        fprintf(stderr, "[Watchdog] Failed: %s — retrying in %ds\n",
                dev->hostname, ri->backoff_sec);
    }
}

/* Defined below (near connection_worker); used by both non-main threads. */
static void block_shutdown_signals(void);

static void *watchdog_thread_fn(void *arg)
{
    onode_state_t *state = (onode_state_t *)arg;

    /* Shutdown signals go to the main thread only (prompt clean exit). */
    block_shutdown_signals();

    /* Count enabled devices for logging */
    int enabled = 0;
    for (int i = 0; i < state->device_count; i++)
        if (state->devices[i].enabled) enabled++;

    fprintf(stderr, "[Watchdog] Started — connecting %d enabled devices\n", enabled);

    /* ---- Initial connect pass: reach every enabled device ---- */
    for (int i = 0; i < state->device_count; i++) {
        if (!state->watchdog_running) goto done;
        if (!state->devices[i].enabled) continue;

        const virp_driver_t *drv = virp_driver_lookup(state->devices[i].vendor);
        if (!drv) {
            fprintf(stderr, "[Watchdog] No driver for: %s (vendor=%d) — skipping\n",
                    state->devices[i].hostname, state->devices[i].vendor);
            continue;
        }

        pthread_mutex_lock(&state->conn_mutex);
        bool already = (state->connections[i] != NULL);
        if (!already) {
            state->reconnect[i].reconnecting = true;
            state->reconnect[i].last_attempt = time(NULL);
        }
        pthread_mutex_unlock(&state->conn_mutex);

        if (already) continue;

        watchdog_try_connect(state, i, drv, true);
    }

    /* Log initial pass summary. connections[] is conn_mutex's — worker
     * threads connect and drop while this thread counts. */
    {
        int up = 0;
        pthread_mutex_lock(&state->conn_mutex);
        for (int i = 0; i < state->device_count; i++)
            if (state->devices[i].enabled && state->connections[i]) up++;
        pthread_mutex_unlock(&state->conn_mutex);
        fprintf(stderr, "[Watchdog] Initial pass complete: connected=%d/%d\n", up, enabled);
    }

    /* ---- Steady-state loop: health checks + reconnects ---- */
    while (state->watchdog_running) {
        /* Interruptible without locks/condition operations in the signal handler. */
        for (int tick = 0; tick < ONODE_WATCHDOG_INTERVAL_SEC * 10 &&
                           state->watchdog_running; tick++) {
            struct timespec pause = { .tv_sec = 0, .tv_nsec = 100000000 };
            nanosleep(&pause, NULL);
        }
        if (!state->watchdog_running) break;

        time_t now = time(NULL);

        for (int i = 0; i < state->device_count; i++) {
            if (!state->watchdog_running) goto done;
            if (!state->devices[i].enabled)
                continue;

            const virp_driver_t *drv = virp_driver_lookup(state->devices[i].vendor);
            if (!drv) continue;  /* logged in initial pass */

            pthread_mutex_lock(&state->conn_mutex);

            onode_reconnect_t *ri = &state->reconnect[i];
            virp_conn_t *conn = state->connections[i];

            /* Skip if another thread is already reconnecting this device */
            if (ri->reconnecting) {
                pthread_mutex_unlock(&state->conn_mutex);
                continue;
            }

            /* Case 1: Connection exists — probe with health_check.
             *
             * LOCK ORDER: exec_mutex[i] → conn_mutex, never the reverse.
             * The probe drives the same SSH channel as drv->execute, so
             * it must run under exec_mutex[i] — conn_mutex protects only
             * the slot pointer, not the channel. An unserialized probe
             * interleaves with an in-flight command: its bytes land in
             * that command's SIGNED observation, and concurrent channel
             * operations on one libssh2 session are a data race.
             * Acquiring exec_mutex while holding conn_mutex is the
             * forbidden direction (it would invert against the execute
             * path, which takes exec_mutex[i] and then conn_mutex inside
             * get_connection/drop_connection), so release conn_mutex
             * first and re-validate the slot after the gap.
             */
            if (conn && drv->health_check) {
                pthread_mutex_unlock(&state->conn_mutex);

                /* Serialize against any in-flight onode_execute. */
                pthread_mutex_lock(&state->exec_mutex[i]);

                /* The connection may have been dropped (and freed) by an
                 * execute-path drop_connection while we waited. */
                pthread_mutex_lock(&state->conn_mutex);
                conn = state->connections[i];
                bool probe_skip = !state->watchdog_running ||
                                  (conn == NULL) || ri->reconnecting;
                pthread_mutex_unlock(&state->conn_mutex);
                if (probe_skip) {
                    pthread_mutex_unlock(&state->exec_mutex[i]);
                    continue;
                }

                virp_error_t hc = drv->health_check(conn);
                if (hc != VIRP_OK) {
                    fprintf(stderr, "[Watchdog] Health check failed: %s — dropping\n",
                            state->devices[i].hostname);
                    /* Null the slot and arm reconnect under conn_mutex
                     * (nesting conn under exec is the allowed direction),
                     * then tear down while still holding exec_mutex[i] so
                     * no execute can race the free. */
                    pthread_mutex_lock(&state->conn_mutex);
                    virp_conn_t *stale = state->connections[i];
                    state->connections[i] = NULL;
                    ri->last_read_success = 0;
                    ri->read_generation++;
                    ri->reconnecting = true;
                    ri->last_attempt = now;
                    if (ri->backoff_sec == 0)
                        ri->backoff_sec = ONODE_RECONNECT_BACKOFF_INIT;
                    pthread_mutex_unlock(&state->conn_mutex);

                    if (stale)
                        drv->disconnect(stale);
                    pthread_mutex_unlock(&state->exec_mutex[i]);

                    pthread_mutex_lock(&state->conn_mutex);
                    ri->reconnecting = false;
                    pthread_mutex_unlock(&state->conn_mutex);
                } else {
                    pthread_mutex_unlock(&state->exec_mutex[i]);
                }
                continue;
            }

            /* Case 2: No connection — attempt reconnect if backoff has elapsed */
            if (!conn) {
                if (ri->backoff_sec > 0 && (now - ri->last_attempt) < ri->backoff_sec) {
                    pthread_mutex_unlock(&state->conn_mutex);
                    continue;  /* Not time yet */
                }

                ri->reconnecting = true;
                ri->last_attempt = now;
                pthread_mutex_unlock(&state->conn_mutex);

                watchdog_try_connect(state, i, drv, false);
                continue;
            }

            pthread_mutex_unlock(&state->conn_mutex);
        }
    }

done:
    fprintf(stderr, "[Watchdog] Stopped\n");
    return NULL;
}

/*
 * Start the watchdog thread against an initialized state. Split out of
 * onode_start() so tests can exercise watchdog behavior (health-check
 * probes, reconnects) without binding a socket or entering the accept
 * loop. onode_destroy() stops and joins the thread.
 */
virp_error_t onode_watchdog_start(onode_state_t *state)
{
    if (!state)
        return VIRP_ERR_NULL_PTR;
    state->watchdog_running = true;
    if (ONODE_PTHREAD_CREATE(&state->watchdog_thread, NULL,
                             watchdog_thread_fn, state) != 0) {
        state->watchdog_running = false;
        return VIRP_ERR_KEY_NOT_LOADED;
    }
    return VIRP_OK;
}

/* =========================================================================
 * Connection Worker Pool
 *
 * Each accepted fd is dispatched to its own detached pthread running
 * connection_worker(). A counting semaphore (state->worker_sem) caps
 * live workers at ONODE_MAX_WORKERS; the accept loop reserves a slot
 * with sem_trywait() before spawning and the worker releases it on
 * completion. This keeps the accept loop lock-free and non-blocking
 * even when individual connections spend seconds in SSH I/O.
 * ========================================================================= */

typedef struct {
    onode_state_t *state;
    int            client_fd;
    uid_t          client_uid;  /* peer uid validated at accept, threaded to
                                   handle_client so it never re-reads (and
                                   never has a second SO_PEERCRED read to
                                   fail open on) */
    int            slot;        /* index into state->worker_fds, -1 if none */
} worker_arg_t;

/*
 * Block SIGINT/SIGTERM in the calling (non-main) thread so those signals
 * are always delivered to the MAIN thread, whose select() loop then wakes
 * immediately (EINTR) and begins a clean drain. Without this, a SIGTERM
 * landing on a worker or the watchdog leaves the main select() blocked
 * until its 30s heartbeat timeout — the intermittent "SIGKILLed on restart"
 * behavior, which under concurrent load can exceed the stop timeout and
 * lose in-flight audit (chain) writes.
 */
static void block_shutdown_signals(void)
{
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, SIGINT);
    sigaddset(&set, SIGTERM);
    pthread_sigmask(SIG_BLOCK, &set, NULL);
}

static void *connection_worker(void *raw_arg)
{
    block_shutdown_signals();

    worker_arg_t *arg = (worker_arg_t *)raw_arg;
    onode_state_t *state = arg->state;
    int fd = arg->client_fd;
    int slot = arg->slot;
    uid_t client_uid = arg->client_uid;
    free(arg);

    /* handle_client() closes the fd on every return path. */
    handle_client(state, fd, client_uid);

    /* Return this uid's share of the pool (M14) — the accept loop
     * claimed it with onode_worker_admit() before spawning us. */
    onode_worker_release(state, client_uid);

    /* Clear the drain-registration slot (closing our dup of the client
     * fd), release the worker slot, and update the live counter. The
     * broadcast is the shutdown barrier: onode_start()'s drain waits on
     * workers_cv for the count to reach zero before onode_destroy()
     * may tear down state this thread was using. */
    pthread_mutex_lock(&state->state_mutex);
    if (slot >= 0 && state->worker_fds[slot] >= 0) {
        close(state->worker_fds[slot]);
        state->worker_fds[slot] = -1;
    }
    if (state->workers_live > 0)
        state->workers_live--;
    if (state->workers_live == 0)
        pthread_cond_broadcast(&state->workers_cv);
    pthread_mutex_unlock(&state->state_mutex);
    sem_post(&state->worker_sem);

    return NULL;
}

/*
 * Per-uid worker accounting (M14) — see the header. Both run under
 * state_mutex; neither blocks.
 */
bool onode_worker_admit(onode_state_t *state, uid_t uid)
{
    if (!state) return false;
    bool admitted = false;
    pthread_mutex_lock(&state->state_mutex);
    int free_slot = -1, mine = -1;
    for (int i = 0; i < ONODE_MAX_WORKERS; i++) {
        if (state->worker_uid_live[i].live == 0) {
            if (free_slot < 0) free_slot = i;
        } else if (state->worker_uid_live[i].uid == uid) {
            mine = i;
            break;
        }
    }
    if (mine >= 0) {
        if (state->worker_uid_live[mine].live < ONODE_MAX_WORKERS_PER_UID) {
            state->worker_uid_live[mine].live++;
            admitted = true;
        }
    } else if (free_slot >= 0) {
        state->worker_uid_live[free_slot].uid = uid;
        state->worker_uid_live[free_slot].live = 1;
        admitted = true;
    }
    /* No slot of its own and none free cannot happen while the pool
     * semaphore holds (one slot per live worker at most); if it ever
     * did, refusing is the safe answer. */
    if (!admitted)
        state->workers_rejected_uid_cap++;
    pthread_mutex_unlock(&state->state_mutex);
    return admitted;
}

void onode_worker_release(onode_state_t *state, uid_t uid)
{
    if (!state) return;
    pthread_mutex_lock(&state->state_mutex);
    for (int i = 0; i < ONODE_MAX_WORKERS; i++) {
        if (state->worker_uid_live[i].live > 0 &&
            state->worker_uid_live[i].uid == uid) {
            state->worker_uid_live[i].live--;
            break;
        }
    }
    pthread_mutex_unlock(&state->state_mutex);
}

/*
 * Per-uid verify limiter (M15) — see the header. Under state_mutex;
 * never blocks. A uid with no slot and no free slot is refused: the
 * table is as large as the worker pool, so that cannot happen while the
 * pool semaphore holds, and refusing is the safe answer if it ever did.
 */
bool onode_verify_enter(onode_state_t *state, uid_t uid, int64_t now_ms)
{
    if (!state) return false;
    const int64_t window = (int64_t)ONODE_VERIFY_WINDOW_SEC * 1000;
    bool ok = false;
    pthread_mutex_lock(&state->state_mutex);
    int mine = -1, spare = -1;
    for (int i = 0; i < ONODE_MAX_WORKERS; i++) {
        if (state->verify_uid[i].in_use && state->verify_uid[i].uid == uid) {
            mine = i;
            break;
        }
        /* A slot whose window has lapsed with nothing in flight is
         * reusable: its owner is back to a full budget either way. */
        if (spare < 0 && (!state->verify_uid[i].in_use ||
                          (!state->verify_uid[i].in_flight &&
                           now_ms - state->verify_uid[i].window_start_ms
                               >= window)))
            spare = i;
    }
    if (mine < 0 && spare >= 0) {
        mine = spare;
        state->verify_uid[mine].uid = uid;
        state->verify_uid[mine].in_use = true;
        state->verify_uid[mine].in_flight = false;
        state->verify_uid[mine].window_start_ms = now_ms;
        state->verify_uid[mine].used_ms = 0;
    }
    if (mine >= 0) {
        if (now_ms - state->verify_uid[mine].window_start_ms >= window) {
            state->verify_uid[mine].window_start_ms = now_ms;
            state->verify_uid[mine].used_ms = 0;
        }
        if (!state->verify_uid[mine].in_flight &&
            state->verify_uid[mine].used_ms < ONODE_VERIFY_BUDGET_MS) {
            state->verify_uid[mine].in_flight = true;
            ok = true;
        }
    }
    pthread_mutex_unlock(&state->state_mutex);
    return ok;
}

void onode_verify_leave(onode_state_t *state, uid_t uid, int64_t elapsed_ms)
{
    if (!state) return;
    if (elapsed_ms < 0) elapsed_ms = 0;
    pthread_mutex_lock(&state->state_mutex);
    for (int i = 0; i < ONODE_MAX_WORKERS; i++) {
        if (state->verify_uid[i].in_use && state->verify_uid[i].uid == uid) {
            state->verify_uid[i].in_flight = false;
            /* At least 1 ms per request, so a flood of trivial verifies
             * still runs the budget down. */
            state->verify_uid[i].used_ms += elapsed_ms > 0 ? elapsed_ms : 1;
            break;
        }
    }
    pthread_mutex_unlock(&state->state_mutex);
}

/* =========================================================================
 * Lifecycle
 * ========================================================================= */

virp_error_t onode_init(onode_state_t *state,
                        uint32_t node_id,
                        const char *okey_path,
                        const char *socket_path)
{
    if (!state)
        return VIRP_ERR_NULL_PTR;

    memset(state, 0, sizeof(*state));
    atomic_init(&state->watchdog_running, false);
    state->node_id = node_id;
    state->seq_num = 0;
    state->listen_fd = -1;
    state->lock_fd = -1;
    atomic_init(&state->running, false);
    atomic_init(&state->shutdown_requested, false);

    /* Shutdown wake (M18). Non-blocking so the write in onode_shutdown()
     * can never stall a signal handler, and so the accept loop can drain
     * it; close-on-exec so it is not inherited by anything the daemon
     * might ever exec. If it cannot be created the daemon still works —
     * shutdown then waits for the loop's next timeout, as it always
     * used to — and says so. */
    state->wake_fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    state->wake_ready = state->wake_fd >= 0;
    if (!state->wake_ready)
        perror("[O-Node] eventfd (shutdown wake unavailable; shutdown "
               "will wait for the next heartbeat tick)");

    /* Tier-enforcement gate default posture: ENFORCE — hard-reject
     * over-tier and UNCLASSIFIED commands. This is the intended v1
     * default: an absent or garbled config must fail CLOSED, not fall
     * back to observe-only. Drivers with no classifier (linux, wazuh,
     * proxmox) yield UNCLASSIFIED for everything and are therefore
     * blocked under this default; deployments that need them must opt
     * them into shadow explicitly via gate_modes in devices.json.
     * Config (gate_default_mode / gate_modes / gate_max_tier) may
     * override via the PROD loader (load_gate_config in
     * virp_onode_prod.c) before onode_start(); the dev loader in
     * virp_onode_main.c parses no gate keys, so the dev binary always
     * runs the compiled-in ENFORCE default. */
    state->gate_default_mode = GATE_MODE_ENFORCE;
    state->gate_overrides_count = 0;
    state->gate_max_tier = VIRP_TIER_YELLOW;
    /* Evidence-required execution (Sep 1 review, Task 5): TRUE by
     * default for the same reason ENFORCE is — an absent or garbled
     * config must fail CLOSED. A daemon that cannot make a pre-execution
     * record durable refuses to dispatch; only an explicit
     * "evidence_required": false in the config opts a node back into
     * record-after-the-fact, and every dispatch then logs a WARNING. The
     * prod loader (load_gate_config) is the only place that clears it;
     * the dev loader parses no gate keys. */
    state->evidence_required = true;
    state->evidence_degraded = false;
#ifdef VIRP_FAULT_INJECT
    state->evidence_fail_closer_once = false;
    state->evidence_fail_binding_once = false;
    state->evidence_ttl_now_override_ns = 0;
#endif
    state->uptime_start = (uint32_t)time(NULL);
    state->watchdog_running = false;
    pthread_mutex_init(&state->state_mutex, NULL);
    pthread_mutex_init(&state->conn_mutex, NULL);
    pthread_mutex_init(&state->session_mutex, NULL);
    pthread_mutex_init(&state->proposal_mutex, NULL);
    for (int i = 0; i < ONODE_MAX_DEVICES; i++)
        pthread_mutex_init(&state->exec_mutex[i], NULL);

    /* Worker pool semaphore. Initialized to ONODE_MAX_WORKERS; each
     * accepted connection takes one unit and the worker thread
     * returns it on completion. */
    if (sem_init(&state->worker_sem, 0, ONODE_MAX_WORKERS) == 0) {
        state->worker_sem_inited = true;
    } else {
        perror("[O-Node] sem_init");
        state->worker_sem_inited = false;
    }
    state->workers_live = 0;
    state->workers_rejected = 0;
    state->drain_failed = false;
    state->request_deadline_ms = ONODE_RECV_TIMEOUT_SEC * 1000u;
    state->send_timeout_ms = ONODE_SEND_TIMEOUT_SEC * 1000u;
    for (int i = 0; i < ONODE_MAX_WORKERS; i++)
        state->worker_fds[i] = -1;
    /* Monotonic clock for the drain barrier's timedwait — a wall-clock
     * jump during shutdown must not stretch or collapse the timeout. */
    {
        pthread_condattr_t cvattr;
        pthread_condattr_init(&cvattr);
        pthread_condattr_setclock(&cvattr, CLOCK_MONOTONIC);
        pthread_cond_init(&state->workers_cv, &cvattr);
        pthread_condattr_destroy(&cvattr);
    }

    /* Socket path */
    if (socket_path)
        snprintf(state->socket_path, sizeof(state->socket_path), "%s", socket_path);
    else
        snprintf(state->socket_path, sizeof(state->socket_path), "%s", ONODE_SOCKET_PATH);

    /* Load or generate O-Key */
    virp_error_t err;
    if (okey_path) {
        err = virp_key_load_file(&state->okey, VIRP_KEY_TYPE_OKEY, okey_path);
        if (err != VIRP_OK) {
            fprintf(stderr, "[O-Node] Failed to load O-Key from %s: %s\n",
                    okey_path, virp_error_str(err));
            return err;
        }
        fprintf(stderr, "[O-Node] Loaded O-Key from %s\n", okey_path);
    } else {
        err = virp_key_generate(&state->okey, VIRP_KEY_TYPE_OKEY);
        if (err != VIRP_OK)
            return err;
        fprintf(stderr, "[O-Node] Generated new O-Key\n");
    }

    fprintf(stderr, "[O-Node] Fingerprint: ");
    for (int i = 0; i < VIRP_HMAC_SIZE; i++)
        fprintf(stderr, "%02x", state->okey.fingerprint[i]);
    fprintf(stderr, "\n");

    return VIRP_OK;
}

/*
 * Can every chain session id the daemon derives from this hostname be
 * stored? (security review M7)
 *
 * The daemon files its own records under ids built from the hostname:
 *
 *     gate-enforce:<host>      intents, executions, rejections
 *     gate-separator:<host>    ingress separator refusals
 *     approval:<host>          proposals, approvals, outcomes
 *
 * and, with a native audit epoch configured, chain_append_locked appends
 * "@<epoch>" to the gate-enforce / approval forms. The id is stored in
 * virp_chain_entry_t.session_id — char[64], so 63 bytes. Confirmed in
 * src/virp_chain.c: an id that does not fit is not refused there. The
 * epoch form returns INVALID_LENGTH, but the plain form is copied with
 * snprintf into entry->session_id and TRUNCATED, while the "last entry of
 * this session" lookup still uses the full string. So the first record
 * lands under a clipped id — one another long hostname can share — and
 * every later append finds no predecessor, tries sequence 0 again and
 * fails the UNIQUE(session_id, sequence) constraint. Under
 * evidence_required that means the device can never execute anything.
 *
 * So the hostname is refused instead, where the operator can see why.
 * The longest derived id is the larger of "gate-separator:<host>" (never
 * epoch-suffixed) and "gate-enforce:<host>@<epoch>". The epoch is set
 * after the device config is loaded, so onode_add_device() checks with
 * whatever is configured at that moment and onode_start() checks every
 * device again once it is final.
 */
static bool onode_hostname_sessions_fit(const onode_state_t *state,
                                        const char *hostname,
                                        size_t *longest_out)
{
    const size_t cap = sizeof(((virp_chain_entry_t *)0)->session_id) - 1;
    size_t h = strlen(hostname);
    size_t e = strlen(state->chain.native_epoch);
    size_t separator = strlen("gate-separator:") + h;
    size_t enforce   = strlen("gate-enforce:") + h + (e ? 1 + e : 0);
    size_t longest   = separator > enforce ? separator : enforce;
    if (longest_out) *longest_out = longest;
    return longest <= cap;
}

virp_error_t onode_add_device(onode_state_t *state,
                              const virp_device_t *device)
{
    if (!state || !device)
        return VIRP_ERR_NULL_PTR;

    if (state->device_count >= ONODE_MAX_DEVICES)
        return VIRP_ERR_MESSAGE_TOO_LARGE;

    /* The hostname becomes part of chain session ids and is written into
     * chain record bodies and signed observations (M7). It must pass the
     * chain's own canonical-string rule — a name the chain would refuse
     * would make every gate record for the device fail to append — and
     * the ids derived from it must fit the session-id field. */
    if (!onode_canonical_string_ok(device->hostname)) {
        fprintf(stderr, "[O-Node] refusing device: hostname contains a "
                "quote, backslash, control byte or ill-formed UTF-8, which "
                "the chain's canonical form cannot carry\n");
        return VIRP_ERR_INVALID_LENGTH;
    }
    {
        size_t longest = 0;
        if (!onode_hostname_sessions_fit(state, device->hostname, &longest)) {
            fprintf(stderr, "[O-Node] refusing device '%s': its longest "
                    "chain session id would be %zu bytes and the chain "
                    "stores at most %zu — shorten the hostname%s\n",
                    device->hostname, longest,
                    sizeof(((virp_chain_entry_t *)0)->session_id) - 1,
                    state->chain.native_epoch[0]
                        ? " (or the -E epoch)" : "");
            return VIRP_ERR_INVALID_LENGTH;
        }
    }

    /* Reserved: the chain session for separator refusals naming a device
     * this node does not serve (M3). A real device by this name would
     * have its refusals mixed with every unknown caller's. */
    if (strcmp(device->hostname, ONODE_SEPARATOR_UNKNOWN_DEVICE) == 0) {
        fprintf(stderr, "[O-Node] FATAL: device hostname '%s' is reserved "
                "for the daemon's own chain records\n", device->hostname);
        return VIRP_ERR_DUPLICATE_DEVICE;
    }

    memcpy(&state->devices[state->device_count], device, sizeof(*device));

    /* Single choke point for device identity: any device that arrives
     * without an explicit device_id gets the deterministic
     * SHA-256(hostname) derivation, so v2 observations never carry a
     * zero device_id regardless of which loader added the device. */
    if (state->devices[state->device_count].device_id == 0)
        state->devices[state->device_count].device_id =
            virp_device_id_from_hostname(device->hostname);

    /* node_id must be a unique, explicit, NON-ZERO identity. It is what
     * virp_approval_verify_consume actually binds an approval to: apply
     * grants when the request's device_node_id matches the SIGNED node_id
     * in the approval record; the hostname in that record is NOT signed.
     * node_id 0 ("absent", from a missing/empty/unparseable config value)
     * was previously exempt from the uniqueness check below — so two
     * node_id-0 devices could coexist, and an attacker able to edit the
     * approval store could rewrite the unsigned hostname A->B (both
     * node_id 0) and have A's approval execute on B, the signature still
     * valid because it covers node_id 0 either way. Reject node_id 0 at
     * load, fail closed, so the signed node_id is always a real unique
     * device identity. (No current device uses node_id 0 — every device
     * is assigned hex-of-IP — so this only forbids a future misconfig.) */
    if (state->devices[state->device_count].node_id == 0) {
        fprintf(stderr, "[O-Node] FATAL: device '%s' has node_id 0 "
                "(reserved 'absent' value from a missing/empty/unparseable "
                "config field). Every device must carry a unique NON-ZERO "
                "node_id — the approval binding depends on it.\n",
                device->hostname);
        return VIRP_ERR_DUPLICATE_DEVICE;
    }

    /* Identity uniqueness, same choke point (checked AFTER derivation so
     * an explicit device_id colliding with another device's derived one
     * is caught too). hostname routes requests, node_id routes wire
     * messages and binds approvals, device_id binds v2 observations —
     * a duplicate in any of them makes one device's evidence readable
     * as another's. Fail closed, naming both devices. */
    {
        const virp_device_t *nd = &state->devices[state->device_count];
        for (int i = 0; i < state->device_count; i++) {
            const virp_device_t *ed = &state->devices[i];
            const char *field = NULL;
            if (strcmp(ed->hostname, nd->hostname) == 0)
                field = "hostname";
            else if (ed->node_id == nd->node_id)
                field = "node_id";   /* node_id 0 already rejected above,
                                        so this is plain uniqueness */
            else if (ed->device_id == nd->device_id)
                field = "device_id";
            if (field) {
                fprintf(stderr, "[O-Node] FATAL: duplicate %s — device "
                        "'%s' (node_id=0x%08x device_id=0x%016llx) "
                        "collides with already-loaded '%s' (node_id=0x%08x "
                        "device_id=0x%016llx)\n", field,
                        nd->hostname, nd->node_id,
                        (unsigned long long)nd->device_id,
                        ed->hostname, ed->node_id,
                        (unsigned long long)ed->device_id);
                return VIRP_ERR_DUPLICATE_DEVICE;
            }
        }
    }

    state->connections[state->device_count] = NULL;
    state->device_count++;

    fprintf(stderr, "[O-Node] Added device: %s (%s) node_id=0x%08x\n",
            device->hostname, device->host, device->node_id);

    return VIRP_OK;
}

void onode_note_rejected(onode_state_t *state, const char *hostname,
                         const char *host, virp_vendor_t vendor,
                         const char *reason)
{
    if (!state) return;
    int i = state->rejected_count;
    if (i < ONODE_MAX_DEVICES) {
        snprintf(state->rejected[i].hostname, sizeof(state->rejected[i].hostname),
                 "%s", hostname ? hostname : "");
        snprintf(state->rejected[i].host, sizeof(state->rejected[i].host),
                 "%s", host ? host : "");
        state->rejected[i].vendor = vendor;
        snprintf(state->rejected[i].reason, sizeof(state->rejected[i].reason),
                 "%s", reason ? reason : "");
    }
    state->rejected_count = i + 1;
}

virp_error_t onode_set_previous_okey(onode_state_t *state,
                                     const char *path,
                                     uint32_t window_seconds)
{
    if (!state || !path)
        return VIRP_ERR_NULL_PTR;

    /* An unbounded window is not a grace period, it is a second live
     * key that never expires. Refuse rather than quietly pick a value. */
    if (window_seconds == 0) {
        fprintf(stderr, "[O-Node] previous O-Key refused: a grace window "
                        "of 0 seconds is meaningless; give a bounded "
                        "window or do not load a previous key\n");
        return VIRP_ERR_INVALID_LENGTH;
    }

    /* Same custody gate as the live key: no symlinks, no group/world
     * bits, right owner, exact size. A previous key is still a key. */
    virp_error_t err = virp_key_load_file(&state->prev_okey,
                                          VIRP_KEY_TYPE_OKEY, path);
    if (err != VIRP_OK) {
        fprintf(stderr, "[O-Node] Failed to load previous O-Key from %s: "
                "%s\n", path, virp_error_str(err));
        return err;
    }

    /* Refusing an identical key is not pedantry: it means the operator
     * pointed both flags at the same file and believes they have a
     * rotation window they do not have. */
    if (virp_consttime_eq(state->prev_okey.fingerprint,
                          state->okey.fingerprint, VIRP_HMAC_SIZE)) {
        fprintf(stderr, "[O-Node] previous O-Key refused: it is the SAME "
                        "key as the live one (identical fingerprint) — "
                        "there is nothing to grant grace to\n");
        memset(&state->prev_okey, 0, sizeof(state->prev_okey));
        return VIRP_ERR_INVALID_LENGTH;
    }

    struct timespec now;
    clock_gettime(CLOCK_REALTIME, &now);
    state->prev_okey_deadline_ns =
        (uint64_t)now.tv_sec * 1000000000ULL + (uint64_t)now.tv_nsec +
        (uint64_t)window_seconds * 1000000000ULL;
    state->prev_okey_loaded = true;
    atomic_store(&state->prev_okey_accepts, 0);

    fprintf(stderr, "[O-Node] Rotation grace window OPEN for %u s: "
            "observations signed under the previous O-Key (fingerprint ",
            window_seconds);
    for (int i = 0; i < 4; i++)
        fprintf(stderr, "%02x", state->prev_okey.fingerprint[i]);
    fprintf(stderr, "...) will still register. VERIFY-ONLY — it can never "
            "sign. If you rotated because that key was COMPROMISED, stop "
            "the daemon and restart without this option.\n");
    return VIRP_OK;
}

virp_error_t onode_set_allowed_uids(onode_state_t *state,
                                    const uid_t *uids, size_t count)
{
    if (!state || (!uids && count > 0))
        return VIRP_ERR_NULL_PTR;
    if (count > ONODE_MAX_ALLOWED_UIDS)
        return VIRP_ERR_MESSAGE_TOO_LARGE;
    for (size_t i = 0; i < count; i++)
        state->socket_allowed_uids[i] = uids[i];
    state->socket_allowed_uids_count = count;
    return VIRP_OK;
}

virp_error_t onode_set_uid_ceilings(onode_state_t *state,
                                    const uid_t *uids,
                                    const virp_trust_tier_t *tiers,
                                    size_t count)
{
    if (!state || (count > 0 && (!uids || !tiers)))
        return VIRP_ERR_NULL_PTR;
    if (count > ONODE_MAX_ALLOWED_UIDS)
        return VIRP_ERR_MESSAGE_TOO_LARGE;
    /* Validate the WHOLE set before touching the table. This used to
     * validate and store in one pass, so a bad tier at index N returned
     * an error having already overwritten rows 0..N-1 of the live table
     * — a refused call that still changed which ceiling a uid got. */
    for (size_t i = 0; i < count; i++) {
        /* Legacy ceilings can never confer BLACK authority. */
        if (tiers[i] != VIRP_TIER_GREEN &&
            tiers[i] != VIRP_TIER_YELLOW &&
            tiers[i] != VIRP_TIER_RED)
            return VIRP_ERR_INVALID_TYPE;
    }
    for (size_t i = 0; i < count; i++) {
        state->uid_ceiling_uids[i]  = uids[i];
        state->uid_ceiling_tiers[i] = tiers[i];
    }
    state->uid_ceiling_count = count;
    return VIRP_OK;
}

virp_error_t onode_set_uid_actions(onode_state_t *state, uid_t uid,
                                   const onode_action_t *actions,
                                   size_t count)
{
    if (!state || (count > 0 && !actions))
        return VIRP_ERR_NULL_PTR;
    if (count > ONODE_MAX_UID_ACTIONS)
        return VIRP_ERR_MESSAGE_TOO_LARGE;
    for (size_t i = 0; i < count; i++) {
        /* Only actions the wire can name — an unknown value would be a
         * rule nobody can match, misleading an auditor. */
        if (strcmp(onode_action_name(actions[i]), "unknown") == 0)
            return VIRP_ERR_INVALID_TYPE;
    }

    /* Replace an existing entry for this uid, else append. */
    ssize_t idx = -1;
    for (size_t i = 0; i < state->uid_action_count; i++)
        if (state->uid_action_uids[i] == uid) { idx = (ssize_t)i; break; }
    if (idx < 0) {
        if (state->uid_action_count >= ONODE_MAX_ALLOWED_UIDS)
            return VIRP_ERR_MESSAGE_TOO_LARGE;
        idx = (ssize_t)state->uid_action_count++;
        state->uid_action_uids[idx] = uid;
    }
    for (size_t i = 0; i < count; i++)
        state->uid_action_sets[idx][i] = actions[i];
    state->uid_action_set_counts[idx] = count;   /* 0 = deny-all */
    return VIRP_OK;
}

void onode_clear_uid_actions(onode_state_t *state)
{
    if (!state) return;
    state->uid_action_count = 0;
}

bool onode_uid_action_set_has(const onode_state_t *state, uid_t uid,
                              onode_action_t action)
{
    if (!state) return false;
    for (size_t i = 0; i < state->uid_action_count; i++) {
        if (state->uid_action_uids[i] != uid) continue;
        for (size_t j = 0; j < state->uid_action_set_counts[i]; j++)
            if (state->uid_action_sets[i][j] == action) return true;
        return false;
    }
    return false;
}

virp_error_t onode_set_uid_chain_append_types(onode_state_t *state, uid_t uid,
                                              const char *const *types,
                                              size_t count)
{
    if (!state || (count > 0 && !types))
        return VIRP_ERR_NULL_PTR;
    if (count > ONODE_MAX_UID_CAPP_TYPES)
        return VIRP_ERR_MESSAGE_TOO_LARGE;

    ssize_t idx = -1;
    for (size_t i = 0; i < state->uid_capp_count; i++)
        if (state->uid_capp_uids[i] == uid) { idx = (ssize_t)i; break; }
    if (idx < 0) {
        if (state->uid_capp_count >= ONODE_MAX_ALLOWED_UIDS)
            return VIRP_ERR_MESSAGE_TOO_LARGE;
        idx = (ssize_t)state->uid_capp_count++;
        state->uid_capp_uids[idx] = uid;
    }
    for (size_t i = 0; i < count; i++) {
        /* Truncated to the wire artifact_type width, so the stored policy
         * compares equal to req.artifact_type (also truncated on receipt). */
        snprintf(state->uid_capp_types[idx][i], ONODE_CHAIN_TYPE_MAX,
                 "%s", types[i] ? types[i] : "");
    }
    state->uid_capp_type_counts[idx] = count;   /* 0 = deny-all-types */
    return VIRP_OK;
}

void onode_clear_uid_chain_append_types(onode_state_t *state)
{
    if (!state) return;
    state->uid_capp_count = 0;
}

bool onode_uid_has_capp_policy(const onode_state_t *state, uid_t uid)
{
    if (!state) return false;
    for (size_t i = 0; i < state->uid_capp_count; i++)
        if (state->uid_capp_uids[i] == uid) return true;
    return false;
}

bool onode_uid_capp_type_allowed(const onode_state_t *state, uid_t uid,
                                 const char *artifact_type)
{
    if (!state || !artifact_type) return false;
    for (size_t i = 0; i < state->uid_capp_count; i++) {
        if (state->uid_capp_uids[i] != uid) continue;
        for (size_t j = 0; j < state->uid_capp_type_counts[i]; j++)
            if (strcmp(state->uid_capp_types[i][j], artifact_type) == 0)
                return true;
        return false;   /* uid has a policy; type not in it */
    }
    return false;       /* no policy for this uid */
}

virp_error_t onode_start(onode_state_t *state)
{
    if (!state)
        return VIRP_ERR_NULL_PTR;

    /* M7: re-check every hostname now that the native audit epoch (set
     * after the device config loads) is final — "@<epoch>" lengthens the
     * derived session ids, and one that no longer fits would make every
     * gate record for that device fail to append. Refuse to start,
     * naming the device, before anything is bound. */
    for (int i = 0; i < state->device_count; i++) {
        size_t longest = 0;
        if (!onode_hostname_sessions_fit(state, state->devices[i].hostname,
                                         &longest)) {
            fprintf(stderr, "[O-Node] FATAL: device '%s': with native "
                    "epoch '%s' its longest chain session id would be %zu "
                    "bytes and the chain stores at most %zu. Shorten the "
                    "hostname or the -E epoch. Refusing to start.\n",
                    state->devices[i].hostname, state->chain.native_epoch,
                    longest,
                    sizeof(((virp_chain_entry_t *)0)->session_id) - 1);
            return VIRP_ERR_INVALID_LENGTH;
        }
    }

    /*
     * Ensure parent directory exists with 0700 owned by the current
     * effective UID. /run/virp is the canonical location; /tmp/-style
     * paths are still accepted (parent is '/' — skipped). Failure is
     * logged but non-fatal so bind() gets a chance to produce the
     * clearer error if the path really is unwritable.
     */
    const char *last_slash = strrchr(state->socket_path, '/');
    if (last_slash && last_slash != state->socket_path) {
        char dir[128];
        size_t n = (size_t)(last_slash - state->socket_path);
        if (n >= sizeof(dir)) n = sizeof(dir) - 1;
        memcpy(dir, state->socket_path, n);
        dir[n] = '\0';
        /* Decide on mkdir's RETURN, not on errno. The old test was
         * `else if (errno != EEXIST)`, which also ran when mkdir had
         * succeeded — and errno is not cleared by success, so whether a
         * freshly created directory got its chmod depended on whatever
         * call last failed before this one. */
        if (mkdir(dir, 0700) == 0) {
            /* Newly created — tighten owner/mode in case umask relaxed it. */
            chmod(dir, 0700);
        } else if (errno != EEXIST) {
            fprintf(stderr, "[O-Node] mkdir %s: %s (continuing)\n",
                    dir, strerror(errno));
        }
    }

    /*
     * If no allowlist was configured, default to the daemon's own
     * effective UID only. This keeps the socket closed to every other
     * local user unless an operator opts a UID in via the config.
     */
    const bool explicit_allowlist = state->socket_allowed_uids_count > 0;
    if (!explicit_allowlist) {
        state->socket_allowed_uids[0] = geteuid();
        state->socket_allowed_uids_count = 1;
        fprintf(stderr,
                "[O-Node] socket_allowed_uids: <default> = [%u] (daemon UID)\n",
                (unsigned)geteuid());
    } else {
        fprintf(stderr, "[O-Node] socket_allowed_uids:");
        for (size_t i = 0; i < state->socket_allowed_uids_count; i++)
            fprintf(stderr, " %u", (unsigned)state->socket_allowed_uids[i]);
        fprintf(stderr, "\n");
    }

    /*
     * Sep 1 review, Task 2 — an EXPLICIT allowlist must be fully covered
     * by socket_uid_action_allow. onode_uid_request_refused() treats a
     * uid absent from the map as unrestricted, so an allowlisted uid
     * with no entry could request anything, shutdown included; the
     * canonical template shipped four service identities exactly that
     * way. A template that forgets a uid is therefore a BOOT FAILURE
     * that names the uid, never a silent grant. The self-seeded default
     * above is exempt: nothing was configured, and the only principal
     * that can connect is the daemon itself.
     */
    if (explicit_allowlist) {
        for (size_t i = 0; i < state->socket_allowed_uids_count; i++) {
            uid_t uid = state->socket_allowed_uids[i];
            bool mapped = false;
            for (size_t k = 0; k < state->uid_action_count; k++)
                if (state->uid_action_uids[k] == uid) { mapped = true; break; }
            if (!mapped) {
                fprintf(stderr,
                        "[O-Node] FATAL: socket_allowed_uids names uid %u "
                        "but socket_uid_action_allow has no entry for it. "
                        "An allowed uid with no action set would be "
                        "UNRESTRICTED (shutdown included), so this is a "
                        "configuration error, not a default: add "
                        "\"%u\": [...] to socket_uid_action_allow (an "
                        "empty array is a valid deny-all). Refusing to "
                        "start.\n", (unsigned)uid, (unsigned)uid);
                return VIRP_ERR_ACTION_FORBIDDEN;
            }
        }
        fprintf(stderr, "[O-Node] socket_uid_action_allow covers every "
                        "allowed uid (%zu entr%s)\n",
                state->uid_action_count,
                state->uid_action_count == 1 ? "y" : "ies");

        /*
         * v0.2.1 boot invariant: any allowlisted uid whose action set
         * includes chain_append MUST carry an explicit
         * socket_uid_chain_append_types policy. Without it the daemon
         * would have to GUESS the type reach (v0.2.0 guessed "fed_* only",
         * which silently refused the local service accounts' real
         * appends). A forgotten type list is a boot failure naming the
         * uid, never a silent fed_* narrowing.
         */
        for (size_t i = 0; i < state->socket_allowed_uids_count; i++) {
            uid_t uid = state->socket_allowed_uids[i];
            if (!onode_uid_action_set_has(state, uid,
                                          ONODE_ACTION_CHAIN_APPEND))
                continue;
            if (!onode_uid_has_capp_policy(state, uid)) {
                fprintf(stderr,
                        "[O-Node] FATAL: uid %u may chain_append but has no "
                        "socket_uid_chain_append_types policy. A uid that "
                        "can append to the chain must name the artifact "
                        "types it may append (the netclaw bridge is "
                        "\"%u\": [\"fed_request\",\"fed_observation\","
                        "\"fed_outcome\",\"fed_error\"]; the autopilot "
                        "is [\"observation"
                        "\",\"comparator_verd\",\"chainwalk_summa\"]). "
                        "Refusing to start.\n",
                        (unsigned)uid, (unsigned)uid);
                return VIRP_ERR_ACTION_FORBIDDEN;
            }
        }
        if (state->uid_capp_count > 0)
            fprintf(stderr, "[O-Node] socket_uid_chain_append_types: %zu "
                    "uid(s) have an explicit chain_append type policy\n",
                    state->uid_capp_count);
    }

    if (state->uid_ceiling_count > 0) {
        fprintf(stderr, "[O-Node] per-uid tier ceilings:");
        for (size_t i = 0; i < state->uid_ceiling_count; i++)
            fprintf(stderr, " %u=%s", (unsigned)state->uid_ceiling_uids[i],
                    gate_tier_name(state->uid_ceiling_tiers[i]));
        fprintf(stderr, " (node-wide ceiling = %s)\n",
                gate_tier_name(state->gate_max_tier));
    }

    /* Record the node's posture on the chain before serving (1.5), so an
     * auditor can bound the window in which unrecorded execution was
     * permitted from the chain alone. When evidence_required is true this
     * is FATAL on failure (item 5): a node that cannot write its own
     * posture would refuse its very first intent anyway (every dispatch
     * needs a durable chain), so the same rule is stated at boot, by name,
     * rather than one request in. When evidence_required is false the
     * record is best-effort — logged and continued, since dispatch does
     * not depend on the chain in that mode. */
    if (state->chain_enabled) {
        virp_error_t ncerr = onode_emit_node_config(state);
        if (ncerr != VIRP_OK && state->evidence_required) {
            fprintf(stderr, "[O-Node] FATAL: evidence_required is true but "
                    "the node_config posture record could not be committed "
                    "(%s). The chain is unusable and every execution would "
                    "be refused as evidence-unavailable. Refusing to "
                    "start.\n", virp_error_str(ncerr));
            return ncerr;
        }
        if (ncerr != VIRP_OK)
            fprintf(stderr, "[O-Node] node_config not recorded (%s); "
                    "evidence_required is false, continuing best-effort\n",
                    virp_error_str(ncerr));
    }

    /* ── Single instance (M20) ────────────────────────────────────────
     * The next line removes whatever socket is at this path — which is
     * how a stale socket from a crashed daemon is cleared, and also how
     * a SECOND daemon started on the same path silently took the socket
     * away from a healthy first one: both kept running, with one O-Key
     * and one chain between them, and the first became unreachable.
     *
     * So before touching the socket, take an exclusive flock on a
     * lockfile beside it and hold it for the life of the process. The
     * kernel releases it when the process dies, however it dies, so a
     * crash never leaves the path locked. If it is already held, another
     * daemon is alive on this socket: refuse to start and leave its
     * socket alone.
     *
     * A state that already holds the lock keeps it: onode_start() can be
     * called again on a state that was stopped but not destroyed, and a
     * second open of the lockfile would be a second open file
     * description — flock would see this process's OWN earlier lock as
     * somebody else's and refuse. */
    if (state->lock_fd < 0) {
        char lock_path[sizeof(state->socket_path) + 8];
        snprintf(lock_path, sizeof(lock_path), "%s.lock", state->socket_path);
        int lfd = open(lock_path, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW,
                       0600);
        if (lfd < 0) {
            fprintf(stderr, "[O-Node] FATAL: cannot open instance lock %s: "
                    "%s. Refusing to start.\n", lock_path, strerror(errno));
            return VIRP_ERR_KEY_NOT_LOADED;
        }
        if (flock(lfd, LOCK_EX | LOCK_NB) != 0) {
            fprintf(stderr, "[O-Node] FATAL: %s is locked — another O-Node "
                    "is already serving %s. Refusing to start (and leaving "
                    "its socket in place).\n", lock_path,
                    state->socket_path);
            close(lfd);
            return VIRP_ERR_KEY_NOT_LOADED;
        }
        state->lock_fd = lfd;
    }

    /* Remove stale socket — safe now: the lock proves no live daemon
     * owns it. */
    unlink(state->socket_path);

    /* Create Unix domain socket. Close-on-exec, atomically at creation:
     * nothing this daemon might ever exec should inherit the socket that
     * requests arrive on (same for every accepted client fd below). */
    state->listen_fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (state->listen_fd < 0) {
        perror("[O-Node] socket");
        return VIRP_ERR_KEY_NOT_LOADED;
    }

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", state->socket_path);

    /*
     * Tighten umask so bind() creates the socket 0660 atomically — no
     * window where a world-accessible node exists on disk before chmod
     * runs. The chmod below is retained as belt-and-suspenders in case
     * the filesystem or a platform quirk ignores umask for AF_UNIX.
     */
    mode_t prev_umask = umask(0117);
    int bind_rc = bind(state->listen_fd, (struct sockaddr *)&addr, sizeof(addr));
    int bind_errno = errno;
    umask(prev_umask);
    if (bind_rc < 0) {
        errno = bind_errno;
        perror("[O-Node] bind");
        /* Closed AND forgotten. listen_fd used to keep the stale number,
         * and onode_destroy() closes any listen_fd >= 0: by then the
         * number could belong to something else this process opened —
         * a chain database, a device connection — and it would have
         * closed that instead. */
        close(state->listen_fd);
        state->listen_fd = -1;
        return VIRP_ERR_KEY_NOT_LOADED;
    }

    /* Belt-and-suspenders: force 0660 in case umask didn't apply. */
    chmod(state->socket_path, 0660);

    if (listen(state->listen_fd, ONODE_LISTEN_BACKLOG) < 0) {
        perror("[O-Node] listen");
        close(state->listen_fd);
        state->listen_fd = -1;
        return VIRP_ERR_KEY_NOT_LOADED;
    }

    fprintf(stderr, "[O-Node] Listening on %s\n", state->socket_path);
    fprintf(stderr, "[O-Node] Node ID: 0x%08x\n", state->node_id);
    fprintf(stderr, "[O-Node] Devices: %d\n", state->device_count);
    fprintf(stderr, "[O-Node] Ready.\n\n");

    /* A shutdown requested while we were still starting (a signal before
     * this line) must win: it is latched, so do not overwrite it by
     * declaring the daemon running. The loop below is then skipped and
     * the normal drain and teardown follow. */
    atomic_store(&state->running,
                 !atomic_load(&state->shutdown_requested));

    /* Start auto-reconnect watchdog thread — unless shutdown is already
     * pending, in which case there is nothing for it to keep connected. */
    if (atomic_load(&state->running) &&
        onode_watchdog_start(state) != VIRP_OK)
        perror("[O-Node] Failed to start watchdog thread");

    /* Event loop. Watches the listen socket AND the shutdown eventfd
     * (M18): onode_shutdown() writes to it from a signal handler or a
     * worker thread, select() returns, and the loop condition sees the
     * cleared flag — no waiting out the heartbeat timeout. */
    while (atomic_load(&state->running)) {
        fd_set readfds;
        FD_ZERO(&readfds);
        FD_SET(state->listen_fd, &readfds);
        int nfds = state->listen_fd + 1;
        if (state->wake_ready && state->wake_fd < FD_SETSIZE) {
            FD_SET(state->wake_fd, &readfds);
            if (state->wake_fd >= nfds) nfds = state->wake_fd + 1;
        }

        /* Timeout for periodic heartbeat */
        struct timeval tv = { .tv_sec = ONODE_HEARTBEAT_SEC, .tv_usec = 0 };

        int ready = select(nfds, &readfds, NULL, NULL, &tv);

        if (ready < 0) {
            if (errno == EINTR) continue;  /* Signal interrupted */
            perror("[O-Node] select");
            break;
        }

        if (ready == 0) {
            /* Timeout — periodic heartbeat (logged, not sent anywhere yet) */
            uint8_t hb_buf[256];
            size_t hb_len;
            if (onode_heartbeat(state, hb_buf, sizeof(hb_buf), &hb_len) == VIRP_OK) {
                uint32_t uptime = (uint32_t)(time(NULL) - state->uptime_start);
                /* Sample each group under the lock that guards it. These
                 * were read bare from the main thread while workers and
                 * the watchdog wrote them. */
                int conn_up = 0, conn_total = 0;
                pthread_mutex_lock(&state->conn_mutex);
                for (int ci = 0; ci < state->device_count; ci++) {
                    if (state->devices[ci].enabled) {
                        conn_total++;
                        if (state->connections[ci]) conn_up++;
                    }
                }
                pthread_mutex_unlock(&state->conn_mutex);
                pthread_mutex_lock(&state->state_mutex);
                uint32_t obs_sent = state->observations_sent;
                uint32_t seq_now = state->seq_num;
                uint32_t reconn = state->reconnects;
                pthread_mutex_unlock(&state->state_mutex);
                fprintf(stderr, "[O-Node] Heartbeat: uptime=%us obs=%u seq=%u connected=%d/%d reconnects=%u\n",
                        uptime, obs_sent, seq_now,
                        conn_up, conn_total, reconn);
            }
            continue;
        }

        if (state->wake_ready && state->wake_fd < FD_SETSIZE &&
            FD_ISSET(state->wake_fd, &readfds)) {
            /* Shutdown was requested. Drain the counter (non-blocking)
             * and let the loop condition decide; a connection that
             * raced in is left in the backlog and closed with the
             * listen socket. */
            uint64_t n;
            ssize_t r = read(state->wake_fd, &n, sizeof(n));
            (void)r;
            continue;
        }

        if (FD_ISSET(state->listen_fd, &readfds)) {
            int client_fd = accept4(state->listen_fd, NULL, NULL,
                                    SOCK_CLOEXEC);
            if (client_fd < 0) {
                perror("[O-Node] accept");
                continue;
            }
            uid_t peer_uid = (uid_t)-1;
            pid_t peer_pid = 0;
            if (!peer_uid_allowed(state, client_fd, &peer_uid, &peer_pid)) {
                fprintf(stderr,
                        "[O-Node] REJECTED connection: peer uid=%u pid=%d "
                        "not in socket_allowed_uids\n",
                        (unsigned)peer_uid, (int)peer_pid);
                close(client_fd);
                continue;
            }

            /*
             * Per-uid share first (M14): a uid already holding
             * ONODE_MAX_WORKERS_PER_UID workers gets no more, so no
             * single principal can take the whole pool and lock the
             * others out. Closed without a response, like a saturated
             * pool — the accept loop must never block on a send.
             */
            if (!onode_worker_admit(state, peer_uid)) {
                fprintf(stderr,
                        "[O-Node] per-uid worker cap reached (max=%d per "
                        "uid) — closing peer uid=%u pid=%d\n",
                        ONODE_MAX_WORKERS_PER_UID,
                        (unsigned)peer_uid, (int)peer_pid);
                close(client_fd);
                continue;
            }

            /*
             * Reserve a worker slot. sem_trywait never blocks — if the
             * pool is full we reject immediately rather than letting
             * slow SSH sessions pile up behind the accept loop.
             */
            if (sem_trywait(&state->worker_sem) != 0) {
                onode_worker_release(state, peer_uid);
                pthread_mutex_lock(&state->state_mutex);
                state->workers_rejected++;
                uint32_t rej = state->workers_rejected;
                pthread_mutex_unlock(&state->state_mutex);
                fprintf(stderr,
                        "[O-Node] worker pool saturated (max=%d) — "
                        "closing peer uid=%u pid=%d (total rejected=%u)\n",
                        ONODE_MAX_WORKERS,
                        (unsigned)peer_uid, (int)peer_pid, rej);
                close(client_fd);
                continue;
            }

            worker_arg_t *arg = (worker_arg_t *)malloc(sizeof(*arg));
            if (!arg) {
                /* malloc failure: return the slot and drop the client. */
                sem_post(&state->worker_sem);
                onode_worker_release(state, peer_uid);
                fprintf(stderr, "[O-Node] worker_arg alloc failed — dropping\n");
                close(client_fd);
                continue;
            }
            arg->state = state;
            arg->client_fd = client_fd;
            arg->client_uid = peer_uid;   /* validated above; threaded so the
                                             worker needs no second cred read */

            /* Register a dup() of the client fd so the shutdown drain
             * can shutdown(SHUT_RDWR) the socket and unblock this
             * worker if it is mid-recv/send at drain time. The dup is
             * closed by the worker after it clears the slot, so the fd
             * number cannot be recycled while a drain might target it.
             * A failed dup just means this worker can't be unblocked
             * early — the drain timeout still bounds it.
             *
             * workers_live is incremented BEFORE pthread_create: the
             * worker's exit-side decrement must never be able to run
             * before the increment, or the drain barrier would wait a
             * full timeout on a phantom worker. */
            arg->slot = -1;
            int reg_fd = dup(client_fd);
            pthread_mutex_lock(&state->state_mutex);
            if (reg_fd >= 0) {
                for (int s = 0; s < ONODE_MAX_WORKERS; s++) {
                    if (state->worker_fds[s] < 0) {
                        state->worker_fds[s] = reg_fd;
                        arg->slot = s;
                        break;
                    }
                }
                if (arg->slot < 0)  /* can't happen: sem caps live workers */
                    close(reg_fd);
            }
            state->workers_live++;
            pthread_mutex_unlock(&state->state_mutex);

            pthread_attr_t attr;
            pthread_attr_init(&attr);
            pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
            /* handle_client keeps several hundred KiB on its stack; do
             * not leave the size to RLIMIT_STACK. */
            (void)pthread_attr_setstacksize(&attr, ONODE_THREAD_STACK_BYTES);

            pthread_t tid;
            int rc = ONODE_PTHREAD_CREATE(&tid, &attr, connection_worker,
                                          arg);
            pthread_attr_destroy(&attr);
            if (rc != 0) {
                /* Thread creation failed: undo counter, slot, sem, arg. */
                pthread_mutex_lock(&state->state_mutex);
                if (arg->slot >= 0 && state->worker_fds[arg->slot] >= 0) {
                    close(state->worker_fds[arg->slot]);
                    state->worker_fds[arg->slot] = -1;
                }
                if (state->workers_live > 0)
                    state->workers_live--;
                if (state->workers_live == 0)
                    pthread_cond_broadcast(&state->workers_cv);
                pthread_mutex_unlock(&state->state_mutex);
                sem_post(&state->worker_sem);
                onode_worker_release(state, peer_uid);
                free(arg);
                fprintf(stderr, "[O-Node] pthread_create failed: %s\n",
                        strerror(rc));
                close(client_fd);
                continue;
            }
        }
    }

    fprintf(stderr, "[O-Node] Shutting down...\n");

    /*
     * Drain the worker pool — a real barrier, not timeout-and-hope.
     *
     * 1. shutdown(SHUT_RDWR) every live worker's client socket (via the
     *    registered dups) so a worker blocked in recv/send on its
     *    client unblocks immediately. SSH I/O has its own 10-15s
     *    timeouts, so nothing in handle_client blocks unboundedly.
     * 2. Wait on workers_cv for workers_live to reach zero. Each
     *    in-flight request still finishes its execute AND its chain
     *    (audit) write before teardown, so a restart cannot truncate a
     *    durable record.
     * 3. ONODE_DRAIN_TIMEOUT_SEC is the last resort for a genuinely
     *    wedged worker — comfortably inside systemd's 90s stop window.
     *    If it fires, mark drain_failed: onode_destroy() must then LEAK
     *    the shared state (mutexes, connections, chain, keys) rather
     *    than free it under a live thread.
     */
    pthread_mutex_lock(&state->state_mutex);
    for (int s = 0; s < ONODE_MAX_WORKERS; s++) {
        if (state->worker_fds[s] >= 0)
            shutdown(state->worker_fds[s], SHUT_RDWR);
    }
    struct timespec deadline;
    clock_gettime(CLOCK_MONOTONIC, &deadline);
    deadline.tv_sec += ONODE_DRAIN_TIMEOUT_SEC;
    int wrc = 0;
    while (state->workers_live > 0 && wrc != ETIMEDOUT)
        wrc = pthread_cond_timedwait(&state->workers_cv,
                                     &state->state_mutex, &deadline);
    uint32_t live_final = state->workers_live;
    pthread_mutex_unlock(&state->state_mutex);
    if (live_final > 0) {
        state->drain_failed = true;
        fprintf(stderr,
                "[O-Node] DRAIN TIMEOUT after %ds — %u worker(s) still "
                "live. Shared state (mutexes, connections, chain, keys) "
                "will be LEAKED, not destroyed, to avoid freeing it "
                "under a live thread.\n",
                ONODE_DRAIN_TIMEOUT_SEC, live_final);
    }

    return VIRP_OK;
}

/* ASYNC-SIGNAL-SAFE — see the header. Keep it that way: no stdio, no
 * locks, no allocation, errno preserved. */
void onode_shutdown(onode_state_t *state)
{
    if (!state) return;
    int saved_errno = errno;
    atomic_store(&state->shutdown_requested, true);
    atomic_store(&state->running, false);
    atomic_store(&state->watchdog_running, false);
    if (state->wake_ready) {
        /* An eventfd write only fails with EAGAIN when the counter is
         * about to overflow — i.e. the wake is already pending. */
        const uint64_t one = 1;
        ssize_t w = write(state->wake_fd, &one, sizeof(one));
        (void)w;
    }
    errno = saved_errno;
}

void onode_destroy(onode_state_t *state)
{
    if (!state) return;

    /* Stop watchdog thread */
    state->watchdog_running = false;
    if (state->watchdog_thread)
        pthread_join(state->watchdog_thread, NULL);

    /*
     * Shutdown barrier check. onode_start()'s drain waits on workers_cv
     * for workers_live to reach zero; only if its hard timeout fired
     * can workers still be live here. A live worker may be inside
     * handle_client holding exec_mutex, signing with okey, or writing
     * the chain — destroying any of that under it is use-after-destroy.
     * In that case leak everything except the listen socket: the
     * process is exiting, the OS reclaims memory, and a leak cannot
     * corrupt the chain db the way freeing under a live writer can.
     */
    pthread_mutex_lock(&state->state_mutex);
    uint32_t live = state->workers_live;
    pthread_mutex_unlock(&state->state_mutex);
    if (state->drain_failed || live > 0) {
        fprintf(stderr,
                "[O-Node] REFUSING TEARDOWN — %u worker(s) still live "
                "after drain timeout. Leaking mutexes, connections, "
                "chain state, and key state; listen socket closed so a "
                "restart can bind. THIS IS A BUG IN A WORKER: it should "
                "never outlive the drain.\n",
                live);
        if (state->listen_fd >= 0) {
            close(state->listen_fd);
            unlink(state->socket_path);
        }
        return;
    }

    virp_policy_close(state->policy);
    state->policy = NULL;

    /*
     * Close all device connections. The listen socket has already been
     * closed by onode_shutdown()'s `running=false`, so no new client
     * requests will arrive; any in-flight onode_execute runs to
     * completion under exec_mutex[i]. Take exec_mutex[i] here too so
     * we can't race the final call to drv->execute.
     */
    for (int i = 0; i < state->device_count; i++) {
        pthread_mutex_lock(&state->exec_mutex[i]);
        if (state->connections[i]) {
            const virp_driver_t *drv = virp_driver_lookup(state->devices[i].vendor);
            if (drv)
                drv->disconnect(state->connections[i]);
            state->connections[i] = NULL;
        }
        pthread_mutex_unlock(&state->exec_mutex[i]);
    }

    /* Close listen socket */
    if (state->listen_fd >= 0) {
        close(state->listen_fd);
        unlink(state->socket_path);
    }

    /* Clean shutdown: record the exact v1 sequence high-water, so the
     * next start resumes from it instead of skipping the rest of the
     * reserved block (M20). Best-effort — the reservation already on
     * disk is the safe fallback. */
    if (state->seq_store_path[0])
        (void)seq_store_write(state->seq_store_path, state->seq_num);

    /* Release the single-instance lock last of the socket-side state:
     * the socket is already gone, so a successor that takes the lock
     * finds nothing stale to remove. The lockfile itself stays — unlinking
     * a file others may be waiting to flock is a race, and it is empty. */
    if (state->lock_fd >= 0) {
        close(state->lock_fd);
        state->lock_fd = -1;
    }

    /* The shutdown wake. No signal handler can be mid-write on it here
     * that matters: wake_ready is cleared first, and a handler that
     * already read it true writes to an fd this thread closes only
     * afterwards — at worst EBADF, which onode_shutdown ignores. */
    if (state->wake_ready) {
        state->wake_ready = false;
        close(state->wake_fd);
        state->wake_fd = -1;
    }

    /* Destroy trust chain */
    if (state->chain_enabled)
        virp_chain_destroy(&state->chain);

    /* Wipe device passwords from inventory */
    for (int i = 0; i < state->device_count; i++) {
        OPENSSL_cleanse(state->devices[i].password,
                        sizeof(state->devices[i].password));
        OPENSSL_cleanse(state->devices[i].enable_password,
                        sizeof(state->devices[i].enable_password));
        OPENSSL_cleanse(state->devices[i].api_token,
                        sizeof(state->devices[i].api_token));
    }

    /* Destroy mutexes, drain condvar, and worker semaphore */
    pthread_cond_destroy(&state->workers_cv);
    pthread_mutex_destroy(&state->state_mutex);
    pthread_mutex_destroy(&state->conn_mutex);
    pthread_mutex_destroy(&state->session_mutex);
    pthread_mutex_destroy(&state->proposal_mutex);
    for (int i = 0; i < state->device_count; i++)
        pthread_mutex_destroy(&state->exec_mutex[i]);
    if (state->worker_sem_inited) {
        sem_destroy(&state->worker_sem);
        state->worker_sem_inited = false;
    }

    /* Destroy the O-Key — zero it out */
    virp_key_destroy(&state->okey);

    fprintf(stderr, "[O-Node] Destroyed. %u observations signed, %u reconnects.\n",
            state->observations_sent, state->reconnects);
}

/* =========================================================================
 * Fuzz entry point
 *
 * Thin wrapper around parse_request() for fuzz harnesses. Accepts
 * arbitrary bytes of length n, copies them into a NUL-terminated
 * buffer, and invokes the parser. Contract: MUST NOT crash regardless
 * of input. Return value semantics mirror parse_request (true = parsed
 * into req, false = rejected). Defined alongside the parser so callers
 * don't need access to onode_request_t internals.
 * ========================================================================= */
bool onode_parse_request_fuzz(const uint8_t *data, size_t n)
{
    /* Refuse absurdly large inputs — parse_request itself would cap,
     * but this keeps the fuzzer from spending time on the same path. */
    if (n > ONODE_MAX_REQUEST_SIZE) return false;

    char *buf = (char *)malloc(n + 1);
    if (!buf) return false;
    if (n > 0) memcpy(buf, data, n);
    buf[n] = '\0';

    /* The length-aware entry, so an input with an embedded NUL reaches
     * the same refusal the socket path applies. */
    onode_request_t req;
    bool ok = parse_request(buf, n, &req);
    free(buf);
    return ok;
}

/*
 * Fuzz entry points for the two other parsers a socket client's bytes
 * reach (O-Node security review, "FINALLY"). Same contract as
 * onode_parse_request_fuzz above: arbitrary bytes in, MUST NOT crash,
 * and each one aborts — so a fuzzer or a sanitizer build reports it — if
 * the parser returns something that breaks its own postcondition.
 *
 * onode_parse_batch_fuzz: the batch_execute `commands` parser, a second
 * and independent parse of the frame. Returns the number of commands
 * accepted (0 = refused). Postcondition checked here: an accepted batch
 * has 1..ONODE_MAX_BATCH items, each with a non-empty, NUL-terminated,
 * canonical device and a non-empty, NUL-terminated command.
 *
 * onode_fed_outcome_citation_fuzz: GATE 4's reader for a fed_outcome
 * body. Returns 0 (no usable citation), 1 (observation) or 2 (error).
 * Postcondition: a citation that is reported is exactly 64 lowercase hex
 * characters, and an "executed" claim is only ever reported alongside
 * one.
 */
int onode_parse_batch_fuzz(const uint8_t *data, size_t n)
{
    if (n > ONODE_MAX_REQUEST_SIZE) return 0;

    char *buf = (char *)malloc(n + 1);
    batch_thread_arg_t *args = calloc(ONODE_MAX_BATCH, sizeof(*args));
    if (!buf || !args) { free(buf); free(args); return 0; }
    if (n > 0) memcpy(buf, data, n);
    buf[n] = '\0';

    int count = parse_batch_commands(buf, n, args, ONODE_MAX_BATCH);
    if (count < 0 || count > ONODE_MAX_BATCH) {
        fprintf(stderr, "FUZZ: batch parser returned count %d\n", count);
        abort();
    }
    for (int i = 0; i < count; i++) {
        size_t dl = strnlen(args[i].device, sizeof(args[i].device));
        size_t cl = strnlen(args[i].command, sizeof(args[i].command));
        if (dl == 0 || dl >= sizeof(args[i].device) ||
            cl == 0 || cl >= sizeof(args[i].command) ||
            !onode_canonical_string_ok(args[i].device)) {
            fprintf(stderr, "FUZZ: batch parser accepted a malformed item "
                    "%d\n", i);
            abort();
        }
    }
    free(args);
    free(buf);
    return count;
}

int onode_fed_outcome_citation_fuzz(const uint8_t *data, size_t n)
{
    if (n > ONODE_MAX_REQUEST_SIZE) return 0;

    char *buf = (char *)malloc(n + 1);
    if (!buf) return 0;
    if (n > 0) memcpy(buf, data, n);
    buf[n] = '\0';

    char cited[65];
    memset(cited, 'Z', sizeof(cited));     /* never valid hex if untouched */
    bool claims = false;
    fed_cite_kind_t kind = fed_outcome_citation(buf, cited, &claims);
    if (kind != FED_CITE_NONE) {
        if (cited[64] != '\0' ||
            strspn(cited, "0123456789abcdef") != 64) {
            fprintf(stderr, "FUZZ: fed_outcome_citation reported a "
                    "citation that is not 64 lowercase hex\n");
            abort();
        }
    } else if (claims) {
        fprintf(stderr, "FUZZ: fed_outcome_citation reported an execution "
                "claim with no citation\n");
        abort();
    }
    free(buf);
    return (int)kind;
}
