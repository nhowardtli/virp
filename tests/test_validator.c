/*
 * Copyright (c) 2026 Third Level IT LLC. All rights reserved.
 * VIRP — Response Validator tests
 *
 * Exercises the real chain.db path, not mocks. Mirrors test_chain.c
 * style: TEST/PASS/FAIL/ASSERT macros, /tmp/virp_test_validator.* files,
 * cleanup in each test.
 */

#define _POSIX_C_SOURCE 199309L

#include "virp_validator.h"
#include "virp_chain.h"
#include "virp_crypto.h"
#include "virp_chainsign.h"

#include <openssl/sha.h>
#include <sqlite3.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int tests_passed = 0;
static int tests_failed = 0;

#define TEST(name) \
    do { printf("  [TEST] %-60s ", name); } while (0)

#define PASS() \
    do { printf("PASS\n"); tests_passed++; } while (0)

#define FAIL(msg) \
    do { printf("FAIL: %s\n", msg); tests_failed++; } while (0)

#define ASSERT(cond, msg) \
    do { if (!(cond)) { FAIL(msg); return; } } while (0)

static const char *TEST_DB  = "/tmp/virp_test_validator.db";
static const char *TEST_KEY = "/tmp/virp_test_validator.key";

static void create_test_key(void)
{
    virp_signing_key_t sk;
    virp_key_generate(&sk, VIRP_KEY_TYPE_CHAIN);
    virp_key_save_file(&sk, TEST_KEY);
    virp_key_destroy(&sk);
}

static void cleanup(void)
{
    unlink(TEST_DB);
    unlink(TEST_KEY);
    unlink("/tmp/virp_test_validator.db-wal");
    unlink("/tmp/virp_test_validator.db-shm");
}

static void sha256_hex(const unsigned char *data, size_t len, char out[65])
{
    unsigned char d[SHA256_DIGEST_LENGTH];
    SHA256(data, len, d);
    for (int i = 0; i < SHA256_DIGEST_LENGTH; i++) {
        snprintf(out + i * 2, 3, "%02x", d[i]);
    }
    out[64] = '\0';
}

/*
 * Seed an "observation" artifact on the given session. Returns the hex hash
 * of the fake artifact content via *hash_out. Use this hex as evidence_ref.
 */
static void seed_artifact(virp_chain_state_t *st, const char *session,
                          const char *artifact_id, const char *content,
                          char hash_out[65])
{
    sha256_hex((const unsigned char *)content, strlen(content), hash_out);
    virp_chain_entry_t e;
    virp_chain_append(st, session, "observation", artifact_id, hash_out, &e);
}

/*
 * Evidence the validator accepts is a gate_execution record in the
 * claimed device's own gate session (issue #31). These helpers mint one
 * through the same internal chain call, session-name builder and body
 * schema the daemon uses (gate_emit_execution in src/virp_onode.c), with
 * each field a test may want to get wrong exposed as a parameter. The
 * daemon-driven equivalents are in tests/test_validator_binding.c.
 */
typedef struct {
    const char *body_device;     /* "device" written in the body           */
    const char *session_device;  /* device whose gate session it lands in  */
    const char *type;            /* artifact_type                          */
    const char *schema;          /* body "schema"                          */
    const char *tier;            /* body "classified_tier", NULL = omit    */
    const char *executed;        /* JSON literal: true / false / null      */
    const char *executed_reported;
    int         with_body;       /* 0 = entry-only (commitment, no body)   */
    const char *raw_body;        /* non-NULL = store exactly this          */
    const char *success;         /* JSON literal, NULL = true              */
} exec_spec_t;

static exec_spec_t exec_ok(const char *device)
{
    exec_spec_t s = { device, device, "gate_execution", "gate_execution/2",
                      "GREEN", "true", "true", 1, NULL, NULL };
    return s;
}

static int exec_nonce = 0;

static virp_error_t seed_exec(virp_chain_state_t *st, const exec_spec_t *sp,
                              char hash_out[65], virp_chain_entry_t *entry_out)
{
    char body[1024];
    if (sp->raw_body) {
        snprintf(body, sizeof(body), "%s", sp->raw_body);
    } else {
        char tier[64] = "";
        if (sp->tier)
            snprintf(tier, sizeof(tier), "\"classified_tier\":\"%s\",", sp->tier);
        snprintf(body, sizeof(body),
            "{\"schema\":\"%s\",\"device\":\"%s\",\"driver\":\"mock\","
            "\"command\":\"show version\",%s"
            "\"decision\":\"auto-execute\",\"executed\":%s,"
            "\"executed_reported\":%s,\"success\":%s,\"nonce\":%d}",
            sp->schema, sp->body_device, tier, sp->executed,
            sp->executed_reported, sp->success ? sp->success : "true",
            ++exec_nonce);
    }
    sha256_hex((const unsigned char *)body, strlen(body), hash_out);

    char session[96], aid[64];
    virp_chain_native_session_name(VIRP_NATIVE_SESSION_GATE_ENFORCE,
                                   sp->session_device, session, sizeof(session));
    snprintf(aid, sizeof(aid), "gateexec-%.16s", hash_out);

    virp_chain_entry_t e;
    virp_error_t err = sp->with_body
        ? virp_chain_append_with_artifact(st, session, sp->type, aid,
                                          hash_out, body, &e)
        : virp_chain_append(st, session, sp->type, aid, hash_out, &e);
    if (entry_out) *entry_out = e;
    return err;
}

/* A well-formed execution on `device`; the hash is what a turn cites. */
static void seed_execution(virp_chain_state_t *st, const char *device,
                           char hash_out[65])
{
    exec_spec_t sp = exec_ok(device);
    seed_exec(st, &sp, hash_out, NULL);
}

/* Judge a one-assertion turn. now_ns == 0 uses the real clock. Returns
 * the per-assertion violation, or -1 if the turn could not be judged. */
static int judge(virp_chain_state_t *st, const char *device,
                 const char *claim, const char *ev, uint64_t now_ns,
                 validator_decision_t *decision_out)
{
    const char *prose = "p";
    char ph[65]; sha256_hex((const unsigned char *)prose, 1, ph);
    char json[1024];
    int n = snprintf(json, sizeof(json),
        "{\"session_id\":\"turn-u\",\"prose_hash\":\"%s\","
        "\"tool_call_refs\":[\"%s\"],"
        "\"assertions\":[{\"device\":\"%s\",\"claim_type\":\"%s\","
        "\"evidence_ref\":\"%s\"}]}", ph, ev, device, claim, ev);
    static validator_manifest_t m;
    static validator_result_t r;
    validator_violation_code_t rr;
    if (validator_parse_manifest(json, (size_t)n, &m, &rr) != VIRP_OK) return -1;
    virp_error_t e = now_ns
        ? validator_evaluate_at(st, &m, prose, 1, now_ns, &r)
        : validator_evaluate(st, &m, prose, 1, &r);
    if (e != VIRP_OK || r.per_assertion_count != 1) return -1;
    if (decision_out) *decision_out = r.decision;
    /* A violation must BLOCK and a clean assertion must PASS; anything
     * else is reported as unjudgeable so no test can mistake it. */
    if ((r.per_assertion[0].violation == VALIDATOR_VIOLATION_NONE) !=
        (r.decision == VALIDATOR_DECISION_PASS))
        return -1;
    return (int)r.per_assertion[0].violation;
}

static virp_chain_state_t *open_chain(virp_chain_state_t *st)
{
    cleanup();
    create_test_key();
    return virp_chain_init(st, TEST_DB, TEST_KEY, 1, "local") == VIRP_OK
           ? st : NULL;
}

/* =========================================================================
 * Test 1: PASS — evidence in turn AND in chain, prose hash matches
 * ========================================================================= */

static void test_pass_full(void)
{
    TEST("PASS: evidence in turn and chain, prose hash matches");
    cleanup();
    create_test_key();

    virp_chain_state_t st;
    ASSERT(virp_chain_init(&st, TEST_DB, TEST_KEY, 1, "local") == VIRP_OK, "chain_init");

    char ev[65];
    seed_execution(&st, "r1", ev);

    const char *prose = "BGP peer 10.0.0.1 is established.";
    char ph[65];
    sha256_hex((const unsigned char *)prose, strlen(prose), ph);

    char json[1024];
    int n = snprintf(json, sizeof(json),
        "{\"session_id\":\"sess-pass\","
        "\"prose_hash\":\"%s\","
        "\"tool_call_refs\":[\"%s\"],"
        "\"assertions\":[{\"device\":\"r1\",\"claim_type\":\"state_read\","
        "\"evidence_ref\":\"%s\"}]}",
        ph, ev, ev);
    ASSERT(n > 0 && n < (int)sizeof(json), "snprintf");

    validator_manifest_t m;
    validator_violation_code_t reason;
    ASSERT(validator_parse_manifest(json, (size_t)n, &m, &reason) == VIRP_OK, "parse");

    validator_result_t r;
    ASSERT(validator_evaluate(&st, &m, prose, strlen(prose), &r) == VIRP_OK, "evaluate");
    ASSERT(r.decision == VALIDATOR_DECISION_PASS, "decision not PASS");
    ASSERT(r.turn_violation == VALIDATOR_VIOLATION_NONE, "turn_violation not NONE");
    ASSERT(r.per_assertion_count == 1, "assertion count");
    ASSERT(r.per_assertion[0].decision == VALIDATOR_DECISION_PASS, "per[0] not PASS");

    virp_chain_destroy(&st);
    PASS();
}

/* =========================================================================
 * Test 2: WARN — state_read with null evidence
 * ========================================================================= */

static void test_warn_state_read_null(void)
{
    TEST("WARN: state_read with null evidence_ref");
    cleanup();
    create_test_key();

    virp_chain_state_t st;
    virp_chain_init(&st, TEST_DB, TEST_KEY, 1, "local");

    const char *prose = "observations pending";
    char ph[65]; sha256_hex((const unsigned char *)prose, strlen(prose), ph);

    char json[512];
    int n = snprintf(json, sizeof(json),
        "{\"session_id\":\"s2\",\"prose_hash\":\"%s\","
        "\"tool_call_refs\":[],"
        "\"assertions\":[{\"device\":\"r2\",\"claim_type\":\"state_read\","
        "\"evidence_ref\":null}]}", ph);

    validator_manifest_t m;
    validator_violation_code_t rr;
    ASSERT(validator_parse_manifest(json, (size_t)n, &m, &rr) == VIRP_OK, "parse");
    ASSERT(!m.assertions[0].has_evidence, "has_evidence should be false");

    validator_result_t r;
    validator_evaluate(&st, &m, prose, strlen(prose), &r);
    ASSERT(r.decision == VALIDATOR_DECISION_WARN, "decision not WARN");
    ASSERT(r.per_assertion[0].violation == VALIDATOR_VIOLATION_NO_EVIDENCE_STATE_READ, "violation code");

    virp_chain_destroy(&st);
    PASS();
}

/* =========================================================================
 * Test 3: BLOCK — state_change with null evidence
 * ========================================================================= */

static void test_block_state_change_null(void)
{
    TEST("BLOCK: state_change with null evidence_ref");
    cleanup();
    create_test_key();

    virp_chain_state_t st;
    virp_chain_init(&st, TEST_DB, TEST_KEY, 1, "local");

    const char *prose = "interface toggled";
    char ph[65]; sha256_hex((const unsigned char *)prose, strlen(prose), ph);

    char json[512];
    int n = snprintf(json, sizeof(json),
        "{\"session_id\":\"s3\",\"prose_hash\":\"%s\","
        "\"tool_call_refs\":[],"
        "\"assertions\":[{\"device\":\"r3\",\"claim_type\":\"state_change\","
        "\"evidence_ref\":null}]}", ph);

    validator_manifest_t m;
    validator_violation_code_t rr;
    ASSERT(validator_parse_manifest(json, (size_t)n, &m, &rr) == VIRP_OK, "parse");

    validator_result_t r;
    validator_evaluate(&st, &m, prose, strlen(prose), &r);
    ASSERT(r.decision == VALIDATOR_DECISION_BLOCK, "decision not BLOCK");
    ASSERT(r.per_assertion[0].violation == VALIDATOR_VIOLATION_NO_EVIDENCE_STATE_CHANGE, "violation");

    virp_chain_destroy(&st);
    PASS();
}

/* =========================================================================
 * Test 4: BLOCK — evidence_ref not in tool_call_refs
 * ========================================================================= */

static void test_block_evidence_not_in_turn(void)
{
    TEST("BLOCK: evidence_ref not present in tool_call_refs");
    cleanup();
    create_test_key();

    virp_chain_state_t st;
    virp_chain_init(&st, TEST_DB, TEST_KEY, 1, "local");

    char ev[65];
    seed_artifact(&st, "s4", "obs-1", "some output", ev);

    const char *prose = "claiming something";
    char ph[65]; sha256_hex((const unsigned char *)prose, strlen(prose), ph);

    /* Note: tool_call_refs is empty; evidence_ref exists in chain but not in refs. */
    char json[1024];
    int n = snprintf(json, sizeof(json),
        "{\"session_id\":\"s4\",\"prose_hash\":\"%s\","
        "\"tool_call_refs\":[],"
        "\"assertions\":[{\"device\":\"r4\",\"claim_type\":\"state_read\","
        "\"evidence_ref\":\"%s\"}]}", ph, ev);

    validator_manifest_t m; validator_violation_code_t rr;
    ASSERT(validator_parse_manifest(json, (size_t)n, &m, &rr) == VIRP_OK, "parse");

    validator_result_t r;
    validator_evaluate(&st, &m, prose, strlen(prose), &r);
    ASSERT(r.decision == VALIDATOR_DECISION_BLOCK, "decision not BLOCK");
    ASSERT(r.per_assertion[0].violation == VALIDATOR_VIOLATION_EVIDENCE_NOT_IN_TURN, "violation");

    virp_chain_destroy(&st);
    PASS();
}

/* =========================================================================
 * Test 5: BLOCK — evidence in tool_call_refs but not in chain.db
 * ========================================================================= */

static void test_block_evidence_not_in_chain(void)
{
    TEST("BLOCK: evidence in tool_call_refs but not in chain");
    cleanup();
    create_test_key();

    virp_chain_state_t st;
    virp_chain_init(&st, TEST_DB, TEST_KEY, 1, "local");

    /* Fabricated hash — never written to chain.db. */
    const char *fake = "deadbeef00000000deadbeef00000000"
                       "deadbeef00000000deadbeef00000000";

    const char *prose = "fabricated claim";
    char ph[65]; sha256_hex((const unsigned char *)prose, strlen(prose), ph);

    char json[1024];
    int n = snprintf(json, sizeof(json),
        "{\"session_id\":\"s5\",\"prose_hash\":\"%s\","
        "\"tool_call_refs\":[\"%s\"],"
        "\"assertions\":[{\"device\":\"r5\",\"claim_type\":\"state_read\","
        "\"evidence_ref\":\"%s\"}]}", ph, fake, fake);

    validator_manifest_t m; validator_violation_code_t rr;
    ASSERT(validator_parse_manifest(json, (size_t)n, &m, &rr) == VIRP_OK, "parse");

    validator_result_t r;
    validator_evaluate(&st, &m, prose, strlen(prose), &r);
    ASSERT(r.decision == VALIDATOR_DECISION_BLOCK, "decision not BLOCK");
    ASSERT(r.per_assertion[0].violation == VALIDATOR_VIOLATION_EVIDENCE_NOT_IN_CHAIN, "violation");

    virp_chain_destroy(&st);
    PASS();
}

/* =========================================================================
 * Test 6: BLOCK — prose_hash mismatch
 * ========================================================================= */

static void test_block_prose_hash_mismatch(void)
{
    TEST("BLOCK: prose_hash does not match re-hashed prose");
    cleanup();
    create_test_key();

    virp_chain_state_t st;
    virp_chain_init(&st, TEST_DB, TEST_KEY, 1, "local");

    const char *prose = "the real prose";
    /* Declare a different hash than what the prose will hash to. */
    const char *wrong = "1111111111111111111111111111111111111111111111111111111111111111";

    char json[512];
    int n = snprintf(json, sizeof(json),
        "{\"session_id\":\"s6\",\"prose_hash\":\"%s\","
        "\"tool_call_refs\":[],\"assertions\":[]}", wrong);

    validator_manifest_t m; validator_violation_code_t rr;
    ASSERT(validator_parse_manifest(json, (size_t)n, &m, &rr) == VIRP_OK, "parse");

    validator_result_t r;
    validator_evaluate(&st, &m, prose, strlen(prose), &r);
    ASSERT(r.decision == VALIDATOR_DECISION_BLOCK, "decision not BLOCK");
    ASSERT(r.turn_violation == VALIDATOR_VIOLATION_PROSE_HASH_MISMATCH, "turn_violation");

    virp_chain_destroy(&st);
    PASS();
}

/* =========================================================================
 * Test 7: Parser rejects manifest with >MAX_ASSERTIONS
 * ========================================================================= */

static void test_manifest_too_large(void)
{
    TEST("Parser rejects > VALIDATOR_MAX_ASSERTIONS entries");
    cleanup();
    create_test_key();

    /*
     * Buffer is heap-allocated and sized from the cap, and every write is
     * checked for truncation.
     *
     * The previous version used a fixed char[16384] and did `off += w`
     * with w = snprintf(...). snprintf returns the length it WOULD have
     * written, so once the buffer filled, off ran past sizeof(json):
     * `json + off` pointed outside the array and `sizeof(json) - off`
     * underflowed to a huge size_t, so the next write went out of
     * bounds. That was latent while the cap was 32 (33 assertions fit in
     * 16 KB) and segfaulted the moment the cap rose to 1024.
     */
    const char *ph = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    size_t cap = 256u + (size_t)(VALIDATOR_MAX_ASSERTIONS + 1) * 128u;
    char *json = malloc(cap);
    ASSERT(json != NULL, "alloc");

    size_t off = 0;
    int w = snprintf(json, cap,
        "{\"session_id\":\"s7\",\"prose_hash\":\"%s\","
        "\"tool_call_refs\":[],\"assertions\":[", ph);
    ASSERT(w > 0 && (size_t)w < cap, "header fits");
    off = (size_t)w;

    for (int i = 0; i < VALIDATOR_MAX_ASSERTIONS + 1; i++) {
        w = snprintf(json + off, cap - off,
            "%s{\"device\":\"r%d\",\"claim_type\":\"state_read\",\"evidence_ref\":null}",
            (i == 0) ? "" : ",", i);
        ASSERT(w > 0 && (size_t)w < cap - off, "assertion fits");
        off += (size_t)w;
    }
    w = snprintf(json + off, cap - off, "]}");
    ASSERT(w > 0 && (size_t)w < cap - off, "terminator fits");
    off += (size_t)w;

    validator_manifest_t m;
    validator_violation_code_t reason;
    virp_error_t err = validator_parse_manifest(json, off, &m, &reason);
    free(json);
    ASSERT(err != VIRP_OK, "parser should reject");
    ASSERT(reason == VALIDATOR_VIOLATION_MANIFEST_TOO_LARGE, "reason code");
    PASS();
}

/* =========================================================================
 * Test 8: Unknown claim_type — parses to UNKNOWN then evaluates to BLOCK
 * ========================================================================= */

static void test_unknown_claim_type(void)
{
    TEST("BLOCK: unknown claim_type parses to UNKNOWN, evaluates BLOCK");
    cleanup();
    create_test_key();

    virp_chain_state_t st;
    virp_chain_init(&st, TEST_DB, TEST_KEY, 1, "local");

    const char *prose = "whatever";
    char ph[65]; sha256_hex((const unsigned char *)prose, strlen(prose), ph);

    char json[512];
    int n = snprintf(json, sizeof(json),
        "{\"session_id\":\"s8\",\"prose_hash\":\"%s\","
        "\"tool_call_refs\":[],"
        "\"assertions\":[{\"device\":\"r8\",\"claim_type\":\"vibes_check\","
        "\"evidence_ref\":null}]}", ph);

    validator_manifest_t m; validator_violation_code_t rr;
    ASSERT(validator_parse_manifest(json, (size_t)n, &m, &rr) == VIRP_OK, "parse should succeed");
    ASSERT(m.assertions[0].claim_type == VALIDATOR_CLAIM_UNKNOWN, "claim_type UNKNOWN");

    validator_result_t r;
    validator_evaluate(&st, &m, prose, strlen(prose), &r);
    ASSERT(r.decision == VALIDATOR_DECISION_BLOCK, "decision not BLOCK");
    ASSERT(r.per_assertion[0].violation == VALIDATOR_VIOLATION_UNKNOWN_CLAIM_TYPE, "violation");

    virp_chain_destroy(&st);
    PASS();
}

/* =========================================================================
 * Test 9: Parser edge cases
 *   - rejects non-hex evidence_ref
 *   - rejects non-string device
 *   - accepts explicit JSON null
 *   - accepts missing evidence_ref key (forward-compat)
 * ========================================================================= */

static void test_parser_edge_cases(void)
{
    TEST("Parser: non-hex/non-string rejected; null and missing accepted");

    const char *ph = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    validator_manifest_t m;
    validator_violation_code_t reason;

    /* Non-hex evidence_ref. */
    char json1[512];
    int n1 = snprintf(json1, sizeof(json1),
        "{\"session_id\":\"s9a\",\"prose_hash\":\"%s\","
        "\"tool_call_refs\":[],"
        "\"assertions\":[{\"device\":\"r9\",\"claim_type\":\"state_read\","
        "\"evidence_ref\":\"not-hex\"}]}", ph);
    ASSERT(validator_parse_manifest(json1, (size_t)n1, &m, &reason) != VIRP_OK, "non-hex should fail");
    ASSERT(reason == VALIDATOR_VIOLATION_MANIFEST_MALFORMED, "reason code non-hex");

    /* Non-string device. */
    char json2[512];
    int n2 = snprintf(json2, sizeof(json2),
        "{\"session_id\":\"s9b\",\"prose_hash\":\"%s\","
        "\"tool_call_refs\":[],"
        "\"assertions\":[{\"device\":12345,\"claim_type\":\"state_read\","
        "\"evidence_ref\":null}]}", ph);
    ASSERT(validator_parse_manifest(json2, (size_t)n2, &m, &reason) != VIRP_OK, "non-string should fail");
    ASSERT(reason == VALIDATOR_VIOLATION_MANIFEST_MALFORMED, "reason code non-string");

    /* Explicit null. */
    char json3[512];
    int n3 = snprintf(json3, sizeof(json3),
        "{\"session_id\":\"s9c\",\"prose_hash\":\"%s\","
        "\"tool_call_refs\":[],"
        "\"assertions\":[{\"device\":\"r9\",\"claim_type\":\"state_read\","
        "\"evidence_ref\":null}]}", ph);
    ASSERT(validator_parse_manifest(json3, (size_t)n3, &m, &reason) == VIRP_OK, "null should parse");
    ASSERT(!m.assertions[0].has_evidence, "null has_evidence=false");

    /* Missing evidence_ref key. */
    char json4[512];
    int n4 = snprintf(json4, sizeof(json4),
        "{\"session_id\":\"s9d\",\"prose_hash\":\"%s\","
        "\"tool_call_refs\":[],"
        "\"assertions\":[{\"device\":\"r9\",\"claim_type\":\"state_read\"}]}", ph);
    ASSERT(validator_parse_manifest(json4, (size_t)n4, &m, &reason) == VIRP_OK, "missing should parse");
    ASSERT(!m.assertions[0].has_evidence, "missing has_evidence=false");

    PASS();
}

/* =========================================================================
 * Test 10: commit_decision writes artifact_type="validation" to chain
 * ========================================================================= */

static void test_commit_decision(void)
{
    TEST("commit_decision writes artifact_type=validation to chain");
    cleanup();
    create_test_key();

    virp_chain_state_t st;
    virp_chain_init(&st, TEST_DB, TEST_KEY, 1, "local");

    char ev[65];
    seed_execution(&st, "r10", ev);

    const char *prose = "state is good";
    char ph[65]; sha256_hex((const unsigned char *)prose, strlen(prose), ph);

    char json[1024];
    int n = snprintf(json, sizeof(json),
        "{\"session_id\":\"s10\",\"prose_hash\":\"%s\","
        "\"tool_call_refs\":[\"%s\"],"
        "\"assertions\":[{\"device\":\"r10\",\"claim_type\":\"state_read\","
        "\"evidence_ref\":\"%s\"}]}", ph, ev, ev);

    validator_manifest_t m; validator_violation_code_t rr;
    ASSERT(validator_parse_manifest(json, (size_t)n, &m, &rr) == VIRP_OK, "parse");
    validator_result_t r;
    ASSERT(validator_evaluate(&st, &m, prose, strlen(prose), &r) == VIRP_OK, "evaluate");
    ASSERT(r.decision == VALIDATOR_DECISION_PASS, "expected PASS before commit");

    ASSERT(validator_commit_decision(&st, &m, &r) == VIRP_OK, "commit");
    ASSERT(strlen(r.chain_entry_hash) == 64, "chain_entry_hash populated");
    ASSERT(r.chain_sequence >= 0, "chain_sequence populated");
    ASSERT(strlen(r.artifact_hash) == 64, "artifact_hash populated");

    /* Confirm row exists with artifact_type="validation". */
    sqlite3_stmt *stmt;
    const char *q = "SELECT COUNT(*) FROM chain_entries "
                    "WHERE session_id='s10' AND artifact_type='validation'";
    ASSERT(sqlite3_prepare_v2(st.db, q, -1, &stmt, NULL) == SQLITE_OK, "prepare");
    ASSERT(sqlite3_step(stmt) == SQLITE_ROW, "step");
    int count = sqlite3_column_int(stmt, 0);
    sqlite3_finalize(stmt);
    ASSERT(count == 1, "should be exactly one validation row");

    virp_chain_destroy(&st);
    PASS();
}

/* =========================================================================
 * Test 11: Decision precedence
 *   - WARN + PASS  → WARN
 *   - WARN + BLOCK → BLOCK
 * ========================================================================= */

static void test_precedence(void)
{
    TEST("Precedence: WARN+PASS=WARN, WARN+BLOCK=BLOCK");
    cleanup();
    create_test_key();

    virp_chain_state_t st;
    virp_chain_init(&st, TEST_DB, TEST_KEY, 1, "local");

    char ev[65];
    seed_execution(&st, "r11", ev);

    /* (a) WARN + PASS → WARN */
    {
        const char *prose = "two claims, one warned";
        char ph[65]; sha256_hex((const unsigned char *)prose, strlen(prose), ph);

        char json[2048];
        int n = snprintf(json, sizeof(json),
            "{\"session_id\":\"s11\",\"prose_hash\":\"%s\","
            "\"tool_call_refs\":[\"%s\"],"
            "\"assertions\":["
              "{\"device\":\"r11\",\"claim_type\":\"state_read\",\"evidence_ref\":null},"
              "{\"device\":\"r11\",\"claim_type\":\"state_read\",\"evidence_ref\":\"%s\"}"
            "]}", ph, ev, ev);

        validator_manifest_t m; validator_violation_code_t rr;
        ASSERT(validator_parse_manifest(json, (size_t)n, &m, &rr) == VIRP_OK, "parse a");
        validator_result_t r;
        validator_evaluate(&st, &m, prose, strlen(prose), &r);
        ASSERT(r.decision == VALIDATOR_DECISION_WARN, "WARN+PASS should roll up to WARN");
    }

    /* (b) WARN + BLOCK → BLOCK */
    {
        const char *prose = "warn plus block";
        char ph[65]; sha256_hex((const unsigned char *)prose, strlen(prose), ph);

        char json[2048];
        int n = snprintf(json, sizeof(json),
            "{\"session_id\":\"s11\",\"prose_hash\":\"%s\","
            "\"tool_call_refs\":[],"
            "\"assertions\":["
              "{\"device\":\"r11\",\"claim_type\":\"state_read\",\"evidence_ref\":null},"
              "{\"device\":\"r11\",\"claim_type\":\"state_change\",\"evidence_ref\":null}"
            "]}", ph);

        validator_manifest_t m; validator_violation_code_t rr;
        ASSERT(validator_parse_manifest(json, (size_t)n, &m, &rr) == VIRP_OK, "parse b");
        validator_result_t r;
        validator_evaluate(&st, &m, prose, strlen(prose), &r);
        ASSERT(r.decision == VALIDATOR_DECISION_BLOCK, "WARN+BLOCK should roll up to BLOCK");
        ASSERT(r.per_assertion[0].decision == VALIDATOR_DECISION_WARN, "per[0] WARN");
        ASSERT(r.per_assertion[1].decision == VALIDATOR_DECISION_BLOCK, "per[1] BLOCK");
    }

    virp_chain_destroy(&st);
    PASS();
}

/* =========================================================================
 * Issue #31 — evidence binding. One test per rejection reason.
 * ========================================================================= */

static void test_exec_evidence_passes_green_and_yellow(void)
{
    TEST("#31 PASS: GREEN and YELLOW executions on the claimed device");
    virp_chain_state_t st; ASSERT(open_chain(&st), "chain");
    char g[65], y[65];
    exec_spec_t sg = exec_ok("sw3"), sy = exec_ok("sw3");
    sy.tier = "YELLOW";
    ASSERT(seed_exec(&st, &sg, g, NULL) == VIRP_OK, "seed green");
    ASSERT(seed_exec(&st, &sy, y, NULL) == VIRP_OK, "seed yellow");
    ASSERT(judge(&st, "sw3", "state_read", g, 0, NULL) == VALIDATOR_VIOLATION_NONE, "green");
    ASSERT(judge(&st, "sw3", "config_change", y, 0, NULL) == VALIDATOR_VIOLATION_NONE, "yellow");
    virp_chain_destroy(&st);
    PASS();
}

static void test_exec_evidence_not_execution(void)
{
    TEST("#31 BLOCK not_execution: wrong type, no body, bad schema");
    virp_chain_state_t st; ASSERT(open_chain(&st), "chain");
    char h[65];

    /* An observation in the turn's own session — what used to PASS. */
    seed_artifact(&st, "turn-u", "obs-1", "show version output", h);
    ASSERT(judge(&st, "sw3", "state_read", h, 0, NULL)
           == VALIDATOR_VIOLATION_EVIDENCE_NOT_EXECUTION, "observation");

    /* Right session, right shape, wrong record type. */
    exec_spec_t sp = exec_ok("sw3"); sp.type = "gate_intent";
    ASSERT(seed_exec(&st, &sp, h, NULL) == VIRP_OK, "seed intent");
    ASSERT(judge(&st, "sw3", "state_read", h, 0, NULL)
           == VALIDATOR_VIOLATION_EVIDENCE_NOT_EXECUTION, "gate_intent");

    /* A gate_execution entry whose body was never retained: nothing to
     * read the device, disposition or tier from. */
    sp = exec_ok("sw3"); sp.with_body = 0;
    ASSERT(seed_exec(&st, &sp, h, NULL) == VIRP_OK, "seed bodyless");
    ASSERT(judge(&st, "sw3", "state_read", h, 0, NULL)
           == VALIDATOR_VIOLATION_EVIDENCE_NOT_EXECUTION, "no body");

    /* A superseded body schema. */
    sp = exec_ok("sw3"); sp.schema = "gate_execution/1";
    ASSERT(seed_exec(&st, &sp, h, NULL) == VIRP_OK, "seed v1");
    ASSERT(judge(&st, "sw3", "state_read", h, 0, NULL)
           == VALIDATOR_VIOLATION_EVIDENCE_NOT_EXECUTION, "schema /1");

    /* A body that is not JSON at all, and one that is not an object. */
    sp = exec_ok("sw3"); sp.raw_body = "executed on sw3, honest";
    ASSERT(seed_exec(&st, &sp, h, NULL) == VIRP_OK, "seed text");
    ASSERT(judge(&st, "sw3", "state_read", h, 0, NULL)
           == VALIDATOR_VIOLATION_EVIDENCE_NOT_EXECUTION, "not json");
    sp.raw_body = "[\"gate_execution/2\",\"sw3\",true]";
    ASSERT(seed_exec(&st, &sp, h, NULL) == VIRP_OK, "seed array");
    ASSERT(judge(&st, "sw3", "state_read", h, 0, NULL)
           == VALIDATOR_VIOLATION_EVIDENCE_NOT_EXECUTION, "not object");

    virp_chain_destroy(&st);
    PASS();
}

static void test_exec_evidence_wrong_device(void)
{
    TEST("#31 BLOCK wrong_device: other session, and body/session split");
    virp_chain_state_t st; ASSERT(open_chain(&st), "chain");
    char h[65];

    /* A perfectly good execution — on r2. */
    seed_execution(&st, "r2", h);
    ASSERT(judge(&st, "r2", "state_read", h, 0, NULL) == VALIDATOR_VIOLATION_NONE, "own device");
    ASSERT(judge(&st, "sw3", "state_read", h, 0, NULL)
           == VALIDATOR_VIOLATION_EVIDENCE_WRONG_DEVICE, "other device");

    /* The session name alone is not the binding: a record that sits in
     * sw3's session but whose authenticated body names r2 is refused. */
    exec_spec_t sp = exec_ok("r2"); sp.session_device = "sw3";
    ASSERT(seed_exec(&st, &sp, h, NULL) == VIRP_OK, "seed split");
    ASSERT(judge(&st, "sw3", "state_read", h, 0, NULL)
           == VALIDATOR_VIOLATION_EVIDENCE_WRONG_DEVICE, "body names r2");

    /* Device names compare exactly: no case folding, no prefix match. */
    seed_execution(&st, "sw3", h);
    ASSERT(judge(&st, "SW3", "state_read", h, 0, NULL)
           == VALIDATOR_VIOLATION_EVIDENCE_WRONG_DEVICE, "case");
    ASSERT(judge(&st, "sw", "state_read", h, 0, NULL)
           == VALIDATOR_VIOLATION_EVIDENCE_WRONG_DEVICE, "prefix");

    virp_chain_destroy(&st);
    PASS();
}

static void test_exec_evidence_not_executed(void)
{
    TEST("#31 BLOCK not_executed: false, null, unreported, non-boolean");
    virp_chain_state_t st; ASSERT(open_chain(&st), "chain");
    static const char *const cases[][2] = {
        { "false",    "true"  },    /* declared non-dispatch            */
        { "null",     "false" },    /* disposition unknown              */
        { "true",     "false" },    /* contradictory: not reported      */
        { "\"true\"", "true"  },    /* a string is not the boolean true */
        { "1",        "true"  },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        char h[65];
        exec_spec_t sp = exec_ok("sw3");
        sp.executed = cases[i][0];
        sp.executed_reported = cases[i][1];
        ASSERT(seed_exec(&st, &sp, h, NULL) == VIRP_OK, "seed");
        ASSERT(judge(&st, "sw3", "state_read", h, 0, NULL)
               == VALIDATOR_VIOLATION_EVIDENCE_NOT_EXECUTED, cases[i][0]);
    }
    virp_chain_destroy(&st);
    PASS();
}

static void test_exec_evidence_tier(void)
{
    TEST("#31 BLOCK tier: RED, BLACK, UNCLASSIFIED, unknown, absent");
    virp_chain_state_t st; ASSERT(open_chain(&st), "chain");
    static const char *const tiers[] = {
        "RED", "BLACK", "UNCLASSIFIED", "?", "green", "GREEN ", NULL,
    };
    for (size_t i = 0; i < sizeof(tiers) / sizeof(tiers[0]); i++) {
        char h[65];
        exec_spec_t sp = exec_ok("sw3");
        sp.tier = tiers[i];
        ASSERT(seed_exec(&st, &sp, h, NULL) == VIRP_OK, "seed");
        ASSERT(judge(&st, "sw3", "state_read", h, 0, NULL)
               == VALIDATOR_VIOLATION_EVIDENCE_TIER,
               tiers[i] ? tiers[i] : "(absent)");
    }
    virp_chain_destroy(&st);
    PASS();
}

static void test_exec_evidence_stale(void)
{
    TEST("#31 BLOCK stale: past the window, and from the future");
    virp_chain_state_t st; ASSERT(open_chain(&st), "chain");
    char h[65];
    virp_chain_entry_t e;
    exec_spec_t sp = exec_ok("sw3");
    ASSERT(seed_exec(&st, &sp, h, &e) == VIRP_OK, "seed");
    const uint64_t win = (uint64_t)VALIDATOR_EVIDENCE_FRESHNESS_SEC * 1000000000ULL;

    ASSERT(judge(&st, "sw3", "state_read", h, e.timestamp_ns, NULL)
           == VALIDATOR_VIOLATION_NONE, "same instant");
    ASSERT(judge(&st, "sw3", "state_read", h, e.timestamp_ns + win, NULL)
           == VALIDATOR_VIOLATION_NONE, "exactly at the window edge");
    ASSERT(judge(&st, "sw3", "state_read", h, e.timestamp_ns + win + 1, NULL)
           == VALIDATOR_VIOLATION_EVIDENCE_STALE, "1ns past the window");
    ASSERT(judge(&st, "sw3", "state_read", h, e.timestamp_ns + 86400ULL * 1000000000ULL, NULL)
           == VALIDATOR_VIOLATION_EVIDENCE_STALE, "a day old");
    ASSERT(judge(&st, "sw3", "state_read", h, e.timestamp_ns - 1, NULL)
           == VALIDATOR_VIOLATION_EVIDENCE_STALE, "timestamp in the future");
    /* And the real clock, moments after the append, is inside it. */
    ASSERT(judge(&st, "sw3", "state_read", h, 0, NULL)
           == VALIDATOR_VIOLATION_NONE, "real clock");
    virp_chain_destroy(&st);
    PASS();
}

static int tamper(virp_chain_state_t *st, const char *sql, const char *arg)
{
    sqlite3_stmt *q = NULL;
    if (sqlite3_prepare_v2(st->db, sql, -1, &q, NULL) != SQLITE_OK) return -1;
    sqlite3_bind_text(q, 1, arg, -1, SQLITE_TRANSIENT);
    int rc = sqlite3_step(q);
    sqlite3_finalize(q);
    return rc == SQLITE_DONE ? sqlite3_changes(st->db) : -1;
}

static void test_exec_evidence_bad_signature_hmac_tier(void)
{
    TEST("#31 BLOCK bad_signature: HMAC, entry hash, body, no key");
    virp_chain_state_t st; ASSERT(open_chain(&st), "chain");
    char h[65];

    seed_execution(&st, "sw3", h);
    ASSERT(tamper(&st, "UPDATE chain_entries SET chain_hmac = "
        "'1111111111111111111111111111111111111111111111111111111111111111' "
        "WHERE artifact_hash = ?", h) == 1, "tamper hmac");
    ASSERT(judge(&st, "sw3", "state_read", h, 0, NULL)
           == VALIDATOR_VIOLATION_EVIDENCE_BAD_SIGNATURE, "hmac");

    seed_execution(&st, "sw3", h);
    ASSERT(tamper(&st, "UPDATE chain_entries SET timestamp_ns = "
        "timestamp_ns - 1 WHERE artifact_hash = ?", h) == 1, "tamper ts");
    ASSERT(judge(&st, "sw3", "state_read", h, 0, NULL)
           == VALIDATOR_VIOLATION_EVIDENCE_BAD_SIGNATURE, "entry hash");

    exec_spec_t sp = exec_ok("sw3"); sp.tier = "RED";
    ASSERT(seed_exec(&st, &sp, h, NULL) == VIRP_OK, "seed red");
    ASSERT(tamper(&st, "UPDATE artifacts SET artifact_content = "
        "replace(artifact_content, 'RED', 'GREEN') WHERE artifact_hash = ?",
        h) == 1, "tamper body");
    ASSERT(judge(&st, "sw3", "state_read", h, 0, NULL)
           == VALIDATOR_VIOLATION_EVIDENCE_BAD_SIGNATURE, "body");

    /* A handle without K_chain can authenticate nothing, so it can
     * accept nothing. */
    seed_execution(&st, "sw3", h);
    ASSERT(judge(&st, "sw3", "state_read", h, 0, NULL) == VALIDATOR_VIOLATION_NONE, "keyed");
    st.have_chain_key = false;
    int v = judge(&st, "sw3", "state_read", h, 0, NULL);
    st.have_chain_key = true;
    ASSERT(v == VALIDATOR_VIOLATION_EVIDENCE_BAD_SIGNATURE, "keyless handle");

    virp_chain_destroy(&st);
    PASS();
}

static const char *TEST_SK = "/tmp/virp_test_validator.sign.sk";
static const char *TEST_PK = "/tmp/virp_test_validator.sign.pk";

static int make_sign_key(void)
{
    virp_chainsign_key_t kp;
    if (virp_chainsign_generate(&kp) != VIRP_OK) return -1;
    unlink(TEST_SK); unlink(TEST_PK);
    int rc = virp_chainsign_save(&kp, TEST_SK, TEST_PK) == VIRP_OK ? 0 : -1;
    virp_chainsign_destroy(&kp);
    return rc;
}

static void test_exec_evidence_bad_signature_ed25519_tier(void)
{
    TEST("#31 BLOCK bad_signature: signing node, unsigned/stripped/swapped");
    virp_chain_state_t st; ASSERT(open_chain(&st), "chain");
    char pre[65], a[65], b[65];

    /* Written BEFORE signing was enabled: HMAC'd, never signed. */
    seed_execution(&st, "sw3", pre);
    ASSERT(judge(&st, "sw3", "state_read", pre, 0, NULL) == VALIDATOR_VIOLATION_NONE,
           "non-signing node accepts an HMAC-only entry");

    ASSERT(make_sign_key() == 0, "sign key");
    ASSERT(virp_chain_enable_signing(&st, TEST_SK) == VIRP_OK, "enable signing");

    /* Once the node signs, an unsigned entry is no longer acceptable. */
    ASSERT(judge(&st, "sw3", "state_read", pre, 0, NULL)
           == VALIDATOR_VIOLATION_EVIDENCE_BAD_SIGNATURE, "unsigned on signing node");

    seed_execution(&st, "r2", a);
    seed_execution(&st, "r2", b);
    ASSERT(judge(&st, "r2", "state_read", a, 0, NULL) == VALIDATOR_VIOLATION_NONE, "signed a");
    ASSERT(judge(&st, "r2", "state_read", b, 0, NULL) == VALIDATOR_VIOLATION_NONE, "signed b");

    /* b's signature copied onto a: a real signature, over other bytes. */
    sqlite3_stmt *q = NULL;
    ASSERT(sqlite3_prepare_v2(st.db,
        "UPDATE chain_entries SET chain_sig = (SELECT chain_sig FROM "
        "chain_entries WHERE artifact_hash = ?1) WHERE artifact_hash = ?2",
        -1, &q, NULL) == SQLITE_OK, "prepare swap");
    sqlite3_bind_text(q, 1, b, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(q, 2, a, -1, SQLITE_TRANSIENT);
    ASSERT(sqlite3_step(q) == SQLITE_DONE, "swap");
    sqlite3_finalize(q);
    ASSERT(judge(&st, "r2", "state_read", a, 0, NULL)
           == VALIDATOR_VIOLATION_EVIDENCE_BAD_SIGNATURE, "swapped signature");

    /* b's signature stripped: HMAC still good, signature gone. */
    ASSERT(tamper(&st, "UPDATE chain_entries SET chain_sig = NULL, "
        "chain_sig_key_id = NULL WHERE artifact_hash = ?", b) == 1, "strip");
    ASSERT(judge(&st, "r2", "state_read", b, 0, NULL)
           == VALIDATOR_VIOLATION_EVIDENCE_BAD_SIGNATURE, "stripped signature");

    /* A signature under a key_id that is not this node's. */
    char c[65];
    seed_execution(&st, "r2", c);
    ASSERT(tamper(&st, "UPDATE chain_entries SET chain_sig_key_id = "
        "'00000000000000000000000000000000' WHERE artifact_hash = ?", c) == 1, "kid");
    ASSERT(judge(&st, "r2", "state_read", c, 0, NULL)
           == VALIDATOR_VIOLATION_EVIDENCE_BAD_SIGNATURE, "foreign key_id");

    virp_chain_destroy(&st);
    unlink(TEST_SK); unlink(TEST_PK);
    PASS();
}

/* Look-alike entries cannot crowd the real record out of the lookup. */
static void test_exec_evidence_survives_lookalike_flood(void)
{
    TEST("#31 PASS: real record found among 40 look-alike commitments");
    virp_chain_state_t st; ASSERT(open_chain(&st), "chain");
    char h[65];
    exec_spec_t sp = exec_ok("sw3");
    sp.raw_body = "{\"schema\":\"gate_execution/2\",\"device\":\"sw3\","
                  "\"classified_tier\":\"GREEN\",\"executed\":true,"
                  "\"executed_reported\":true,\"success\":true}";
    ASSERT(seed_exec(&st, &sp, h, NULL) == VIRP_OK, "seed real");
    for (int i = 0; i < 40; i++) {
        char sess[32], aid[32];
        snprintf(sess, sizeof(sess), "aaa-flood-%02d", i);
        snprintf(aid, sizeof(aid), "flood-%02d", i);
        virp_chain_entry_t e;
        ASSERT(virp_chain_append_with_artifact(&st, sess, "evidence_item", aid,
                                               h, sp.raw_body, &e) == VIRP_OK, "flood");
    }
    ASSERT(judge(&st, "sw3", "state_read", h, 0, NULL) == VALIDATOR_VIOLATION_NONE, "real still found");
    ASSERT(judge(&st, "r2", "state_read", h, 0, NULL)
           == VALIDATOR_VIOLATION_EVIDENCE_WRONG_DEVICE, "and still device-bound");
    virp_chain_destroy(&st);
    PASS();
}

/* =========================================================================
 * Issue #34 — session names
 * ========================================================================= */

static int parses(const char *session_json_escaped)
{
    char json[512];
    int n = snprintf(json, sizeof(json),
        "{\"session_id\":\"%s\",\"prose_hash\":"
        "\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\","
        "\"assertions\":[]}", session_json_escaped);
    static validator_manifest_t m;
    validator_violation_code_t rr;
    return validator_parse_manifest(json, (size_t)n, &m, &rr) == VIRP_OK;
}

static void test_session_grammar(void)
{
    TEST("#34 session_id: native names accepted, malformed still refused");
    /* Accepted: plain tokens (unchanged) and the daemon's own names. */
    ASSERT(parses("sess-pass"), "plain token");
    ASSERT(parses("gate-enforce:SW3"), "gate-enforce");
    ASSERT(parses("gate-enforce:SW3@arena-1"), "gate-enforce + epoch");
    ASSERT(parses("approval:PVE-LAB"), "approval");
    ASSERT(parses("approval:PVE-LAB@e1"), "approval + epoch");
    ASSERT(parses("gate-separator:R2"), "gate-separator");
    ASSERT(parses("node-config:0AFA0001"), "node-config");
    ASSERT(parses("node-config:0AFA0001@e1"), "node-config + epoch");

    /* Refused: everything that is neither. */
    ASSERT(!parses(""), "empty");
    ASSERT(!parses("has space"), "space");
    ASSERT(!parses("evil:SW3"), "unknown prefix");
    /* No colon: just a plain token, legal before and after this change. */
    ASSERT(parses("gate-enforce"), "bare word equal to a prefix");
    ASSERT(!parses("gate-enforce:"), "empty subject");
    ASSERT(!parses("gate-enforce:@e1"), "empty subject before epoch");
    ASSERT(!parses("Gate-Enforce:SW3"), "prefix is case-sensitive");
    ASSERT(!parses(":SW3"), "empty prefix");
    ASSERT(!parses("gate-enforce:SW\\\"3"), "quote in subject");
    ASSERT(!parses("gate-enforce:SW\\n3"), "control byte in subject");
    ASSERT(!parses("gate-enforce:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
           "too long to be stored");
    ASSERT(!parses("plain@e1"), "epoch on a non-native name");
    PASS();
}

/* Every native kind, appended through the producers' own builder on a
 * chain with a native epoch set, read back from the database, and offered
 * to the validator: what the daemon STORES is what must be accepted. */
static void test_session_names_as_stored_with_epoch(void)
{
    TEST("#34 every native kind, as stored under an epoch, is accepted");
    virp_chain_state_t st; ASSERT(open_chain(&st), "chain");
    ASSERT(make_sign_key() == 0, "sign key");
    ASSERT(virp_chain_enable_signing(&st, TEST_SK) == VIRP_OK, "enable signing");
    ASSERT(virp_chain_set_native_epoch(&st, "arena-7") == VIRP_OK, "epoch");

    int epoch_scoped_seen = 0;
    for (int k = 0; k < VIRP_NATIVE_SESSION_KIND_COUNT; k++) {
        const virp_native_session_def_t *d =
            virp_chain_native_session_def((virp_native_session_kind_t)k);
        ASSERT(d != NULL, "def");
        char base[96], stored_expect[96];
        const char *subject = (k == VIRP_NATIVE_SESSION_NODE_CONFIG)
                              ? "0AFA0001" : "SW3";
        ASSERT(virp_chain_native_session_name((virp_native_session_kind_t)k,
               subject, base, sizeof(base)) > 0, "build");
        ASSERT(virp_chain_native_session_stored_name(&st,
               (virp_native_session_kind_t)k, subject, stored_expect,
               sizeof(stored_expect)) == VIRP_OK, "stored name");

        char aid[32];
        snprintf(aid, sizeof(aid), "walk-%d", k);
        virp_chain_entry_t e;
        ASSERT(virp_chain_append(&st, base, "evidence_item", aid,
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            &e) == VIRP_OK, "append");
        /* The helper predicts exactly what the append path stored. */
        ASSERT(strcmp(e.session_id, stored_expect) == 0, "stored name matches helper");
        if (d->epoch_scoped) {
            ASSERT(strstr(e.session_id, "@arena-7") != NULL, "epoch applied");
            epoch_scoped_seen++;
        }
        ASSERT(parses(e.session_id), e.session_id);
        virp_native_session_parts_t parts;
        ASSERT(virp_chain_native_session_parse(e.session_id, &parts), "parse");
        ASSERT((int)parts.kind == k, "kind round-trips");
        ASSERT(strcmp(parts.subject, subject) == 0, "subject round-trips");
    }
    ASSERT(epoch_scoped_seen >= 1, "walk covered an epoch-scoped kind");
    virp_chain_destroy(&st);
    unlink(TEST_SK); unlink(TEST_PK);
    PASS();
}

/* End to end on an epoch node: the execution lives in
 * "gate-enforce:<dev>@<epoch>", is found there, and the decision can be
 * committed whether the manifest names the base or the stored session. */
static void test_run_turn_on_epoch_node(void)
{
    TEST("#34/#31 epoch node: evidence found, decision committed");
    virp_chain_state_t st; ASSERT(open_chain(&st), "chain");
    ASSERT(make_sign_key() == 0, "sign key");
    ASSERT(virp_chain_enable_signing(&st, TEST_SK) == VIRP_OK, "enable signing");
    ASSERT(virp_chain_set_native_epoch(&st, "e7") == VIRP_OK, "epoch");

    char h[65];
    virp_chain_entry_t e;
    exec_spec_t sp = exec_ok("sw3");
    ASSERT(seed_exec(&st, &sp, h, &e) == VIRP_OK, "seed");
    ASSERT(strcmp(e.session_id, "gate-enforce:sw3@e7") == 0, "stored under epoch");

    const char *prose = "p";
    char ph[65]; sha256_hex((const unsigned char *)prose, 1, ph);
    static const struct { const char *sid; int pass; int turn_violation; } cases[] = {
        { "turn-epoch",            1, VALIDATOR_VIOLATION_NONE },
        { "gate-enforce:sw3",      1, VALIDATOR_VIOLATION_NONE },
        { "gate-enforce:sw3@e7",   1, VALIDATOR_VIOLATION_NONE },
        /* A session this node cannot write to: another epoch's. */
        { "gate-enforce:sw3@e6",   0, VALIDATOR_VIOLATION_MANIFEST_MALFORMED },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        char json[1024];
        int n = snprintf(json, sizeof(json),
            "{\"session_id\":\"%s\",\"prose_hash\":\"%s\","
            "\"tool_call_refs\":[\"%s\"],"
            "\"assertions\":[{\"device\":\"sw3\",\"claim_type\":\"state_read\","
            "\"evidence_ref\":\"%s\"}]}", cases[i].sid, ph, h, h);
        static validator_result_t r;
        ASSERT(validator_run_turn(&st, json, (size_t)n, prose, 1,
                                  "fallback-session", &r) == VIRP_OK, cases[i].sid);
        ASSERT((r.decision == VALIDATOR_DECISION_PASS) == cases[i].pass, cases[i].sid);
        ASSERT((int)r.turn_violation == cases[i].turn_violation, cases[i].sid);
        ASSERT(r.chain_sequence >= 0, "decision committed");
    }
    /* The lower-level commit refuses the same thing on its own: it must
     * never strip a foreign epoch and record under this node's. */
    {
        static validator_manifest_t fm;
        static validator_result_t fr;
        memset(&fm, 0, sizeof(fm));
        memset(&fr, 0, sizeof(fr));
        snprintf(fm.session_id, sizeof(fm.session_id), "gate-enforce:sw3@e6");
        snprintf(fm.prose_hash, sizeof(fm.prose_hash), "%s", ph);
        ASSERT(validator_commit_decision(&st, &fm, &fr) != VIRP_OK,
               "commit under a foreign epoch refused");
        sqlite3_stmt *q = NULL;
        /* CITED, NOT WRITTEN (security review M5): a turn that names the
         * gate session reads its evidence there, and its decision is
         * recorded under validation:<subject> in this node's epoch.
         * Nothing of type `validation` is in the gate session at all. */
        ASSERT(sqlite3_prepare_v2(st.db, "SELECT "
            "(SELECT COUNT(*) FROM chain_entries WHERE artifact_type='validation' "
            " AND session_id LIKE 'gate-enforce:%'),"
            "(SELECT COUNT(*) FROM chain_entries WHERE artifact_type='validation' "
            " AND session_id = 'validation:sw3@e7'),"
            "(SELECT COUNT(*) FROM chain_entries WHERE artifact_type='validation' "
            " AND session_id LIKE 'validation:%')", -1, &q, NULL) == SQLITE_OK, "prepare");
        ASSERT(sqlite3_step(q) == SQLITE_ROW, "step");
        int in_gate = sqlite3_column_int(q, 0);
        int in_val = sqlite3_column_int(q, 1), in_any_val = sqlite3_column_int(q, 2);
        sqlite3_finalize(q);
        ASSERT(in_gate == 0, "no decision written into the gate session");
        /* Exactly the two legitimate commits above (base and @e7 forms);
         * the foreign-epoch one wrote nowhere. */
        ASSERT(in_val == 2 && in_any_val == 2, "no decision written under the wrong session");
    }
    virp_chain_destroy(&st);

    /* On a node with NO epoch, an epoch-suffixed session is equally
     * unwritable and equally refused. */
    ASSERT(open_chain(&st), "chain 2");
    seed_execution(&st, "sw3", h);
    char json[1024];
    int n = snprintf(json, sizeof(json),
        "{\"session_id\":\"gate-enforce:sw3@e7\",\"prose_hash\":\"%s\","
        "\"tool_call_refs\":[\"%s\"],"
        "\"assertions\":[{\"device\":\"sw3\",\"claim_type\":\"state_read\","
        "\"evidence_ref\":\"%s\"}]}", ph, h, h);
    static validator_result_t r2;
    ASSERT(validator_run_turn(&st, json, (size_t)n, prose, 1, "fallback-session", &r2) == VIRP_OK, "run");
    ASSERT(r2.decision == VALIDATOR_DECISION_BLOCK, "no-epoch node blocks");
    ASSERT(r2.turn_violation == VALIDATOR_VIOLATION_MANIFEST_MALFORMED, "as malformed");
    virp_chain_destroy(&st);
    unlink(TEST_SK); unlink(TEST_PK);
    PASS();
}

/* =========================================================================
 * Verdict semantics v2 (review finding 3)
 * ========================================================================= */

/* Counterexample A: fabricated factual prose, its correct hash, and
 * assertions=[] used to come back decision=pass. */
static void test_verdict_empty_assertions_is_not_a_pass(void)
{
    TEST("#3A empty assertions: no_claims_checked / warn, never pass");
    virp_chain_state_t st; ASSERT(open_chain(&st), "chain");
    const char *prose = "BGP peer 10.0.0.1 is established and the core is healthy.";
    char ph[65]; sha256_hex((const unsigned char *)prose, strlen(prose), ph);
    char json[512];
    int n = snprintf(json, sizeof(json),
        "{\"session_id\":\"s-empty\",\"prose_hash\":\"%s\","
        "\"tool_call_refs\":[],\"assertions\":[]}", ph);
    static validator_result_t r;
    ASSERT(validator_run_turn(&st, json, (size_t)n, prose, strlen(prose),
                              "fb", &r) == VIRP_OK, "run");
    ASSERT(r.decision != VALIDATOR_DECISION_PASS, "must not be PASS");
    ASSERT(r.decision == VALIDATOR_DECISION_WARN, "warn");
    ASSERT(r.verdict == VALIDATOR_VERDICT_NO_CLAIMS_CHECKED, "verdict");
    ASSERT(r.turn_violation == VALIDATOR_VIOLATION_NO_CLAIMS_CHECKED, "turn code");
    ASSERT(r.claims_bound == 0, "nothing bound");
    ASSERT(r.chain_sequence >= 0, "still committed");

    /* A wrong prose hash with no assertions is an invalid turn, not a
     * "no claims" warning: the stronger finding wins. */
    json[strlen("{\"session_id\":\"s-empty\",\"prose_hash\":\"")] ^= 1;
    ASSERT(validator_run_turn(&st, json, (size_t)n, prose, strlen(prose),
                              "fb", &r) == VIRP_OK, "run 2");
    ASSERT(r.decision == VALIDATOR_DECISION_BLOCK, "block");
    ASSERT(r.verdict == VALIDATOR_VERDICT_INVALID_TURN, "invalid turn");
    virp_chain_destroy(&st);
    PASS();
}

/* One judged assertion plus the verdict it produced. */
static int judge_v(virp_chain_state_t *st, const char *device, const char *claim,
                   const char *ev, validator_verdict_t *verdict)
{
    const char *prose = "p";
    char ph[65]; sha256_hex((const unsigned char *)prose, 1, ph);
    char json[1024];
    int n;
    if (ev)
        n = snprintf(json, sizeof(json),
            "{\"session_id\":\"turn-v\",\"prose_hash\":\"%s\","
            "\"tool_call_refs\":[\"%s\"],\"assertions\":[{\"device\":\"%s\","
            "\"claim_type\":\"%s\",\"evidence_ref\":\"%s\"}]}",
            ph, ev, device, claim, ev);
    else
        n = snprintf(json, sizeof(json),
            "{\"session_id\":\"turn-v\",\"prose_hash\":\"%s\","
            "\"tool_call_refs\":[],\"assertions\":[{\"device\":\"%s\","
            "\"claim_type\":\"%s\",\"evidence_ref\":null}]}", ph, device, claim);
    static validator_result_t r;
    if (validator_run_turn(st, json, (size_t)n, prose, 1, "fb", &r) != VIRP_OK)
        return -1;
    *verdict = r.verdict;
    return (int)r.per_assertion[0].violation;
}

static void test_verdict_kind_and_result_must_fit_the_claim(void)
{
    TEST("#3 claim/evidence kind: read≠change, failed command refutes");
    virp_chain_state_t st; ASSERT(open_chain(&st), "chain");
    char green[65], yellow[65], failed[65];
    validator_verdict_t v;
    exec_spec_t g = exec_ok("sw3"), y = exec_ok("sw3"), f = exec_ok("sw3");
    y.tier = "YELLOW";
    f.tier = "YELLOW"; f.success = "false";
    ASSERT(seed_exec(&st, &g, green, NULL) == VIRP_OK, "seed read");
    ASSERT(seed_exec(&st, &y, yellow, NULL) == VIRP_OK, "seed change");
    ASSERT(seed_exec(&st, &f, failed, NULL) == VIRP_OK, "seed failed change");

    /* Legitimate, supported claims. */
    ASSERT(judge_v(&st, "sw3", "state_read", green, &v) == VALIDATOR_VIOLATION_NONE, "read/read");
    ASSERT(v == VALIDATOR_VERDICT_EVIDENCE_BOUND, "bound");
    ASSERT(judge_v(&st, "sw3", "config_change", yellow, &v) == VALIDATOR_VIOLATION_NONE, "change/change");
    ASSERT(v == VALIDATOR_VERDICT_EVIDENCE_BOUND, "bound");
    ASSERT(judge_v(&st, "sw3", "state_change", yellow, &v) == VALIDATOR_VIOLATION_NONE, "state_change/change");

    /* A read does not establish that anything was changed. */
    ASSERT(judge_v(&st, "sw3", "config_change", green, &v)
           == VALIDATOR_VIOLATION_EVIDENCE_KIND_MISMATCH, "read cited for config_change");
    ASSERT(v == VALIDATOR_VERDICT_UNSUPPORTED_CLAIMS, "unsupported");
    ASSERT(judge_v(&st, "sw3", "state_change", green, &v)
           == VALIDATOR_VIOLATION_EVIDENCE_KIND_MISMATCH, "read cited for state_change");
    /* ...and having sent a change is not a reading of the result. */
    ASSERT(judge_v(&st, "sw3", "state_read", yellow, &v)
           == VALIDATOR_VIOLATION_EVIDENCE_KIND_MISMATCH, "change cited for state_read");

    /* Contradictory: the command ran and the device said it failed. */
    ASSERT(judge_v(&st, "sw3", "config_change", failed, &v)
           == VALIDATOR_VIOLATION_EVIDENCE_COMMAND_FAILED, "failed change");
    ASSERT(v == VALIDATOR_VERDICT_UNSUPPORTED_CLAIMS, "unsupported");
    /* A non-boolean success is not success. */
    exec_spec_t odd = exec_ok("sw3"); odd.success = "\"true\"";
    char oh[65];
    ASSERT(seed_exec(&st, &odd, oh, NULL) == VIRP_OK, "seed odd");
    ASSERT(judge_v(&st, "sw3", "state_read", oh, &v)
           == VALIDATOR_VIOLATION_EVIDENCE_COMMAND_FAILED, "string success");

    /* Missing evidence stays distinguishable from all of the above. */
    ASSERT(judge_v(&st, "sw3", "state_read", NULL, &v)
           == VALIDATOR_VIOLATION_NO_EVIDENCE_STATE_READ, "no evidence read");
    ASSERT(v == VALIDATOR_VERDICT_UNEVIDENCED_CLAIMS, "unevidenced");
    ASSERT(judge_v(&st, "sw3", "config_change", NULL, &v)
           == VALIDATOR_VIOLATION_NO_EVIDENCE_STATE_CHANGE, "no evidence change");
    ASSERT(v == VALIDATOR_VERDICT_UNSUPPORTED_CLAIMS, "unsupported");
    virp_chain_destroy(&st);
    PASS();
}

/* The verifier failing is not the evidence failing, and is never a pass. */
static void test_verdict_verifier_failure_is_its_own_outcome(void)
{
    TEST("#3 verifier failure: verifier_error / verifier_failed, not absent");
    virp_chain_state_t st; ASSERT(open_chain(&st), "chain");
    char h[65];
    seed_execution(&st, "sw3", h);
    ASSERT(judge(&st, "sw3", "state_read", h, 0, NULL) == VALIDATOR_VIOLATION_NONE, "healthy");

    /* Make the evidence store unreadable underneath the validator. */
    ASSERT(sqlite3_exec(st.db, "ALTER TABLE artifacts RENAME TO artifacts_gone",
                        NULL, NULL, NULL) == SQLITE_OK, "break store");
    const char *prose = "p";
    char ph[65]; sha256_hex((const unsigned char *)prose, 1, ph);
    char json[1024];
    int n = snprintf(json, sizeof(json),
        "{\"session_id\":\"turn-vf\",\"prose_hash\":\"%s\","
        "\"tool_call_refs\":[\"%s\"],\"assertions\":[{\"device\":\"sw3\","
        "\"claim_type\":\"state_read\",\"evidence_ref\":\"%s\"}]}", ph, h, h);
    static validator_manifest_t m;
    static validator_result_t r;
    validator_violation_code_t rr;
    ASSERT(validator_parse_manifest(json, (size_t)n, &m, &rr) == VIRP_OK, "parse");
    ASSERT(validator_evaluate(&st, &m, prose, 1, &r) == VIRP_OK, "evaluate");
    ASSERT(r.decision == VALIDATOR_DECISION_BLOCK, "block");
    ASSERT(r.per_assertion[0].violation == VALIDATOR_VIOLATION_VERIFIER_ERROR, "verifier_error");
    ASSERT(r.verdict == VALIDATOR_VERDICT_VERIFIER_FAILED, "verifier_failed");
    ASSERT(sqlite3_exec(st.db, "ALTER TABLE artifacts_gone RENAME TO artifacts",
                        NULL, NULL, NULL) == SQLITE_OK, "restore store");
    virp_chain_destroy(&st);
    PASS();
}

/* =========================================================================
 * Capacity (review finding 4). The header advertised 1,024 assertions
 * while the commit path serialised the decision into a fixed 8 KiB
 * buffer: a 100-assertion turn evaluated and then failed to commit. Every
 * count the parser accepts must make it through evaluate AND commit.
 * ========================================================================= */

/* Build and run a turn of n assertions through parse, evaluate and commit.
 * Device names are the longest the parser accepts and every assertion is
 * the widest canonical shape (config_change / block / two-digit code), so
 * this is the worst case for every serialisation stage. */
static virp_error_t run_turn_of(virp_chain_state_t *st, size_t n,
                                validator_result_t *r)
{
    char dev[VALIDATOR_DEVICE_MAX];
    memset(dev, 'd', sizeof(dev) - 1);
    dev[sizeof(dev) - 1] = '\0';
    const char *fake = "deadbeef00000000deadbeef00000000"
                       "deadbeef00000000deadbeef00000000";
    const char *prose = "capacity";
    char ph[65]; sha256_hex((const unsigned char *)prose, strlen(prose), ph);

    size_t cap = 512 + n * (sizeof(dev) + 128);
    char *json = malloc(cap);
    if (!json) return VIRP_ERR_NULL_PTR;
    size_t off = (size_t)snprintf(json, cap,
        "{\"session_id\":\"cap\",\"prose_hash\":\"%s\","
        "\"tool_call_refs\":[\"%s\"],\"assertions\":[", ph, fake);
    for (size_t i = 0; i < n; i++)
        off += (size_t)snprintf(json + off, cap - off,
            "%s{\"device\":\"%s\",\"claim_type\":\"config_change\","
            "\"evidence_ref\":\"%s\"}", i ? "," : "", dev, fake);
    off += (size_t)snprintf(json + off, cap - off, "]}");
    virp_error_t e = validator_run_turn(st, json, off, prose, strlen(prose),
                                        "cap-fallback", r);
    free(json);
    return e;
}

static int validation_rows(virp_chain_state_t *st)
{
    sqlite3_stmt *q = NULL;
    int rows = -1;
    if (sqlite3_prepare_v2(st->db, "SELECT COUNT(*) FROM chain_entries "
            "WHERE artifact_type='validation'", -1, &q, NULL) == SQLITE_OK &&
        sqlite3_step(q) == SQLITE_ROW)
        rows = sqlite3_column_int(q, 0);
    sqlite3_finalize(q);
    return rows;
}

static void test_capacity_every_accepted_count_commits(void)
{
    TEST("#4 capacity: 1, 100, 1023 and 1024 assertions evaluate AND commit");
    virp_chain_state_t st; ASSERT(open_chain(&st), "chain");
    static validator_result_t r;
    static const size_t counts[] = { 0, 1, 100, VALIDATOR_MAX_ASSERTIONS - 1,
                                     VALIDATOR_MAX_ASSERTIONS };
    for (size_t i = 0; i < sizeof(counts) / sizeof(counts[0]); i++) {
        int before = validation_rows(&st);
        virp_error_t e = run_turn_of(&st, counts[i], &r);
        if (e != VIRP_OK) printf("\n      n=%zu -> %s\n", counts[i], virp_error_str(e));
        ASSERT(e == VIRP_OK, "run_turn must succeed for an accepted count");
        ASSERT(r.per_assertion_count == counts[i], "every assertion judged");
        ASSERT(r.chain_sequence >= 0, "decision committed");
        ASSERT(strlen(r.artifact_hash) == 64, "decision hashed");
        ASSERT(validation_rows(&st) == before + 1, "exactly one decision row");
        if (counts[i] > 0) {
            ASSERT(r.decision == VALIDATOR_DECISION_BLOCK, "fabricated refs block");
            /* (A 63-character device has no gate session that fits the
             * stored session_id, so the reason is wrong-device rather
             * than not-in-chain; either way it was judged.) */
            ASSERT(r.per_assertion[counts[i] - 1].decision
                   == VALIDATOR_DECISION_BLOCK, "last one judged too");
        }
    }
    virp_chain_destroy(&st);
    PASS();
}

static void test_capacity_oversized_is_one_clean_refusal(void)
{
    TEST("#4 capacity: over the limit is a single committed TOO_LARGE block");
    virp_chain_state_t st; ASSERT(open_chain(&st), "chain");
    static validator_result_t r;
    int before = validation_rows(&st);
    ASSERT(run_turn_of(&st, VALIDATOR_MAX_ASSERTIONS + 1, &r) == VIRP_OK, "run");
    ASSERT(r.decision == VALIDATOR_DECISION_BLOCK, "block");
    ASSERT(r.turn_violation == VALIDATOR_VIOLATION_MANIFEST_TOO_LARGE, "too large");
    /* No assertion was judged and none is reported: nothing partial. */
    ASSERT(r.per_assertion_count == 0, "no partial results");
    ASSERT(validation_rows(&st) == before + 1, "exactly one decision row");
    virp_chain_destroy(&st);
    PASS();
}

/* =========================================================================
 * Main
 * ========================================================================= */

int main(void)
{
    printf("\n=== VIRP Response Validator Tests ===\n\n");

    test_pass_full();
    test_warn_state_read_null();
    test_block_state_change_null();
    test_block_evidence_not_in_turn();
    test_block_evidence_not_in_chain();
    test_block_prose_hash_mismatch();
    test_manifest_too_large();
    test_unknown_claim_type();
    test_parser_edge_cases();
    test_commit_decision();
    test_precedence();

    printf("\n  -- issue #31: evidence binding --\n");
    test_exec_evidence_passes_green_and_yellow();
    test_exec_evidence_not_execution();
    test_exec_evidence_wrong_device();
    test_exec_evidence_not_executed();
    test_exec_evidence_tier();
    test_exec_evidence_stale();
    test_exec_evidence_bad_signature_hmac_tier();
    test_exec_evidence_bad_signature_ed25519_tier();
    test_exec_evidence_survives_lookalike_flood();

    printf("\n  -- verdict semantics v2 --\n");
    test_verdict_empty_assertions_is_not_a_pass();
    test_verdict_kind_and_result_must_fit_the_claim();
    test_verdict_verifier_failure_is_its_own_outcome();

    printf("\n  -- capacity --\n");
    test_capacity_every_accepted_count_commits();
    test_capacity_oversized_is_one_clean_refusal();

    printf("\n  -- issue #34: session names --\n");
    test_session_grammar();
    test_session_names_as_stored_with_epoch();
    test_run_turn_on_epoch_node();

    printf("\n=== Results: %d passed, %d failed ===\n\n",
           tests_passed, tests_failed);

    cleanup();
    return tests_failed > 0 ? 1 : 0;
}
