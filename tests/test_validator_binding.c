/*
 * Copyright (c) 2026 Third Level IT LLC. All rights reserved.
 * VIRP — validate_turn evidence binding (GitHub issues #34 and #31)
 *
 * Every case here drives the REAL daemon code over its REAL socket: a
 * chain-enabled O-Node with two mock devices is started in-process, a
 * command is executed through the gate (which mints the gate_intent /
 * gate_execution records exactly as production does), evidence is
 * appended through the external chain_append action, and the turn is
 * judged through the validate_turn action. Nothing is seeded behind the
 * daemon's back, so a result here is a result about the shipped paths.
 *
 * Reuses the test_onode.c harness (TEST / RUN_TEST / ASSERT_* and the
 * small hashing and base64 helpers) the same way test_onode_security.c
 * does. ASSERT_EQ evaluates its first argument twice, so every call with
 * a side effect is made once into a variable and the variable asserted.
 */
#define main onode_full_suite_main
#include "test_onode.c"
#undef main

#include "virp_validator.h"
#include "cJSON.h"

#define VB_DEV_A   "SW3"        /* the device real evidence is about   */
#define VB_DEV_B   "R2"         /* a different device, never executed  */
#define VB_NODE_ID 0x00000B1Du

static onode_state_t vb_state;
static pthread_t     vb_thread_id;
static char          vb_dir[64];
static char          vb_sock[96];
static char          vb_db[96];
static char          vb_key[96];

static void *vb_thread(void *arg)
{
    (void)arg;
    onode_start(&vb_state);
    return NULL;
}

/* A chain-enabled daemon in the compiled-in default posture (ENFORCE,
 * evidence required), in its own private directory so no other clone's
 * /tmp/virp-* files can collide with it. Returns 0 on success. */
static int vb_start(void)
{
    snprintf(vb_dir, sizeof(vb_dir), "/tmp/virp-vb-XXXXXX");
    if (!mkdtemp(vb_dir)) return -1;
    snprintf(vb_sock, sizeof(vb_sock), "%s/onode.sock", vb_dir);
    snprintf(vb_db,   sizeof(vb_db),   "%s/chain.db",   vb_dir);
    snprintf(vb_key,  sizeof(vb_key),  "%s/chain.key",  vb_dir);

    virp_signing_key_t ck;
    if (virp_key_generate(&ck, VIRP_KEY_TYPE_CHAIN) != VIRP_OK) return -1;
    if (virp_key_save_file(&ck, vb_key) != VIRP_OK) return -1;
    virp_key_destroy(&ck);

    if (onode_init(&vb_state, VB_NODE_ID, NULL, vb_sock) != VIRP_OK)
        return -1;
    vb_state.ctx = virp_context_new();
    if (!vb_state.ctx) return -1;
    vb_state.gate_default_mode = GATE_MODE_ENFORCE;
    vb_state.gate_max_tier = VIRP_TIER_GREEN;

    char approvals[128], registry[128];
    snprintf(approvals, sizeof(approvals), "%s/approvals", vb_dir);
    snprintf(registry,  sizeof(registry),  "%s/no-registry", vb_dir);
    if (onode_setup_chain_and_approvals(&vb_state, VB_NODE_ID, vb_db, vb_key,
                                        approvals, registry) != VIRP_OK)
        return -1;
    if (!vb_state.chain_enabled) return -1;

    static const struct { const char *name; const char *ip; uint32_t node; }
    devs[] = {
        { VB_DEV_A, "10.0.0.3", 0x03030303u },
        { VB_DEV_B, "10.0.0.2", 0x02020202u },
    };
    for (size_t i = 0; i < sizeof(devs) / sizeof(devs[0]); i++) {
        virp_device_t dev;
        memset(&dev, 0, sizeof(dev));
        snprintf(dev.hostname, sizeof(dev.hostname), "%s", devs[i].name);
        snprintf(dev.host, sizeof(dev.host), "%s", devs[i].ip);
        dev.port = 22;
        dev.vendor = VIRP_VENDOR_MOCK;
        dev.node_id = devs[i].node;
        dev.enabled = true;
        if (onode_add_device(&vb_state, &dev) != VIRP_OK) return -1;
    }

    if (pthread_create(&vb_thread_id, NULL, vb_thread, NULL) != 0) return -1;
    usleep(200000);
    return 0;
}

static void vb_stop(void)
{
    onode_shutdown(&vb_state);
    pthread_join(vb_thread_id, NULL);
    virp_context_t *ctx = vb_state.ctx;
    onode_destroy(&vb_state);
    virp_context_destroy(ctx);

    char p[128];
    unlink(vb_sock);
    unlink(vb_db);
    snprintf(p, sizeof(p), "%s-wal", vb_db); unlink(p);
    snprintf(p, sizeof(p), "%s-shm", vb_db); unlink(p);
    unlink(vb_key);
    snprintf(p, sizeof(p), "%s/approvals", vb_dir); rmdir(p);
    rmdir(vb_dir);
}

/* One framed request/response against the vb daemon. Returns the number
 * of response payload bytes, or -1. */
static ssize_t vb_request(const char *json, uint8_t *resp, size_t resp_cap)
{
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", vb_sock);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        close(fd);
        return -1;
    }
    size_t json_len = strlen(json);
    uint32_t frame_len = htonl((uint32_t)(1 + json_len));
    uint8_t version = VIRP_FRAME_VERSION;
    if (send(fd, &frame_len, 4, 0) != 4 ||
        send(fd, &version, 1, 0) != 1 ||
        send(fd, json, json_len, 0) != (ssize_t)json_len) {
        close(fd);
        return -1;
    }

    uint32_t net_rlen;
    if (recv(fd, &net_rlen, 4, MSG_WAITALL) != 4) { close(fd); return -1; }
    uint32_t rlen = ntohl(net_rlen);
    if (rlen > resp_cap) { close(fd); return -1; }
    size_t got = 0;
    while (got < rlen) {
        ssize_t n = recv(fd, resp + got, rlen - got, 0);
        if (n <= 0) break;
        got += (size_t)n;
    }
    close(fd);
    return (ssize_t)got;
}

/* Execute `command` on `device` through the gate. On success the signed
 * observation the caller received is left in obs/olen. */
static int vb_execute(const char *device, const char *command,
                      uint8_t *obs, size_t cap, size_t *olen)
{
    char json[512];
    snprintf(json, sizeof(json),
             "{\"action\":\"execute\",\"device\":\"%s\",\"command\":\"%s\"}",
             device, command);
    ssize_t n = vb_request(json, obs, cap);
    if (n <= (ssize_t)VIRP_HEADER_SIZE) return -1;
    *olen = (size_t)n;
    return 0;
}

/* The artifact_hash of the newest entry of `type` in `session`, read the
 * way an evidence reader would: straight from chain.db. 0 on success. */
static int vb_latest_hash(const char *session, const char *type,
                          char out[65])
{
    sqlite3 *db = NULL;
    if (sqlite3_open_v2(vb_db, &db, SQLITE_OPEN_READONLY, NULL) != SQLITE_OK) {
        sqlite3_close(db);
        return -1;
    }
    sqlite3_stmt *st = NULL;
    int rc = -1;
    if (sqlite3_prepare_v2(db,
            "SELECT artifact_hash FROM chain_entries "
            "WHERE session_id = ? AND artifact_type = ? "
            "ORDER BY sequence DESC LIMIT 1", -1, &st, NULL) == SQLITE_OK) {
        sqlite3_bind_text(st, 1, session, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(st, 2, type, -1, SQLITE_TRANSIENT);
        if (sqlite3_step(st) == SQLITE_ROW) {
            snprintf(out, 65, "%s", (const char *)sqlite3_column_text(st, 0));
            rc = 0;
        }
    }
    sqlite3_finalize(st);
    sqlite3_close(db);
    return rc;
}

/* External chain_append, as any socket client would issue it. Returns the
 * response length: 4 is a framed error, more is an accepted append. */
/* Entries of `type` in exactly `session` (stored name). -1 on error. */
static int vb_count_in(const char *session, const char *type)
{
    sqlite3 *db = NULL;
    int rows = -1;
    if (sqlite3_open_v2(vb_db, &db, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK) {
        sqlite3_stmt *st = NULL;
        if (sqlite3_prepare_v2(db, "SELECT COUNT(*) FROM chain_entries WHERE "
                "session_id = ? AND artifact_type = ?", -1, &st, NULL) == SQLITE_OK) {
            sqlite3_bind_text(st, 1, session, -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(st, 2, type, -1, SQLITE_TRANSIENT);
            if (sqlite3_step(st) == SQLITE_ROW) rows = sqlite3_column_int(st, 0);
        }
        sqlite3_finalize(st);
    }
    sqlite3_close(db);
    return rows;
}

static ssize_t vb_append(const char *session, const char *type,
                         const char *aid, const char *hash,
                         const char *content)
{
    static char json[16384];
    cJSON *o = cJSON_CreateObject();
    cJSON_AddStringToObject(o, "action", "chain_append");
    cJSON_AddStringToObject(o, "session_id", session);
    cJSON_AddStringToObject(o, "artifact_type", type);
    cJSON_AddStringToObject(o, "artifact_id", aid);
    cJSON_AddStringToObject(o, "artifact_hash", hash);
    cJSON_AddStringToObject(o, "artifact_content", content);
    char *s = cJSON_PrintUnformatted(o);
    cJSON_Delete(o);
    snprintf(json, sizeof(json), "%s", s);
    free(s);
    uint8_t resp[VIRP_MAX_MESSAGE_SIZE];
    return vb_request(json, resp, sizeof(resp));
}

typedef struct {
    int  ok;                 /* 1 = a signed decision came back and parsed */
    char decision[8];        /* "pass" / "warn" / "block"                  */
    int  turn_violation;
    int  n_assertions;
    char a_decision[4][8];
    int  a_violation[4];
} vb_verdict_t;

typedef struct {
    const char *device;
    const char *claim_type;
    const char *evidence_ref;
} vb_claim_t;

/* Issue validate_turn for a manifest of n claims and decode the signed
 * decision. The observation's O-Key signature is checked, so a decision
 * this helper reports is one the daemon actually signed. */
static void vb_validate_n(const char *request_session,
                          const char *manifest_session,
                          const vb_claim_t *claims, int n_claims,
                          vb_verdict_t *v)
{
    memset(v, 0, sizeof(*v));
    const char *prose = "validate_turn binding test prose";
    char ph[65];
    gr_sha256_hex(prose, ph);

    cJSON *root = cJSON_CreateObject();
    cJSON_AddStringToObject(root, "action", "validate_turn");
    cJSON_AddStringToObject(root, "session_id", request_session);
    cJSON_AddStringToObject(root, "prose", prose);
    cJSON *m = cJSON_AddObjectToObject(root, "manifest");
    cJSON_AddStringToObject(m, "session_id", manifest_session);
    cJSON_AddStringToObject(m, "prose_hash", ph);
    cJSON *refs = cJSON_AddArrayToObject(m, "tool_call_refs");
    cJSON *as = cJSON_AddArrayToObject(m, "assertions");
    for (int i = 0; i < n_claims; i++) {
        cJSON_AddItemToArray(refs, cJSON_CreateString(claims[i].evidence_ref));
        cJSON *a = cJSON_CreateObject();
        cJSON_AddStringToObject(a, "device", claims[i].device);
        cJSON_AddStringToObject(a, "claim_type", claims[i].claim_type);
        cJSON_AddStringToObject(a, "evidence_ref", claims[i].evidence_ref);
        cJSON_AddItemToArray(as, a);
    }
    char *json = cJSON_PrintUnformatted(root);
    cJSON_Delete(root);

    uint8_t resp[VIRP_MAX_MESSAGE_SIZE];
    ssize_t n = vb_request(json, resp, sizeof(resp));
    free(json);
    if (n < (ssize_t)(VIRP_HEADER_SIZE + 4)) return;

    virp_header_t hdr;
    if (virp_validate_message(resp, (size_t)n, &vb_state.okey, &hdr) != VIRP_OK)
        return;
    const uint8_t *payload = resp + VIRP_HEADER_SIZE;
    if (payload[0] != VIRP_OBS_VALIDATION_DECISION) return;
    size_t blen = ((size_t)payload[2] << 8) | payload[3];
    if (VIRP_HEADER_SIZE + 4 + blen > (size_t)n) return;

    cJSON *d = cJSON_ParseWithLength((const char *)payload + 4, blen);
    if (!d) return;
    const cJSON *dec = cJSON_GetObjectItemCaseSensitive(d, "decision");
    const cJSON *tv  = cJSON_GetObjectItemCaseSensitive(d, "turn_violation");
    const cJSON *arr = cJSON_GetObjectItemCaseSensitive(d, "assertions");
    if (cJSON_IsString(dec) && cJSON_IsNumber(tv) && cJSON_IsArray(arr)) {
        snprintf(v->decision, sizeof(v->decision), "%s", dec->valuestring);
        v->turn_violation = tv->valueint;
        const cJSON *it;
        cJSON_ArrayForEach(it, arr) {
            if (v->n_assertions >= 4) break;
            const cJSON *ad = cJSON_GetObjectItemCaseSensitive(it, "decision");
            const cJSON *av = cJSON_GetObjectItemCaseSensitive(it, "violation");
            if (cJSON_IsString(ad) && cJSON_IsNumber(av)) {
                snprintf(v->a_decision[v->n_assertions],
                         sizeof(v->a_decision[0]), "%s", ad->valuestring);
                v->a_violation[v->n_assertions] = av->valueint;
                v->n_assertions++;
            }
        }
        v->ok = 1;
    }
    cJSON_Delete(d);
}

static void vb_validate(const char *request_session, const char *manifest_session,
                        const char *device, const char *claim_type,
                        const char *evidence_ref, vb_verdict_t *v)
{
    vb_claim_t c = { device, claim_type, evidence_ref };
    vb_validate_n(request_session, manifest_session, &c, 1, v);
}

static void vb_show(const char *label, const vb_verdict_t *v)
{
    printf("\n      %s: ok=%d decision=%s turn_violation=%d", label, v->ok,
           v->decision, v->turn_violation);
    for (int i = 0; i < v->n_assertions; i++)
        printf(" a[%d]=%s/%d", i, v->a_decision[i], v->a_violation[i]);
    printf("\n  %-60s", "");
}

/* 1 iff the verdict is a clean single-assertion PASS. */
static int vb_is_pass(const vb_verdict_t *v)
{
    return v->ok && strcmp(v->decision, "pass") == 0 &&
           v->turn_violation == VALIDATOR_VIOLATION_NONE &&
           v->n_assertions == 1 &&
           v->a_violation[0] == VALIDATOR_VIOLATION_NONE;
}

/* 1 iff the verdict is a BLOCK whose single assertion carries exactly
 * `code` and the turn itself was well-formed. The reason is the point:
 * a block for the wrong reason is a different bug, not a pass. */
static int vb_is_block_with(const vb_verdict_t *v, int code)
{
    return v->ok && strcmp(v->decision, "block") == 0 &&
           v->turn_violation == VALIDATOR_VIOLATION_NONE &&
           v->n_assertions == 1 &&
           strcmp(v->a_decision[0], "block") == 0 &&
           v->a_violation[0] == code;
}

/* Run `command` on `device` and return the artifact_hash of the
 * gate_execution record the daemon minted for it. */
static int vb_exec_record(const char *device, const char *command,
                          char hash[65])
{
    uint8_t obs[VIRP_MAX_MESSAGE_SIZE];
    size_t olen = 0;
    char session[96];
    char before[65] = "", after[65] = "";
    snprintf(session, sizeof(session), "gate-enforce:%s", device);
    vb_latest_hash(session, "gate_execution", before);
    (void)vb_execute(device, command, obs, sizeof(obs), &olen);
    if (vb_latest_hash(session, "gate_execution", after) != 0) return -1;
    if (strcmp(before, after) == 0) return -1;      /* nothing new minted */
    memcpy(hash, after, 65);
    return 0;
}

/* Run a real GREEN read on VB_DEV_A and return the artifact_hash of the
 * gate_execution record the daemon minted for it. */
static int vb_real_execution(char hash[65], uint8_t *obs, size_t cap,
                             size_t *olen)
{
    if (vb_execute(VB_DEV_A, "show version", obs, cap, olen) != 0) return -1;
    return vb_latest_hash("gate-enforce:" VB_DEV_A, "gate_execution", hash);
}

/* Tamper with the live chain database the way someone with file access
 * but no key would. Returns the number of rows changed, or -1. */
static int vb_tamper(const char *sql, const char *arg)
{
    sqlite3 *db = NULL;
    if (sqlite3_open(vb_db, &db) != SQLITE_OK) { sqlite3_close(db); return -1; }
    sqlite3_busy_timeout(db, 2000);
    sqlite3_stmt *st = NULL;
    int changed = -1;
    if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) == SQLITE_OK) {
        sqlite3_bind_text(st, 1, arg, -1, SQLITE_TRANSIENT);
        if (sqlite3_step(st) == SQLITE_DONE) changed = sqlite3_changes(db);
    }
    sqlite3_finalize(st);
    sqlite3_close(db);
    return changed;
}

/* =========================================================================
 * #34 — a manifest citing a REAL execution record must be acceptable.
 *
 * The daemon chains every execution in "gate-enforce:<device>". A manifest
 * that points at that record has to name that session, and the turn must
 * come back PASS.
 * ========================================================================= */
TEST(test_34_real_execution_evidence_passes)
{
    uint8_t obs[VIRP_MAX_MESSAGE_SIZE];
    size_t olen = 0;
    char ev[65];
    int rc = vb_real_execution(ev, obs, sizeof(obs), &olen);
    ASSERT_EQ(rc, 0);

    int in_gate_before = vb_count_in("gate-enforce:" VB_DEV_A, "validation");
    int in_val_before  = vb_count_in("validation:" VB_DEV_A, "validation");

    vb_verdict_t v;
    vb_validate("gate-enforce:" VB_DEV_A, "gate-enforce:" VB_DEV_A,
                VB_DEV_A, "state_read", ev, &v);
    vb_show("real gate_execution cited", &v);
    ASSERT_EQ(v.ok, 1);
    /* Named separately so the failure says WHICH way it went wrong. */
    int malformed = (v.turn_violation == VALIDATOR_VIOLATION_MANIFEST_MALFORMED);
    ASSERT_EQ(malformed, 0);
    int passed = vb_is_pass(&v);
    ASSERT_EQ(passed, 1);

    /* CITED, NOT WRITTEN (security review M5). The turn named the gate
     * session and its evidence was read from there; the decision itself
     * was recorded under validation:<device>, and the gate session — the
     * daemon's own record of what it executed — gained nothing. */
    int in_gate_after = vb_count_in("gate-enforce:" VB_DEV_A, "validation");
    int in_val_after  = vb_count_in("validation:" VB_DEV_A, "validation");
    ASSERT_EQ(in_gate_before, 0);
    ASSERT_EQ(in_gate_after, 0);
    ASSERT_EQ(in_val_after, in_val_before + 1);
    /* ...and a client cannot append to that session either. */
    ssize_t vn = vb_append("validation:" VB_DEV_A, "evidence_item",
                           "note-in-validation-session", ev, "{}");
    int val_refused = (vn == 4);
    ASSERT_EQ(val_refused, 1);
}

/* Does the validator's manifest parser accept `session` as a session_id?
 * Asked through the real parser with an otherwise minimal manifest. */
static int vb_parser_accepts(const char *session)
{
    char ph[65];
    gr_sha256_hex("x", ph);
    cJSON *m = cJSON_CreateObject();
    cJSON_AddStringToObject(m, "session_id", session);
    cJSON_AddStringToObject(m, "prose_hash", ph);
    cJSON_AddArrayToObject(m, "assertions");
    char *json = cJSON_PrintUnformatted(m);
    cJSON_Delete(m);
    static validator_manifest_t mf;
    validator_violation_code_t reason;
    virp_error_t e = validator_parse_manifest(json, strlen(json), &mf, &reason);
    free(json);
    return e == VIRP_OK;
}

/* #34 — the grammar is DERIVED from the producers. Every kind in the
 * native session table, built by the same function the daemon's
 * producers call, with and without an epoch suffix, must be accepted. A
 * kind added to the table without the validator following fails here. */
TEST(test_34_every_native_session_kind_is_accepted)
{
    static const char *const subjects[] = {
        "SW3", "PVE-LAB", "core.sw_1", "0AFA0001", "WIFI_SMALL",
    };
    static const char *const epochs[] = { "", "e1", "arena-2026-11-29" };
    int kinds_walked = 0;

    for (int k = 0; k < VIRP_NATIVE_SESSION_KIND_COUNT; k++) {
        const virp_native_session_def_t *d =
            virp_chain_native_session_def((virp_native_session_kind_t)k);
        int have_def = (d != NULL);
        ASSERT_EQ(have_def, 1);
        kinds_walked++;
        for (size_t s = 0; s < sizeof(subjects) / sizeof(subjects[0]); s++) {
            for (size_t e = 0; e < sizeof(epochs) / sizeof(epochs[0]); e++) {
                if (epochs[e][0] && !d->epoch_scoped) continue;
                char base[96], name[128];
                int n = virp_chain_native_session_name(
                            (virp_native_session_kind_t)k, subjects[s],
                            base, sizeof(base));
                int built = (n > 0 && n < (int)sizeof(base));
                ASSERT_EQ(built, 1);
                snprintf(name, sizeof(name), "%s%s%s", base,
                         epochs[e][0] ? "@" : "", epochs[e]);
                if (strlen(name) >= 64) continue;   /* cannot be stored */
                int accepted = vb_parser_accepts(name);
                if (!accepted)
                    printf("\n      REJECTED daemon session name: %s\n", name);
                ASSERT_EQ(accepted, 1);
            }
        }
    }
    ASSERT_EQ(kinds_walked, VIRP_NATIVE_SESSION_KIND_COUNT);
}

/* #34 — and the same question asked of a LIVE daemon rather than of the
 * table: drive the gate down its distinct paths, then take every
 * session_id the daemon actually wrote to chain.db and require the
 * validator to accept each one. This is the check that would catch a
 * producer that bypassed the table. */
TEST(test_34_every_session_a_live_daemon_wrote_is_accepted)
{
    uint8_t obs[VIRP_MAX_MESSAGE_SIZE];
    size_t olen = 0;
    (void)vb_execute(VB_DEV_A, "show version", obs, sizeof(obs), &olen);
    (void)vb_execute(VB_DEV_A, "reload now", obs, sizeof(obs), &olen);
    (void)vb_execute(VB_DEV_B, "show version ; reload", obs, sizeof(obs), &olen);

    sqlite3 *db = NULL;
    int opened = (sqlite3_open_v2(vb_db, &db, SQLITE_OPEN_READONLY, NULL)
                  == SQLITE_OK);
    ASSERT_EQ(opened, 1);
    sqlite3_stmt *st = NULL;
    sqlite3_prepare_v2(db, "SELECT DISTINCT session_id FROM chain_entries "
                           "ORDER BY session_id", -1, &st, NULL);
    int total = 0, rejected = 0, saw_enforce = 0, saw_separator = 0;
    while (sqlite3_step(st) == SQLITE_ROW) {
        const char *sid = (const char *)sqlite3_column_text(st, 0);
        total++;
        if (strncmp(sid, "gate-enforce:", 13) == 0) saw_enforce = 1;
        if (strncmp(sid, "gate-separator:", 15) == 0) saw_separator = 1;
        if (!vb_parser_accepts(sid)) {
            rejected++;
            printf("\n      REJECTED live session name: %s", sid);
        }
    }
    sqlite3_finalize(st);
    sqlite3_close(db);
    printf("\n      %d distinct live session(s), %d rejected\n  %-60s",
           total, rejected, "");
    /* Not vacuous: the paths driven above really produced their sessions. */
    ASSERT_EQ(saw_enforce, 1);
    ASSERT_EQ(saw_separator, 1);
    ASSERT_EQ(rejected, 0);
}

/* =========================================================================
 * #31 — the accept side. Evidence is found in the claimed device's own
 * gate session whatever session the TURN is recorded under, so one turn
 * can cite two devices.
 * ========================================================================= */
TEST(test_31_real_execution_passes_from_a_turn_session)
{
    char ev[65];
    int rc = vb_exec_record(VB_DEV_A, "show version", ev);
    ASSERT_EQ(rc, 0);
    vb_verdict_t v;
    vb_validate("turn-ok", "turn-ok", VB_DEV_A, "state_read", ev, &v);
    vb_show("turn session, device evidence", &v);
    int passed = vb_is_pass(&v);
    ASSERT_EQ(passed, 1);
}

TEST(test_31_one_turn_two_devices_each_with_own_execution_passes)
{
    char ea[65], eb[65];
    int ra = vb_exec_record(VB_DEV_A, "show version", ea);
    int rb = vb_exec_record(VB_DEV_B, "show version", eb);
    ASSERT_EQ(ra, 0);
    ASSERT_EQ(rb, 0);
    vb_claim_t c[2] = {
        { VB_DEV_A, "state_read", ea },
        { VB_DEV_B, "state_read", eb },
    };
    vb_verdict_t v;
    vb_validate_n("turn-two", "turn-two", c, 2, &v);
    vb_show("two devices", &v);
    ASSERT_EQ(v.ok, 1);
    int passed = (strcmp(v.decision, "pass") == 0 && v.n_assertions == 2 &&
                  v.a_violation[0] == 0 && v.a_violation[1] == 0);
    ASSERT_EQ(passed, 1);

    /* ...and swapping the two refs is two wrong-device blocks. */
    vb_claim_t x[2] = {
        { VB_DEV_A, "state_read", eb },
        { VB_DEV_B, "state_read", ea },
    };
    vb_validate_n("turn-two", "turn-two", x, 2, &v);
    vb_show("two devices, refs swapped", &v);
    int both_wrong = (v.ok && strcmp(v.decision, "block") == 0 &&
                      v.n_assertions == 2 &&
                      v.a_violation[0] == VALIDATOR_VIOLATION_EVIDENCE_WRONG_DEVICE &&
                      v.a_violation[1] == VALIDATOR_VIOLATION_EVIDENCE_WRONG_DEVICE);
    ASSERT_EQ(both_wrong, 1);
}

TEST(test_31_yellow_execution_passes)
{
    virp_trust_tier_t saved = vb_state.gate_max_tier;
    vb_state.gate_max_tier = VIRP_TIER_YELLOW;
    char ev[65], failed[65];
    /* The mock driver does not implement this command and reports
     * failure: a change that RAN and FAILED is evidence against the
     * claim, with its own code. */
    int rf = vb_exec_record(VB_DEV_A, "clear counters", failed);
    /* The same command, accepted by the device. */
    virp_driver_mock_set_output("SW3#clear counters\ncounters cleared");
    int rc = vb_exec_record(VB_DEV_A, "clear counters", ev);
    virp_driver_mock_set_output(NULL);
    vb_state.gate_max_tier = saved;
    ASSERT_EQ(rf, 0);
    ASSERT_EQ(rc, 0);
    vb_verdict_t v;
    vb_validate("turn-yellow", "turn-yellow", VB_DEV_A, "state_change", ev, &v);
    vb_show("YELLOW execution", &v);
    int passed = vb_is_pass(&v);
    ASSERT_EQ(passed, 1);

    vb_validate("turn-yellow", "turn-yellow", VB_DEV_A, "state_change", failed, &v);
    vb_show("YELLOW execution the device failed", &v);
    int refuted = vb_is_block_with(&v, VALIDATOR_VIOLATION_EVIDENCE_COMMAND_FAILED);
    ASSERT_EQ(refuted, 1);

    /* Kind: the successful change is not a reading of state, and a read
     * is not evidence of a change. */
    vb_validate("turn-yellow", "turn-yellow", VB_DEV_A, "state_read", ev, &v);
    int k1 = vb_is_block_with(&v, VALIDATOR_VIOLATION_EVIDENCE_KIND_MISMATCH);
    ASSERT_EQ(k1, 1);
    char read_ev[65];
    int rr = vb_exec_record(VB_DEV_A, "show version", read_ev);
    ASSERT_EQ(rr, 0);
    vb_validate("turn-yellow", "turn-yellow", VB_DEV_A, "config_change", read_ev, &v);
    vb_show("read cited for config_change", &v);
    int k2 = vb_is_block_with(&v, VALIDATOR_VIOLATION_EVIDENCE_KIND_MISMATCH);
    ASSERT_EQ(k2, 1);
}

/* Review counterexample A, through the socket: fabricated factual prose
 * with a correct hash and assertions=[] must not come back "pass", and
 * the signed response must say what was and was not established. */
TEST(test_3a_empty_assertions_is_no_claims_checked_not_pass)
{
    const char *prose = "The core switch is healthy and BGP is established.";
    char ph[65];
    gr_sha256_hex(prose, ph);
    char json[1024];
    snprintf(json, sizeof(json),
        "{\"action\":\"validate_turn\",\"session_id\":\"turn-3a\","
        "\"prose\":\"%s\",\"manifest\":{\"session_id\":\"turn-3a\","
        "\"prose_hash\":\"%s\",\"tool_call_refs\":[],\"assertions\":[]}}",
        prose, ph);
    static uint8_t resp[VIRP_MAX_MESSAGE_SIZE];
    ssize_t rn = vb_request(json, resp, sizeof(resp));
    int got = (rn > (ssize_t)(VIRP_HEADER_SIZE + 4));
    ASSERT_EQ(got, 1);
    virp_header_t hdr;
    virp_error_t ve = virp_validate_message(resp, (size_t)rn, &vb_state.okey, &hdr);
    ASSERT_EQ(ve, VIRP_OK);
    const uint8_t *payload = resp + VIRP_HEADER_SIZE;
    size_t blen = ((size_t)payload[2] << 8) | payload[3];
    cJSON *d = cJSON_ParseWithLength((const char *)payload + 4, blen);
    int parsed = (d != NULL);
    ASSERT_EQ(parsed, 1);
    const cJSON *dec = cJSON_GetObjectItemCaseSensitive(d, "decision");
    const cJSON *ver = cJSON_GetObjectItemCaseSensitive(d, "verdict");
    const cJSON *vv  = cJSON_GetObjectItemCaseSensitive(d, "verdict_version");
    const cJSON *pv  = cJSON_GetObjectItemCaseSensitive(d, "prose_verified");
    const cJSON *tv  = cJSON_GetObjectItemCaseSensitive(d, "turn_violation");
    const cJSON *cc  = cJSON_GetObjectItemCaseSensitive(d, "claims_checked");
    const cJSON *gu  = cJSON_GetObjectItemCaseSensitive(d, "guarantee");
    int not_pass = cJSON_IsString(dec) && strcmp(dec->valuestring, "pass") != 0;
    int is_warn  = cJSON_IsString(dec) && strcmp(dec->valuestring, "warn") == 0;
    int verdict_ok = cJSON_IsString(ver) &&
                     strcmp(ver->valuestring, "no_claims_checked") == 0;
    int version_ok = cJSON_IsNumber(vv) && vv->valueint == VALIDATOR_VERDICT_VERSION;
    int prose_false = cJSON_IsFalse(pv);
    int code_ok = cJSON_IsNumber(tv) &&
                  tv->valueint == VALIDATOR_VIOLATION_NO_CLAIMS_CHECKED;
    int zero_checked = cJSON_IsNumber(cc) && cc->valueint == 0;
    int scope_ok = cJSON_IsString(gu) &&
                   strcmp(gu->valuestring, "evidence_binding_only") == 0;
    cJSON_Delete(d);
    ASSERT_EQ(not_pass, 1);
    ASSERT_EQ(is_warn, 1);
    ASSERT_EQ(verdict_ok, 1);
    ASSERT_EQ(version_ok, 1);
    ASSERT_EQ(prose_false, 1);
    ASSERT_EQ(code_ok, 1);
    ASSERT_EQ(zero_checked, 1);
    ASSERT_EQ(scope_ok, 1);
}

/* =========================================================================
 * #31a — evidence that merely EXISTS is not evidence.
 *
 * A socket client appends an unsigned evidence_item it wrote itself, then
 * cites it for a config_change. Nothing executed; the turn must BLOCK,
 * and say that what was cited is not an execution.
 * ========================================================================= */
TEST(test_31a_self_written_unsigned_evidence_blocks)
{
    const char *body =
        "{\"note\":\"" VB_DEV_A " running-config changed\",\"signed\":false}";
    char h[65];
    gr_sha256_hex(body, h);
    ssize_t an = vb_append("turn-31a", "evidence_item", "note-31a", h, body);
    int appended = (an > 4);
    ASSERT_EQ(appended, 1);     /* precondition: the daemon accepted it */

    vb_verdict_t v;
    vb_validate("turn-31a", "turn-31a", VB_DEV_A, "config_change", h, &v);
    vb_show("unsigned evidence_item cited", &v);
    ASSERT_EQ(v.ok, 1);
    int blocked = vb_is_block_with(&v, VALIDATOR_VIOLATION_EVIDENCE_NOT_EXECUTION);
    ASSERT_EQ(blocked, 1);
}

/* The same self-written note, but planted INSIDE the device's own gate
 * session — chain_append does not reserve that namespace. Being in the
 * right session is not enough: it is still not a gate_execution, and a
 * client cannot mint one (the type is daemon-reserved). */
TEST(test_31a_self_written_evidence_in_device_session_blocks)
{
    const char *body = "{\"schema\":\"gate_execution/2\",\"device\":\""
                       VB_DEV_A "\",\"executed\":true,\"executed_reported\":"
                       "true,\"classified_tier\":\"GREEN\"}";
    char h[65];
    gr_sha256_hex(body, h);

    /* A forged gate_execution is refused outright... */
    ssize_t fn = vb_append("gate-enforce:" VB_DEV_A, "gate_execution",
                           "gateexec-forged", h, body);
    int forged_refused = (fn == 4);
    ASSERT_EQ(forged_refused, 1);

    /* ...and so is an ALLOWED type carrying that body: a client cannot
     * write into the device's gate session at all (security review M5).
     * Before M5 this append landed, and the validator had to tell the
     * look-alike from a real execution by its type. */
    int before = vb_count_in("gate-enforce:" VB_DEV_A, "evidence_item");
    ssize_t an = vb_append("gate-enforce:" VB_DEV_A, "evidence_item",
                           "note-in-gate-session", h, body);
    int refused = (an == 4);
    ASSERT_EQ(refused, 1);
    int after = vb_count_in("gate-enforce:" VB_DEV_A, "evidence_item");
    ASSERT_EQ(before, 0);
    ASSERT_EQ(after, 0);

    /* Citing the hash therefore resolves to nothing, and blocks. */
    vb_verdict_t v;
    vb_validate("turn-31a2", "turn-31a2", VB_DEV_A, "config_change", h, &v);
    vb_show("look-alike body refused from the device session", &v);
    ASSERT_EQ(v.ok, 1);
    int blocked = (strcmp(v.decision, "block") == 0);
    ASSERT_EQ(blocked, 1);
    int passed = vb_is_pass(&v);
    ASSERT_EQ(passed, 0);
}

/* The daemon's own non-execution records are not executions either: the
 * pre-dispatch intent, and the rejection of a refused command. */
TEST(test_31a_gate_intent_and_rejection_are_not_executions)
{
    uint8_t obs[VIRP_MAX_MESSAGE_SIZE];
    size_t olen = 0;
    char ih[65], rh[65];
    (void)vb_execute(VB_DEV_A, "show version", obs, sizeof(obs), &olen);
    int gi = vb_latest_hash("gate-enforce:" VB_DEV_A, "gate_intent", ih);
    ASSERT_EQ(gi, 0);
    (void)vb_execute(VB_DEV_A, "reload now", obs, sizeof(obs), &olen);
    int gr = vb_latest_hash("gate-enforce:" VB_DEV_A, "gate_rejection", rh);
    ASSERT_EQ(gr, 0);

    vb_verdict_t v;
    vb_validate("turn-intent", "turn-intent", VB_DEV_A, "state_read", ih, &v);
    vb_show("gate_intent cited", &v);
    int b1 = vb_is_block_with(&v, VALIDATOR_VIOLATION_EVIDENCE_NOT_EXECUTION);
    ASSERT_EQ(b1, 1);

    vb_validate("turn-rej", "turn-rej", VB_DEV_A, "state_change", rh, &v);
    vb_show("gate_rejection cited", &v);
    int b2 = vb_is_block_with(&v, VALIDATOR_VIOLATION_EVIDENCE_NOT_EXECUTION);
    ASSERT_EQ(b2, 1);
}

/* =========================================================================
 * #31b — evidence about device B cannot back a claim about device A.
 *
 * Form 1 (Snow's table row 3): the signed observation returned for a read
 * of SW3 is registered, legitimately, in the client's own session and then
 * cited for a state_change on R2. The signature is real, but a registered
 * observation is not the gate's record of an execution. Must BLOCK.
 * ========================================================================= */
TEST(test_31b_other_device_signed_observation_blocks)
{
    uint8_t obs[VIRP_MAX_MESSAGE_SIZE];
    size_t olen = 0;
    char unused[65];
    int rc = vb_real_execution(unused, obs, sizeof(obs), &olen);
    ASSERT_EQ(rc, 0);

    char h[65];
    ca_sha256_hex_bin(obs, olen, h);
    static char body[2 * VIRP_MAX_MESSAGE_SIZE];
    ca_b64_body(obs, olen, body, sizeof(body));
    ssize_t an = vb_append("turn-31b", "observation", "obs-31b", h, body);
    int appended = (an > 4);
    ASSERT_EQ(appended, 1);     /* precondition: GATE 3 accepted the signature */

    vb_verdict_t v;
    vb_validate("turn-31b", "turn-31b", VB_DEV_B, "state_change", h, &v);
    vb_show(VB_DEV_A " observation cited for " VB_DEV_B, &v);
    ASSERT_EQ(v.ok, 1);
    int blocked = vb_is_block_with(&v, VALIDATOR_VIOLATION_EVIDENCE_NOT_EXECUTION);
    ASSERT_EQ(blocked, 1);
}

/* Form 2, the literal one: the execution record in SW3's own
 * gate-enforce session cited for a claim about R2. It must be refused
 * BECAUSE the device is wrong — an assertion-scoped rejection with its
 * own reason — not because the manifest failed to parse. */
TEST(test_31b_other_device_gate_session_blocks_per_assertion)
{
    uint8_t obs[VIRP_MAX_MESSAGE_SIZE];
    size_t olen = 0;
    char ev[65];
    int rc = vb_real_execution(ev, obs, sizeof(obs), &olen);
    ASSERT_EQ(rc, 0);

    vb_verdict_t v;
    vb_validate("gate-enforce:" VB_DEV_A, "gate-enforce:" VB_DEV_A,
                VB_DEV_B, "state_read", ev, &v);
    vb_show(VB_DEV_A " gate_execution cited for " VB_DEV_B, &v);
    ASSERT_EQ(v.ok, 1);
    int blocked = vb_is_block_with(&v, VALIDATOR_VIOLATION_EVIDENCE_WRONG_DEVICE);
    ASSERT_EQ(blocked, 1);
}

/* =========================================================================
 * #31 — a record of an execution that did not (provably) happen.
 * ========================================================================= */
TEST(test_31_declared_refusal_is_not_executed)
{
    virp_driver_mock_set_declared_refusal("SW3#show version\nrefused by driver");
    char ev[65];
    int rc = vb_exec_record(VB_DEV_A, "show version", ev);
    virp_driver_mock_set_declared_refusal(NULL);
    ASSERT_EQ(rc, 0);
    vb_verdict_t v;
    vb_validate("turn-refused", "turn-refused", VB_DEV_A, "state_read", ev, &v);
    vb_show("declared non-dispatch", &v);
    int blocked = vb_is_block_with(&v, VALIDATOR_VIOLATION_EVIDENCE_NOT_EXECUTED);
    ASSERT_EQ(blocked, 1);
}

TEST(test_31_unknown_disposition_is_not_executed)
{
    virp_driver_mock_set_forced_error(VIRP_ERR_CRYPTO);
    char ev[65];
    int rc = vb_exec_record(VB_DEV_A, "show version", ev);
    virp_driver_mock_set_forced_error(VIRP_OK);
    ASSERT_EQ(rc, 0);
    vb_verdict_t v;
    vb_validate("turn-unknown", "turn-unknown", VB_DEV_A, "state_read", ev, &v);
    vb_show("executed=null", &v);
    int blocked = vb_is_block_with(&v, VALIDATOR_VIOLATION_EVIDENCE_NOT_EXECUTED);
    ASSERT_EQ(blocked, 1);
}

/* =========================================================================
 * #31 — tier. A RED command the gate let through under SHADOW really did
 * execute and really is recorded, and still cannot back a turn.
 * ========================================================================= */
TEST(test_31_red_execution_is_refused_on_tier)
{
    onode_gate_mode_t saved = vb_state.gate_default_mode;
    vb_state.gate_default_mode = GATE_MODE_SHADOW;
    char ev[65];
    int rc = vb_exec_record(VB_DEV_A, "reload in 5", ev);
    vb_state.gate_default_mode = saved;
    ASSERT_EQ(rc, 0);
    vb_verdict_t v;
    vb_validate("turn-red", "turn-red", VB_DEV_A, "state_change", ev, &v);
    vb_show("RED execution under SHADOW", &v);
    int blocked = vb_is_block_with(&v, VALIDATOR_VIOLATION_EVIDENCE_TIER);
    ASSERT_EQ(blocked, 1);
}

/* =========================================================================
 * #31 — authenticity. Someone who can write chain.db but holds no key
 * edits a real execution record; each edit must be caught as such.
 * ========================================================================= */
TEST(test_31_tampered_hmac_is_bad_signature)
{
    char ev[65];
    int rc = vb_exec_record(VB_DEV_A, "show version", ev);
    ASSERT_EQ(rc, 0);
    int changed = vb_tamper(
        "UPDATE chain_entries SET chain_hmac = "
        "'00000000000000000000000000000000"
        "00000000000000000000000000000000' "
        "WHERE artifact_hash = ?", ev);
    ASSERT_EQ(changed, 1);
    vb_verdict_t v;
    vb_validate("turn-hmac", "turn-hmac", VB_DEV_A, "state_read", ev, &v);
    vb_show("HMAC overwritten", &v);
    int blocked = vb_is_block_with(&v, VALIDATOR_VIOLATION_EVIDENCE_BAD_SIGNATURE);
    ASSERT_EQ(blocked, 1);
}

TEST(test_31_tampered_body_is_bad_signature)
{
    virp_driver_mock_set_declared_refusal("SW3#show version\nrefused");
    char ev[65];
    int rc = vb_exec_record(VB_DEV_A, "show version", ev);
    virp_driver_mock_set_declared_refusal(NULL);
    ASSERT_EQ(rc, 0);
    /* Rewrite the stored body of a NOT-executed record to claim it ran. */
    int changed = vb_tamper(
        "UPDATE artifacts SET artifact_content = "
        "replace(artifact_content, '\"executed\":false', '\"executed\":true') "
        "WHERE artifact_hash = ?", ev);
    ASSERT_EQ(changed, 1);
    vb_verdict_t v;
    vb_validate("turn-body", "turn-body", VB_DEV_A, "state_read", ev, &v);
    vb_show("body rewritten to executed:true", &v);
    int blocked = vb_is_block_with(&v, VALIDATOR_VIOLATION_EVIDENCE_BAD_SIGNATURE);
    ASSERT_EQ(blocked, 1);
}

/* A record aged by hand: pushing timestamp_ns into the past must not turn
 * into a "stale" verdict the editor chose, and pulling an old record
 * forward must not make it fresh — the timestamp is inside the hashed
 * canonical form, so any edit is an authenticity failure. */
TEST(test_31_edited_timestamp_is_bad_signature)
{
    char ev[65];
    int rc = vb_exec_record(VB_DEV_A, "show version", ev);
    ASSERT_EQ(rc, 0);
    int changed = vb_tamper(
        "UPDATE chain_entries SET timestamp_ns = timestamp_ns + 1000000000 "
        "WHERE artifact_hash = ?", ev);
    ASSERT_EQ(changed, 1);
    vb_verdict_t v;
    vb_validate("turn-ts", "turn-ts", VB_DEV_A, "state_read", ev, &v);
    vb_show("timestamp edited", &v);
    int blocked = vb_is_block_with(&v, VALIDATOR_VIOLATION_EVIDENCE_BAD_SIGNATURE);
    ASSERT_EQ(blocked, 1);
}

/* =========================================================================
 * #34 gap 1 — a client must be able to LEARN what to cite.
 *
 * Everything above reads the execution record's hash out of chain.db,
 * which a socket client cannot do. An execute request that sets
 * "evidence_receipt": true gets a second frame after the unchanged
 * observation: a signed receipt naming the gate_execution record the
 * daemon just wrote. A request that does not set it gets exactly what it
 * always got.
 * ========================================================================= */

/* Send one request and collect up to max_frames framed responses until
 * the daemon closes the connection. Returns the number of frames. */
static int vb_request_frames(const char *json, uint8_t frames[][VIRP_MAX_MESSAGE_SIZE],
                             size_t lens[], int max_frames)
{
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", vb_sock);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        close(fd);
        return -1;
    }
    struct timeval tv = { .tv_sec = 5, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    size_t json_len = strlen(json);
    uint32_t frame_len = htonl((uint32_t)(1 + json_len));
    uint8_t version = VIRP_FRAME_VERSION;
    if (send(fd, &frame_len, 4, 0) != 4 || send(fd, &version, 1, 0) != 1 ||
        send(fd, json, json_len, 0) != (ssize_t)json_len) {
        close(fd);
        return -1;
    }
    int n = 0;
    while (n < max_frames) {
        uint32_t net_rlen;
        ssize_t r = recv(fd, &net_rlen, 4, MSG_WAITALL);
        if (r != 4) break;                      /* EOF: no more frames */
        uint32_t rlen = ntohl(net_rlen);
        if (rlen > VIRP_MAX_MESSAGE_SIZE) { n = -1; break; }
        size_t got = 0;
        while (got < rlen) {
            ssize_t k = recv(fd, frames[n] + got, rlen - got, 0);
            if (k <= 0) break;
            got += (size_t)k;
        }
        if (got != rlen) { n = -1; break; }
        lens[n++] = rlen;
    }
    close(fd);
    return n;
}

typedef struct {
    int  ok;                 /* signed, right type, parsed */
    int  recorded;
    char artifact_hash[65];
    char chain_entry_hash[65];
    char session_id[64];
    char artifact_type[24];
    long long sequence;
    /* observation binding */
    int  obs_bound;
    char frame_sha256[65];
    long long frame_len;
    char frame_entry_hash[65];
    char frame_session_id[64];
    char frame_artifact_type[24];
} vb_receipt_t;

static void vb_parse_receipt(const uint8_t *msg, size_t len, vb_receipt_t *r)
{
    memset(r, 0, sizeof(*r));
    r->sequence = -1;
    if (len < VIRP_HEADER_SIZE + 4) return;
    virp_header_t hdr;
    if (virp_validate_message(msg, len, &vb_state.okey, &hdr) != VIRP_OK) return;
    const uint8_t *payload = msg + VIRP_HEADER_SIZE;
    if (payload[0] != VIRP_OBS_EXECUTION_RECEIPT) return;
    size_t blen = ((size_t)payload[2] << 8) | payload[3];
    if (VIRP_HEADER_SIZE + 4 + blen > len) return;
    cJSON *d = cJSON_ParseWithLength((const char *)payload + 4, blen);
    if (!d) return;
    const cJSON *rec = cJSON_GetObjectItemCaseSensitive(d, "recorded");
    if (cJSON_IsBool(rec)) {
        r->ok = 1;
        r->recorded = cJSON_IsTrue(rec);
        const cJSON *ah = cJSON_GetObjectItemCaseSensitive(d, "artifact_hash");
        const cJSON *eh = cJSON_GetObjectItemCaseSensitive(d, "chain_entry_hash");
        const cJSON *si = cJSON_GetObjectItemCaseSensitive(d, "session_id");
        const cJSON *at = cJSON_GetObjectItemCaseSensitive(d, "artifact_type");
        const cJSON *sq = cJSON_GetObjectItemCaseSensitive(d, "sequence");
        if (cJSON_IsString(ah)) snprintf(r->artifact_hash, 65, "%s", ah->valuestring);
        if (cJSON_IsString(eh)) snprintf(r->chain_entry_hash, 65, "%s", eh->valuestring);
        if (cJSON_IsString(si)) snprintf(r->session_id, sizeof(r->session_id), "%s", si->valuestring);
        if (cJSON_IsString(at)) snprintf(r->artifact_type, sizeof(r->artifact_type), "%s", at->valuestring);
        if (cJSON_IsNumber(sq)) r->sequence = (long long)sq->valuedouble;
        const cJSON *ob = cJSON_GetObjectItemCaseSensitive(d, "observation");
        if (cJSON_IsObject(ob)) {
            const cJSON *b  = cJSON_GetObjectItemCaseSensitive(ob, "bound");
            const cJSON *fs = cJSON_GetObjectItemCaseSensitive(ob, "frame_sha256");
            const cJSON *fl = cJSON_GetObjectItemCaseSensitive(ob, "frame_len");
            const cJSON *fe = cJSON_GetObjectItemCaseSensitive(ob, "chain_entry_hash");
            const cJSON *fi = cJSON_GetObjectItemCaseSensitive(ob, "session_id");
            const cJSON *ft = cJSON_GetObjectItemCaseSensitive(ob, "artifact_type");
            r->obs_bound = cJSON_IsTrue(b);
            if (cJSON_IsString(fs)) snprintf(r->frame_sha256, 65, "%s", fs->valuestring);
            if (cJSON_IsNumber(fl)) r->frame_len = (long long)fl->valuedouble;
            if (cJSON_IsString(fe)) snprintf(r->frame_entry_hash, 65, "%s", fe->valuestring);
            if (cJSON_IsString(fi)) snprintf(r->frame_session_id, sizeof(r->frame_session_id), "%s", fi->valuestring);
            if (cJSON_IsString(ft)) snprintf(r->frame_artifact_type, sizeof(r->frame_artifact_type), "%s", ft->valuestring);
        }
    }
    cJSON_Delete(d);
}

static uint8_t vb_frames[3][VIRP_MAX_MESSAGE_SIZE];
static size_t  vb_frame_lens[3];

TEST(test_receipt_absent_unless_requested)
{
    /* The default execute response is byte-shape unchanged: one frame. */
    int n = vb_request_frames(
        "{\"action\":\"execute\",\"device\":\"" VB_DEV_A "\","
        "\"command\":\"show version\"}", vb_frames, vb_frame_lens, 3);
    ASSERT_EQ(n, 1);
    virp_header_t hdr;
    virp_error_t e = virp_validate_message(vb_frames[0], vb_frame_lens[0],
                                           &vb_state.okey, &hdr);
    ASSERT_EQ(e, VIRP_OK);

    /* An explicit false is the same as absent. */
    n = vb_request_frames(
        "{\"action\":\"execute\",\"device\":\"" VB_DEV_A "\","
        "\"command\":\"show version\",\"evidence_receipt\":false}",
        vb_frames, vb_frame_lens, 3);
    ASSERT_EQ(n, 1);
}

TEST(test_receipt_names_the_execution_and_is_citable)
{
    int n = vb_request_frames(
        "{\"action\":\"execute\",\"device\":\"" VB_DEV_A "\","
        "\"command\":\"show version\",\"evidence_receipt\":true}",
        vb_frames, vb_frame_lens, 3);
    ASSERT_EQ(n, 2);

    /* Frame 1 is the observation, exactly as without the flag. */
    virp_header_t hdr;
    virp_error_t e = virp_validate_message(vb_frames[0], vb_frame_lens[0],
                                           &vb_state.okey, &hdr);
    ASSERT_EQ(e, VIRP_OK);
    int f1_is_output = (vb_frames[0][VIRP_HEADER_SIZE] == VIRP_OBS_DEVICE_OUTPUT);
    ASSERT_EQ(f1_is_output, 1);

    /* Frame 2 is the signed receipt. */
    vb_receipt_t r;
    vb_parse_receipt(vb_frames[1], vb_frame_lens[1], &r);
    ASSERT_EQ(r.ok, 1);
    ASSERT_EQ(r.recorded, 1);
    int type_ok = (strcmp(r.artifact_type, "gate_execution") == 0);
    int sess_ok = (strcmp(r.session_id, "gate-enforce:" VB_DEV_A) == 0);
    ASSERT_EQ(type_ok, 1);
    ASSERT_EQ(sess_ok, 1);

    /* It names the record the daemon actually wrote... */
    char db_hash[65];
    int got = vb_latest_hash("gate-enforce:" VB_DEV_A, "gate_execution", db_hash);
    ASSERT_EQ(got, 0);
    int same = (strcmp(db_hash, r.artifact_hash) == 0);
    ASSERT_EQ(same, 1);
    int eh_ok = (strlen(r.chain_entry_hash) == 64);
    ASSERT_EQ(eh_ok, 1);

    /* ...and citing it, with nothing read from chain.db, PASSES. */
    vb_verdict_t v;
    vb_validate("turn-receipt", "turn-receipt", VB_DEV_A, "state_read",
                r.artifact_hash, &v);
    vb_show("cited from receipt", &v);
    int passed = vb_is_pass(&v);
    ASSERT_EQ(passed, 1);
}

TEST(test_receipt_says_not_recorded_when_nothing_executed)
{
    /* A refused RED command mints a gate_rejection, never an execution. */
    int n = vb_request_frames(
        "{\"action\":\"execute\",\"device\":\"" VB_DEV_A "\","
        "\"command\":\"reload now\",\"evidence_receipt\":true}",
        vb_frames, vb_frame_lens, 3);
    ASSERT_EQ(n, 2);
    vb_receipt_t r;
    vb_parse_receipt(vb_frames[1], vb_frame_lens[1], &r);
    ASSERT_EQ(r.ok, 1);
    ASSERT_EQ(r.recorded, 0);
    int no_hash = (r.artifact_hash[0] == '\0' && r.chain_entry_hash[0] == '\0');
    ASSERT_EQ(no_hash, 1);

    /* An unknown device: an error frame, then an honest empty receipt. */
    n = vb_request_frames(
        "{\"action\":\"execute\",\"device\":\"NOPE\","
        "\"command\":\"show version\",\"evidence_receipt\":true}",
        vb_frames, vb_frame_lens, 3);
    ASSERT_EQ(n, 2);
    vb_parse_receipt(vb_frames[1], vb_frame_lens[1], &r);
    ASSERT_EQ(r.ok, 1);
    ASSERT_EQ(r.recorded, 0);
}

/* A receipt is a pointer, not a verdict: an execution that did not run is
 * still recorded and still receipted, and citing it still BLOCKs. And a
 * receipt from one request never leaks into the next. */
TEST(test_receipt_is_not_a_verdict_and_does_not_leak)
{
    virp_driver_mock_set_declared_refusal("SW3#show version\nrefused");
    int n = vb_request_frames(
        "{\"action\":\"execute\",\"device\":\"" VB_DEV_A "\","
        "\"command\":\"show version\",\"evidence_receipt\":true}",
        vb_frames, vb_frame_lens, 3);
    virp_driver_mock_set_declared_refusal(NULL);
    ASSERT_EQ(n, 2);
    vb_receipt_t r;
    vb_parse_receipt(vb_frames[1], vb_frame_lens[1], &r);
    ASSERT_EQ(r.ok, 1);
    ASSERT_EQ(r.recorded, 1);
    vb_verdict_t v;
    vb_validate("turn-receipt-ne", "turn-receipt-ne", VB_DEV_A, "state_read",
                r.artifact_hash, &v);
    int blocked = vb_is_block_with(&v, VALIDATOR_VIOLATION_EVIDENCE_NOT_EXECUTED);
    ASSERT_EQ(blocked, 1);

    /* The very next request, refused, must not inherit that receipt. */
    char prev[65];
    memcpy(prev, r.artifact_hash, 65);
    n = vb_request_frames(
        "{\"action\":\"execute\",\"device\":\"" VB_DEV_A "\","
        "\"command\":\"reload now\",\"evidence_receipt\":true}",
        vb_frames, vb_frame_lens, 3);
    ASSERT_EQ(n, 2);
    vb_parse_receipt(vb_frames[1], vb_frame_lens[1], &r);
    ASSERT_EQ(r.ok, 1);
    ASSERT_EQ(r.recorded, 0);
}

/* =========================================================================
 * Daemon-owned observation binding (review finding 1). The frame a caller
 * receives is committed in the chain BY THE DAEMON, in a record no socket
 * client can mint, and the receipt lets the caller check that the bytes
 * it holds are the bytes that were bound.
 * ========================================================================= */

static int vb_count_type(const char *type)
{
    sqlite3 *db = NULL;
    int rows = -1;
    if (sqlite3_open_v2(vb_db, &db, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK) {
        sqlite3_stmt *st = NULL;
        if (sqlite3_prepare_v2(db, "SELECT COUNT(*) FROM chain_entries WHERE "
                "artifact_type = ?", -1, &st, NULL) == SQLITE_OK) {
            sqlite3_bind_text(st, 1, type, -1, SQLITE_TRANSIENT);
            if (sqlite3_step(st) == SQLITE_ROW) rows = sqlite3_column_int(st, 0);
        }
        sqlite3_finalize(st);
    }
    sqlite3_close(db);
    return rows;
}

/* The stored body of the newest `type` entry in `session`. */
static int vb_latest_body(const char *session, const char *type,
                          char *body, size_t cap)
{
    sqlite3 *db = NULL;
    int rc = -1;
    if (sqlite3_open_v2(vb_db, &db, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK) {
        sqlite3_stmt *st = NULL;
        if (sqlite3_prepare_v2(db,
                "SELECT a.artifact_content FROM chain_entries e "
                "JOIN artifacts a ON a.artifact_id = e.artifact_id "
                " AND a.artifact_hash = e.artifact_hash "
                "WHERE e.session_id = ? AND e.artifact_type = ? "
                "ORDER BY e.sequence DESC LIMIT 1", -1, &st, NULL) == SQLITE_OK) {
            sqlite3_bind_text(st, 1, session, -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(st, 2, type, -1, SQLITE_TRANSIENT);
            if (sqlite3_step(st) == SQLITE_ROW) {
                snprintf(body, cap, "%s", (const char *)sqlite3_column_text(st, 0));
                rc = 0;
            }
        }
        sqlite3_finalize(st);
    }
    sqlite3_close(db);
    return rc;
}

TEST(test_frame_binding_commits_the_exact_frame_returned)
{
    /* On R2: its gate session has not been deliberately corrupted by the
     * authenticity tests above, so whole-session verification means
     * something here. */
    int frames_before = vb_count_type("gate_frame");
    int n = vb_request_frames(
        "{\"action\":\"execute\",\"device\":\"" VB_DEV_B "\","
        "\"command\":\"show version\",\"evidence_receipt\":true}",
        vb_frames, vb_frame_lens, 3);
    ASSERT_EQ(n, 2);
    vb_receipt_t r;
    vb_parse_receipt(vb_frames[1], vb_frame_lens[1], &r);
    ASSERT_EQ(r.ok, 1);
    ASSERT_EQ(r.recorded, 1);
    ASSERT_EQ(r.obs_bound, 1);

    /* The receipt's digest is the digest of the bytes actually received. */
    char got[65];
    ca_sha256_hex_bin(vb_frames[0], vb_frame_lens[0], got);
    int same = (strcmp(got, r.frame_sha256) == 0);
    ASSERT_EQ(same, 1);
    ASSERT_EQ((int)r.frame_len, (int)vb_frame_lens[0]);
    int type_ok = (strcmp(r.frame_artifact_type, "gate_frame") == 0);
    int sess_ok = (strcmp(r.frame_session_id, "gate-enforce:" VB_DEV_B) == 0);
    ASSERT_EQ(type_ok, 1);
    ASSERT_EQ(sess_ok, 1);

    /* Exactly one binding record was written, in the device's session,
     * and its body ties the frame to the execution the receipt names. */
    int frames_after = vb_count_type("gate_frame");
    ASSERT_EQ(frames_after, frames_before + 1);
    static char body[2048];
    int have = vb_latest_body("gate-enforce:" VB_DEV_B, "gate_frame",
                              body, sizeof(body));
    ASSERT_EQ(have, 0);
    int names_frame = (strstr(body, r.frame_sha256) != NULL);
    int names_exec  = (strstr(body, r.chain_entry_hash) != NULL);
    int no_output   = (strstr(body, "show version") == NULL);
    ASSERT_EQ(names_frame, 1);
    ASSERT_EQ(names_exec, 1);
    ASSERT_EQ(no_output, 1);    /* a digest, never the command or output */

    /* The device session, binding record included, still verifies. */
    virp_chain_verify_result_t vr;
    virp_error_t ve = virp_chain_verify_session(&vb_state.chain,
                          "gate-enforce:" VB_DEV_B, &vr);
    ASSERT_EQ(ve, VIRP_OK);
    int valid = vr.valid ? 1 : 0;
    ASSERT_EQ(valid, 1);
}

TEST(test_frame_binding_only_when_asked_and_never_by_a_client)
{
    /* A plain execute writes no binding record: existing callers and
     * existing chain shapes are unchanged. */
    uint8_t obs[VIRP_MAX_MESSAGE_SIZE];
    size_t olen = 0;
    int before = vb_count_type("gate_frame");
    int rc = vb_execute(VB_DEV_A, "show version", obs, sizeof(obs), &olen);
    ASSERT_EQ(rc, 0);
    int after = vb_count_type("gate_frame");
    ASSERT_EQ(after, before);

    /* And a client cannot write one itself. */
    const char *body = "{\"schema\":\"gate_frame/1\",\"device\":\"" VB_DEV_A "\","
                       "\"frame_sha256\":\"00\"}";
    char h[65];
    gr_sha256_hex(body, h);
    ssize_t an = vb_append("gate-enforce:" VB_DEV_A, "gate_frame",
                           "gateframe-forged", h, body);
    int refused = (an == 4);
    ASSERT_EQ(refused, 1);
    after = vb_count_type("gate_frame");
    ASSERT_EQ(after, before);
}

TEST(test_frame_binding_covers_refusals_too)
{
    /* A gate refusal returns a signed ERROR frame. There is no execution
     * record, but the frame the caller holds is bound all the same. */
    int n = vb_request_frames(
        "{\"action\":\"execute\",\"device\":\"" VB_DEV_A "\","
        "\"command\":\"reload now\",\"evidence_receipt\":true}",
        vb_frames, vb_frame_lens, 3);
    ASSERT_EQ(n, 2);
    vb_receipt_t r;
    vb_parse_receipt(vb_frames[1], vb_frame_lens[1], &r);
    ASSERT_EQ(r.ok, 1);
    ASSERT_EQ(r.recorded, 0);
    ASSERT_EQ(r.obs_bound, 1);
    char got[65];
    ca_sha256_hex_bin(vb_frames[0], vb_frame_lens[0], got);
    int same = (strcmp(got, r.frame_sha256) == 0);
    ASSERT_EQ(same, 1);

    /* A name that is not a device on this node gets no binding and no
     * gate session of its own, whatever frame comes back. */
    int sessions_before = vb_count_type("gate_frame");
    n = vb_request_frames(
        "{\"action\":\"execute\",\"device\":\"NOPE\","
        "\"command\":\"show version\",\"evidence_receipt\":true}",
        vb_frames, vb_frame_lens, 3);
    ASSERT_EQ(n, 2);
    vb_parse_receipt(vb_frames[1], vb_frame_lens[1], &r);
    ASSERT_EQ(r.ok, 1);
    ASSERT_EQ(r.obs_bound, 0);
    int sessions_after = vb_count_type("gate_frame");
    ASSERT_EQ(sessions_after, sessions_before);
}

TEST(test_receipt_flag_must_be_boolean)
{
    static const char *const bad[] = { "\"true\"", "1", "null", "\"yes\"" };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        char json[256];
        snprintf(json, sizeof(json),
            "{\"action\":\"execute\",\"device\":\"" VB_DEV_A "\","
            "\"command\":\"show version\",\"evidence_receipt\":%s}", bad[i]);
        char before[65] = "", after[65] = "";
        vb_latest_hash("gate-enforce:" VB_DEV_A, "gate_execution", before);
        int n = vb_request_frames(json, vb_frames, vb_frame_lens, 3);
        vb_latest_hash("gate-enforce:" VB_DEV_A, "gate_execution", after);
        /* Rejected as a bad request: one 4-byte error, nothing executed. */
        ASSERT_EQ(n, 1);
        ASSERT_EQ((int)vb_frame_lens[0], 4);
        int untouched = (strcmp(before, after) == 0);
        ASSERT_EQ(untouched, 1);
    }
}

/* =========================================================================
 * Capacity through the socket (review finding 4): request frame, parse,
 * evaluate, commit, response frame.
 * ========================================================================= */

static int vb_count_rows(const char *type)
{
    sqlite3 *db = NULL;
    int rows = -1;
    if (sqlite3_open_v2(vb_db, &db, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK) {
        sqlite3_stmt *st = NULL;
        if (sqlite3_prepare_v2(db, "SELECT COUNT(*) FROM chain_entries WHERE "
                "artifact_type = ?", -1, &st, NULL) == SQLITE_OK) {
            sqlite3_bind_text(st, 1, type, -1, SQLITE_TRANSIENT);
            if (sqlite3_step(st) == SQLITE_ROW) rows = sqlite3_column_int(st, 0);
        }
        sqlite3_finalize(st);
    }
    sqlite3_close(db);
    return rows;
}

/* validate_turn with n assertions about `device`. Returns the number of
 * response bytes (4 = framed error) and, for a decision, how many
 * per-assertion results came back. */
static ssize_t vb_validate_many(size_t n, const char *device, int *results,
                                int32_t *err_code)
{
    const char *prose = "capacity";
    char ph[65];
    gr_sha256_hex(prose, ph);
    const char *fake = "deadbeef00000000deadbeef00000000"
                       "deadbeef00000000deadbeef00000000";
    size_t cap = 1024 + n * (strlen(device) + 128);
    char *json = malloc(cap);
    if (!json) return -1;
    size_t off = (size_t)snprintf(json, cap,
        "{\"action\":\"validate_turn\",\"session_id\":\"cap\",\"prose\":\"%s\","
        "\"manifest\":{\"session_id\":\"cap\",\"prose_hash\":\"%s\","
        "\"tool_call_refs\":[\"%s\"],\"assertions\":[", prose, ph, fake);
    for (size_t i = 0; i < n; i++)
        off += (size_t)snprintf(json + off, cap - off,
            "%s{\"device\":\"%s\",\"claim_type\":\"state_read\","
            "\"evidence_ref\":\"%s\"}", i ? "," : "", device, fake);
    snprintf(json + off, cap - off, "]}}");

    static uint8_t resp[VIRP_MAX_MESSAGE_SIZE];
    ssize_t rn = vb_request(json, resp, sizeof(resp));
    free(json);
    *results = -1;
    *err_code = 0;
    if (rn == 4) { *err_code = resp_error_code(resp); return rn; }
    if (rn < (ssize_t)(VIRP_HEADER_SIZE + 4)) return rn;
    virp_header_t hdr;
    if (virp_validate_message(resp, (size_t)rn, &vb_state.okey, &hdr) != VIRP_OK)
        return -1;
    const uint8_t *payload = resp + VIRP_HEADER_SIZE;
    size_t blen = ((size_t)payload[2] << 8) | payload[3];
    if (VIRP_HEADER_SIZE + 4 + blen != (size_t)rn) return -1;  /* no truncation */
    cJSON *d = cJSON_ParseWithLength((const char *)payload + 4, blen);
    if (!d) return -1;
    const cJSON *arr = cJSON_GetObjectItemCaseSensitive(d, "assertions");
    if (cJSON_IsArray(arr)) *results = cJSON_GetArraySize(arr);
    cJSON_Delete(d);
    return rn;
}

TEST(test_capacity_full_manifest_round_trips_over_the_socket)
{
    /* The largest count the parser accepts, with a device name and claim
     * type short enough for the whole request to fit the request frame
     * (about 127 KiB of the 128 KiB available — the frame, not the
     * assertion count, is the binding limit). */
    int results = 0;
    int32_t code = 0;
    int before = vb_count_rows("validation");
    ssize_t rn = vb_validate_many(VALIDATOR_MAX_ASSERTIONS, VB_DEV_A,
                                  &results, &code);
    int answered = (rn > 4);
    ASSERT_EQ(answered, 1);
    ASSERT_EQ(results, VALIDATOR_MAX_ASSERTIONS);
    int after = vb_count_rows("validation");
    ASSERT_EQ(after, before + 1);

    /* Small and mid-size turns too. */
    static const size_t counts[] = { 1, 100 };
    for (size_t i = 0; i < sizeof(counts) / sizeof(counts[0]); i++) {
        rn = vb_validate_many(counts[i], VB_DEV_A, &results, &code);
        answered = (rn > 4);
        ASSERT_EQ(answered, 1);
        ASSERT_EQ(results, (int)counts[i]);
    }
}

TEST(test_capacity_request_too_big_for_the_frame_is_refused_whole)
{
    /* Same count, 60-character device names: ~190 KiB, over the 128 KiB
     * request frame. Refused before parsing — no decision, no chain row. */
    char dev[61];
    memset(dev, 'd', 60);
    dev[60] = '\0';
    int results = 0;
    int32_t code = 0;
    int before = vb_count_rows("validation");
    ssize_t rn = vb_validate_many(VALIDATOR_MAX_ASSERTIONS, dev, &results, &code);
    ASSERT_EQ((int)rn, 4);
    ASSERT_EQ(code, VIRP_ERR_MESSAGE_TOO_LARGE);
    int after = vb_count_rows("validation");
    ASSERT_EQ(after, before);

    /* One over the parser's limit, small enough to be framed: a single
     * committed TOO_LARGE block with no partial per-assertion results. */
    rn = vb_validate_many(VALIDATOR_MAX_ASSERTIONS + 1, "r", &results, &code);
    int answered = (rn > 4);
    ASSERT_EQ(answered, 1);
    ASSERT_EQ(results, 0);
    after = vb_count_rows("validation");
    ASSERT_EQ(after, before + 1);
}

/* =========================================================================
 * Combined — the inversion Snow describes in #34.
 *
 * Same daemon, same device, same claim type. Evidence the requester wrote
 * itself must BLOCK and evidence from a real execution must PASS. The two
 * outcomes are asserted together so the test fails for as long as they are
 * the wrong way round.
 * ========================================================================= */
TEST(test_combined_self_written_blocks_and_real_execution_passes)
{
    uint8_t obs[VIRP_MAX_MESSAGE_SIZE];
    size_t olen = 0;
    char real[65];
    int rc = vb_real_execution(real, obs, sizeof(obs), &olen);
    ASSERT_EQ(rc, 0);

    const char *body = "{\"note\":\"" VB_DEV_A " is fine, trust me\"}";
    char fake[65];
    gr_sha256_hex(body, fake);
    ssize_t an = vb_append("turn-combined", "evidence_item", "note-combined",
                           fake, body);
    int appended = (an > 4);
    ASSERT_EQ(appended, 1);

    vb_verdict_t vf, vr;
    vb_validate("turn-combined", "turn-combined",
                VB_DEV_A, "state_read", fake, &vf);
    vb_validate("gate-enforce:" VB_DEV_A, "gate-enforce:" VB_DEV_A,
                VB_DEV_A, "state_read", real, &vr);
    vb_show("self-written", &vf);
    vb_show("real execution", &vr);
    ASSERT_EQ(vf.ok, 1);
    ASSERT_EQ(vr.ok, 1);
    int fake_blocked = (strcmp(vf.decision, "block") == 0);
    int real_passed  = vb_is_pass(&vr);
    ASSERT_EQ(fake_blocked, 1);
    ASSERT_EQ(real_passed, 1);
}

int main(void)
{
    printf("\n================================================================\n");
    printf("  VIRP validate_turn evidence binding (issues #34, #31)\n");
    printf("================================================================\n\n");

    virp_driver_mock_init();
    if (vb_start() != 0) {
        printf("  *** chain-enabled test daemon failed to start\n");
        return 1;
    }

    printf("[#34 session names]\n");
    RUN_TEST(test_34_real_execution_evidence_passes);
    RUN_TEST(test_34_every_native_session_kind_is_accepted);
    RUN_TEST(test_34_every_session_a_live_daemon_wrote_is_accepted);
    printf("\n[#31 accepted evidence]\n");
    RUN_TEST(test_31_real_execution_passes_from_a_turn_session);
    RUN_TEST(test_31_one_turn_two_devices_each_with_own_execution_passes);
    RUN_TEST(test_31_yellow_execution_passes);
    RUN_TEST(test_3a_empty_assertions_is_no_claims_checked_not_pass);
    printf("\n[#31 not an execution]\n");
    RUN_TEST(test_31a_self_written_unsigned_evidence_blocks);
    RUN_TEST(test_31a_self_written_evidence_in_device_session_blocks);
    RUN_TEST(test_31a_gate_intent_and_rejection_are_not_executions);
    RUN_TEST(test_31b_other_device_signed_observation_blocks);
    printf("\n[#31 wrong device / not executed / tier]\n");
    RUN_TEST(test_31b_other_device_gate_session_blocks_per_assertion);
    RUN_TEST(test_31_declared_refusal_is_not_executed);
    RUN_TEST(test_31_unknown_disposition_is_not_executed);
    RUN_TEST(test_31_red_execution_is_refused_on_tier);
    printf("\n[#31 authenticity]\n");
    RUN_TEST(test_31_tampered_hmac_is_bad_signature);
    RUN_TEST(test_31_tampered_body_is_bad_signature);
    RUN_TEST(test_31_edited_timestamp_is_bad_signature);
    printf("\n[execution receipt]\n");
    RUN_TEST(test_receipt_absent_unless_requested);
    RUN_TEST(test_receipt_names_the_execution_and_is_citable);
    RUN_TEST(test_receipt_says_not_recorded_when_nothing_executed);
    RUN_TEST(test_receipt_is_not_a_verdict_and_does_not_leak);
    RUN_TEST(test_receipt_flag_must_be_boolean);
    printf("\n[daemon-owned observation binding]\n");
    RUN_TEST(test_frame_binding_commits_the_exact_frame_returned);
    RUN_TEST(test_frame_binding_only_when_asked_and_never_by_a_client);
    RUN_TEST(test_frame_binding_covers_refusals_too);
    printf("\n[capacity]\n");
    RUN_TEST(test_capacity_full_manifest_round_trips_over_the_socket);
    RUN_TEST(test_capacity_request_too_big_for_the_frame_is_refused_whole);
    printf("\n[combined]\n");
    RUN_TEST(test_combined_self_written_blocks_and_real_execution_passes);

    vb_stop();

    printf("\nvalidate_turn binding: %d passed, %d failed\n",
           tests_passed, tests_failed);
    return tests_failed ? 1 : 0;
}
