/*
 * Copyright (c) 2026 Third Level IT LLC. All rights reserved.
 * VIRP — evidence failures UNDER A MANDATORY OWNER POLICY (lab-only, FI)
 *
 * The owner policy reserves an operation durably before dispatch; the
 * chain records it before and after; the daemon binds the observation it
 * returns. This suite breaks each of those in turn, with the policy
 * attached, and checks the three properties the contract promises:
 *
 *   - a persistence failure is never reported as a completed operation;
 *   - an operation whose outcome is uncertain stays UNRESOLVED in the
 *     owner's journal until the owner reconciles it — no retry, and no
 *     further mutation, in this process or after a restart;
 *   - what evidence exists is preserved and still verifies, and recovery
 *     never re-executes the operation.
 *
 * Cases: failure BEFORE dispatch; failure AFTER dispatch (the execution
 * record, then the observation binding); and a process that dies BETWEEN
 * the device acting and any evidence being delivered.
 *
 * Built only against build-fi/libvirp.a (-DVIRP_FAULT_INJECT). The
 * production binary has neither injection field. The device is an
 * in-memory driver; the policy is attached through the embedder API
 * (virp_policy_parse) — filesystem custody of the policy is not exercised.
 */
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE

#include "virp_onode.h"
#include "virp_chain.h"
#include "virp_crypto.h"
#include "virp_message.h"
#include "virp_driver.h"
#include "virp_policy.h"
#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <pthread.h>
#include <sys/stat.h>
#include <sys/wait.h>

struct virp_conn { int unused; };

static char g_dir[64];
static char g_marker[128];      /* one byte appended per device dispatch */
static int  g_crash_in_execute; /* die after the device "acted" */
static int  failures;

#define CHECK(cond, msg) do { \
    if (!(cond)) { printf("    FAIL: %s (line %d)\n", (msg), __LINE__); failures++; } \
} while (0)

static virp_conn_t *fx_connect(const virp_device_t *d) { (void)d; return calloc(1, sizeof(virp_conn_t)); }
static void fx_disconnect(virp_conn_t *c) { free(c); }
static virp_trust_tier_t fx_route(const char *cmd) { (void)cmd; return VIRP_TIER_GREEN; }
static virp_error_t fx_execute(virp_conn_t *c, const char *cmd, virp_exec_result_t *r)
{
    (void)c; (void)cmd;
    memset(r, 0, sizeof(*r));
    /* The device acts: durably, so the parent can count it after a crash. */
    FILE *f = fopen(g_marker, "a");
    if (f) { fputc('x', f); fflush(f); fsync(fileno(f)); fclose(f); }
    if (g_crash_in_execute) _exit(9);   /* daemon dies before ANY evidence */
    strcpy(r->output, "fixture output");
    r->output_len = strlen(r->output);
    r->success = true;
    r->exit_code_trusted = true;
    r->disposition = VIRP_DISPOSITION_EXECUTED_CONFIRMED;
    return VIRP_OK;
}

static long dispatches(void)
{
    struct stat st;
    return stat(g_marker, &st) == 0 ? (long)st.st_size : 0;
}

static char *read_all(const char *path)
{
    FILE *f = fopen(path, "r");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END); long n = ftell(f); rewind(f);
    char *s = calloc(1, (size_t)n + 1);
    if (s && fread(s, 1, (size_t)n, f) != (size_t)n) { free(s); s = NULL; }
    fclose(f);
    return s;
}

/* One "daemon process": chain + journal on files in dir, policy attached. */
typedef struct {
    onode_state_t st;
    sqlite3 *journal;
    char chain_db[128], chain_key[128], journal_path[128];
} node_t;

static const char *SESSION = "gate-enforce:fixture";

static int node_open(node_t *n, const char *tag, int fresh, int restart)
{
    memset(n, 0, sizeof(*n));
    snprintf(n->chain_db, sizeof(n->chain_db), "%s/%s-chain.db", g_dir, tag);
    snprintf(n->chain_key, sizeof(n->chain_key), "%s/%s-chain.key", g_dir, tag);
    snprintf(n->journal_path, sizeof(n->journal_path), "%s/%s-policy.db", g_dir, tag);
    char sock[128];
    snprintf(sock, sizeof(sock), "%s/%s.sock", g_dir, tag);

    if (onode_init(&n->st, 17, NULL, sock) != VIRP_OK) return -1;
    n->st.ctx = virp_context_new();
    if (!n->st.ctx) return -1;
    virp_device_t d;
    memset(&d, 0, sizeof(d));
    d.device_id = 17; d.node_id = 17; d.vendor = VIRP_VENDOR_MOCK;
    d.enabled = true; d.port = 22;
    strcpy(d.hostname, "fixture"); strcpy(d.host, "127.0.0.1");
    if (onode_add_device(&n->st, &d) != VIRP_OK) return -1;

    if (fresh) {
        virp_signing_key_t key;
        if (virp_key_generate(&key, VIRP_KEY_TYPE_CHAIN) != VIRP_OK ||
            virp_key_save_file(&key, n->chain_key) != VIRP_OK) return -1;
        virp_key_destroy(&key);
    }
    if (virp_chain_init(&n->st.chain, n->chain_db, n->chain_key, 17,
                        "policy-fi") != VIRP_OK) return -1;
    n->st.chain_enabled = true;
    n->st.evidence_required = true;         /* the production posture */

    if (sqlite3_open(n->journal_path, &n->journal) != SQLITE_OK) return -1;
    if (fresh) {
        char *schema = read_all("deploy/policy-schema.sql");
        if (!schema || sqlite3_exec(n->journal, schema, NULL, NULL, NULL) != SQLITE_OK) return -1;
        free(schema);
    }
    char text[1024];
    snprintf(text, sizeof(text),
        "{\"version\":1,\"max_calls\":100,\"max_disruptive\":50,\"max_inflight\":1,\"protected\":[],"
        "\"principals\":[{\"uid\":%u,\"profile\":\"autonomous\",\"expires\":4102444800,\"rules\":["
        "{\"device_id\":\"0000000000000011\",\"host\":\"127.0.0.1\",\"port\":22,\"vendor\":99,\"operation\":\"host.reboot\",\"resource\":\"host\"},"
        "{\"device_id\":\"0000000000000011\",\"host\":\"127.0.0.1\",\"port\":22,\"vendor\":99,\"operation\":\"system.read\",\"resource\":\"host\"}]}]}",
        (unsigned)getuid());
    n->st.policy = virp_policy_parse(text, n->journal);
    if (!n->st.policy) return -1;
    /* A restarting dispatcher adopts what its predecessor left pending,
     * exactly as virp_policy_load() does in production. */
    if (restart && virp_policy_adopt_abandoned(n->st.policy) != 0) return -1;
    return 0;
}

static void node_close(node_t *n)
{
    virp_context_t *ctx = n->st.ctx;
    virp_policy_close(n->st.policy);
    n->st.policy = NULL;
    onode_destroy(&n->st);
    virp_context_destroy(ctx);
    sqlite3_close(n->journal);
}

static int journal_count(node_t *n, const char *where)
{
    char sql[256];
    snprintf(sql, sizeof(sql), "SELECT COUNT(*) FROM policy_attempts WHERE %s", where);
    sqlite3_stmt *st = NULL;
    int c = -1;
    if (sqlite3_prepare_v2(n->journal, sql, -1, &st, NULL) == SQLITE_OK &&
        sqlite3_step(st) == SQLITE_ROW) c = sqlite3_column_int(st, 0);
    sqlite3_finalize(st);
    return c;
}

static int chain_count(node_t *n, const char *type)
{
    sqlite3_stmt *st = NULL;
    int c = -1;
    if (sqlite3_prepare_v2(n->st.chain.db, "SELECT COUNT(*) FROM chain_entries "
            "WHERE artifact_type = ?", -1, &st, NULL) == SQLITE_OK) {
        sqlite3_bind_text(st, 1, type, -1, SQLITE_TRANSIENT);
        if (sqlite3_step(st) == SQLITE_ROW) c = sqlite3_column_int(st, 0);
    }
    sqlite3_finalize(st);
    return c;
}

typedef struct {
    virp_error_t err;        /* the execute's own result */
    size_t       len;        /* observation bytes returned */
    uint8_t      type;       /* observation type, when one came back */
    char         payload[900];
    int          recorded;   /* receipt: gate_execution written */
    int          bound;      /* receipt: frame bound */
} outcome_t;

static void run(node_t *n, const char *cmd, outcome_t *o)
{
    static uint8_t buf[VIRP_MAX_MESSAGE_SIZE], rc[4096];
    size_t rlen = 0;
    virp_error_t rerr = VIRP_OK;
    memset(o, 0, sizeof(*o));
    o->recorded = o->bound = -1;
    o->err = onode_execute_receipted(&n->st, "fixture", cmd, 1, NULL, getuid(),
                                     buf, sizeof(buf), &o->len,
                                     rc, sizeof(rc), &rlen, &rerr);
    if (o->err == VIRP_OK && o->len > VIRP_HEADER_SIZE) {
        virp_header_t hdr;
        virp_observation_t ob; const uint8_t *data; uint16_t dl;
        if (virp_validate_message(buf, o->len, &n->st.okey, &hdr) == VIRP_OK &&
            virp_parse_observation(buf + VIRP_HEADER_SIZE, o->len - VIRP_HEADER_SIZE,
                                   &ob, &data, &dl) == VIRP_OK) {
            o->type = ob.obs_type;
            size_t k = dl < sizeof(o->payload) - 1 ? dl : sizeof(o->payload) - 1;
            memcpy(o->payload, data, k);
        }
    }
    if (rerr == VIRP_OK && rlen > VIRP_HEADER_SIZE + 4) {
        /* Exactly this receipt's payload, NUL-terminated: the buffer is
         * reused between calls and must not be searched past its length. */
        static char json[4096];
        size_t jl = ((size_t)rc[VIRP_HEADER_SIZE + 2] << 8) | rc[VIRP_HEADER_SIZE + 3];
        if (jl < sizeof(json) && VIRP_HEADER_SIZE + 4 + jl <= rlen) {
            memcpy(json, rc + VIRP_HEADER_SIZE + 4, jl);
            json[jl] = '\0';
            o->recorded = strstr(json, "\"recorded\":true") != NULL;
            o->bound    = strstr(json, "\"bound\":true") != NULL;
        }
    }
}

static void reconcile_as_owner(node_t *n)
{
    /* What tools/policy/owner.py `reconcile` does, after the owner has
     * inspected the real target: it changes only the attempt's state. */
    sqlite3_exec(n->journal, "UPDATE policy_attempts SET state='reconciled' "
                             "WHERE state='unknown'", NULL, NULL, NULL);
}

/* ------------------------------------------------------------------------ */

static void case_healthy_baseline(void)
{
    printf("  [baseline] policy + evidence + binding, nothing injected\n");
    node_t n; outcome_t o;
    if (node_open(&n, "base", 1, 0)) { CHECK(0, "node_open"); return; }
    long d0 = dispatches();
    run(&n, "reboot", &o);
    CHECK(o.err == VIRP_OK && o.type == VIRP_OBS_DEVICE_OUTPUT, "mutation returns its observation");
    CHECK(dispatches() == d0 + 1, "dispatched exactly once");
    CHECK(o.recorded == 1 && o.bound == 1, "receipt: execution recorded and frame bound");
    CHECK(journal_count(&n, "state='done'") == 1 && journal_count(&n, "state<>'done'") == 0,
          "journal: one attempt, settled done");
    CHECK(chain_count(&n, "gate_frame") == 1, "one binding record");
    node_close(&n);
}

static void case_failure_before_dispatch(void)
{
    printf("  [1] evidence cannot be written BEFORE dispatch\n");
    node_t n; outcome_t o;
    if (node_open(&n, "pre", 1, 0)) { CHECK(0, "node_open"); return; }
    long d0 = dispatches();
    n.st.chain.read_only = true;              /* the pre-dispatch record cannot be appended */
    run(&n, "reboot", &o);
    n.st.chain.read_only = false;
    CHECK(dispatches() == d0, "the device was never contacted");
    CHECK(!(o.err == VIRP_OK && o.type == VIRP_OBS_DEVICE_OUTPUT), "no success observation");
    CHECK(o.recorded != 1, "receipt does not claim an execution");
    CHECK(o.bound != 1, "nor that the refusal frame was bound");
    /* Nothing reached the device, so the daemon must not behave as if an
     * unrecorded device action had happened. */
    CHECK(!n.st.evidence_degraded, "a refusal does not latch evidence-degraded");
    CHECK(journal_count(&n, "state='pending'") == 0, "no reservation left pending");
    printf("      journal after refusal: done=%d unknown=%d; err=%s\n",
           journal_count(&n, "state='done'"), journal_count(&n, "state='unknown'"),
           virp_error_str(o.err));
    /* Nothing uncertain happened — the operation was provably never sent
     * — so it settles like any other refusal and does NOT quarantine
     * later mutations as if a device action were unaccounted for. */
    CHECK(journal_count(&n, "state='unknown'") == 0, "a provably-unsent operation is not UNKNOWN");
    run(&n, "reboot", &o);
    CHECK(o.err == VIRP_OK && o.type == VIRP_OBS_DEVICE_OUTPUT && dispatches() == d0 + 1,
          "with evidence available again, a NEW request executes exactly once");
    CHECK(o.recorded == 1 && o.bound == 1, "and is recorded and bound");
    node_close(&n);
}

static void case_failure_after_dispatch(void)
{
    printf("  [2] the execution record cannot be written AFTER dispatch\n");
    node_t n; outcome_t o;
    if (node_open(&n, "post", 1, 0)) { CHECK(0, "node_open"); return; }
    long d0 = dispatches();
    pthread_mutex_lock(&n.st.state_mutex);
    n.st.evidence_fail_closer_once = true;
    pthread_mutex_unlock(&n.st.state_mutex);
    run(&n, "reboot", &o);
    CHECK(dispatches() == d0 + 1, "the device DID act");
    CHECK(o.type == VIRP_OBS_ERROR && strstr(o.payload, "unchained-execution") != NULL,
          "caller gets a signed unchained-execution ERROR, not a success");
    CHECK(o.recorded != 1, "receipt does not claim a recorded execution");
    CHECK(journal_count(&n, "state='unknown'") == 1 && journal_count(&n, "state='done'") == 0,
          "journal: the attempt is UNKNOWN, not done");

    /* No retry, no further mutation, in this process... */
    run(&n, "reboot", &o);
    CHECK(dispatches() == d0 + 1, "a second mutation is not dispatched");
    CHECK(!(o.err == VIRP_OK && o.type == VIRP_OBS_DEVICE_OUTPUT), "and is not reported as success");
    node_close(&n);

    /* ...or after a restart. The evidence that exists is preserved and
     * verifies: the pre-dispatch intent, with no closer, is an OPEN
     * execution — attempted, disposition unknown. */
    if (node_open(&n, "post", 0, 1)) { CHECK(0, "reopen"); return; }
    virp_chain_verify_result_t vr;
    CHECK(virp_chain_verify_session(&n.st.chain, SESSION, &vr) == VIRP_OK && vr.valid,
          "chain still verifies after the failure");
    CHECK(vr.executions_open == 1, "the unclosed intent is preserved as an OPEN execution");
    CHECK(journal_count(&n, "state='unknown'") == 1, "journal still UNKNOWN across restart");
    run(&n, "reboot", &o);
    CHECK(dispatches() == d0 + 1, "restart does not re-execute or admit a new mutation");
    run(&n, "uptime", &o);
    CHECK(o.err == VIRP_OK && o.type == VIRP_OBS_DEVICE_OUTPUT, "read-only diagnosis remains possible");
    long d1 = dispatches();

    /* Only the owner's reconciliation releases it — and what follows is a
     * new request, not a replay of the uncertain one. */
    reconcile_as_owner(&n);
    run(&n, "reboot", &o);
    CHECK(o.err == VIRP_OK && o.type == VIRP_OBS_DEVICE_OUTPUT && dispatches() == d1 + 1,
          "after owner reconciliation a new mutation is admitted, once");
    node_close(&n);
}

static void case_binding_failure_after_dispatch(void)
{
    printf("  [3] the observation cannot be BOUND after dispatch\n");
    node_t n; outcome_t o;
    if (node_open(&n, "bind", 1, 0)) { CHECK(0, "node_open"); return; }
    long d0 = dispatches();
    pthread_mutex_lock(&n.st.state_mutex);
    n.st.evidence_fail_binding_once = true;
    pthread_mutex_unlock(&n.st.state_mutex);
    run(&n, "reboot", &o);
    CHECK(dispatches() == d0 + 1, "the device DID act");
    CHECK(o.err != VIRP_OK && o.len == 0, "no observation is returned: an unbound frame is withheld");
    CHECK(o.bound != 1, "receipt does not claim the frame was bound");
    CHECK(o.recorded == 1, "receipt still names the execution record that WAS written");
    CHECK(chain_count(&n, "gate_execution") == 1, "the execution record is preserved");
    CHECK(chain_count(&n, "gate_frame") == 0, "no binding record exists");
    CHECK(journal_count(&n, "state='unknown'") == 1, "journal: UNKNOWN until the owner reconciles");
    CHECK(n.st.evidence_degraded, "daemon latched evidence-degraded");
    run(&n, "reboot", &o);
    CHECK(dispatches() == d0 + 1, "no retry and no further mutation");
    virp_chain_verify_result_t vr;
    CHECK(virp_chain_verify_session(&n.st.chain, SESSION, &vr) == VIRP_OK && vr.valid,
          "chain still verifies");
    node_close(&n);
}

static void case_crash_between_execution_and_evidence(void)
{
    printf("  [4] the daemon dies BETWEEN execution and any evidence delivery\n");
    long d0 = dispatches();
    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        node_t n; outcome_t o;
        if (node_open(&n, "crash", 1, 0)) _exit(3);
        g_crash_in_execute = 1;
        run(&n, "reboot", &o);      /* never returns: _exit(9) inside the driver */
        _exit(4);
    }
    int status = 0;
    CHECK(child > 0 && waitpid(child, &status, 0) == child, "child ran");
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 9, "child died inside the device call");
    CHECK(dispatches() == d0 + 1, "the device acted exactly once before the crash");

    /* A new process starts on the same chain and journal. */
    node_t n; outcome_t o;
    if (node_open(&n, "crash", 0, 1)) { CHECK(0, "restart"); return; }
    CHECK(journal_count(&n, "state='pending'") == 0 && journal_count(&n, "state='unknown'") == 1,
          "the abandoned reservation is adopted as UNKNOWN, never done");
    virp_chain_verify_result_t vr;
    CHECK(virp_chain_verify_session(&n.st.chain, SESSION, &vr) == VIRP_OK && vr.valid,
          "the chain written before the crash verifies");
    CHECK(vr.executions_open == 1, "the pre-dispatch intent survives as an OPEN execution");
    CHECK(chain_count(&n, "gate_execution") == 0 && chain_count(&n, "gate_frame") == 0,
          "no execution or binding record was fabricated");
    run(&n, "reboot", &o);
    CHECK(dispatches() == d0 + 1, "recovery does not re-execute the operation");
    CHECK(!(o.err == VIRP_OK && o.type == VIRP_OBS_DEVICE_OUTPUT), "and reports no success");
    run(&n, "uptime", &o);
    CHECK(o.err == VIRP_OK && o.type == VIRP_OBS_DEVICE_OUTPUT, "reads still work for reconciliation");
    node_close(&n);
}

int main(void)
{
    printf("\n=== VIRP evidence failures under owner policy (FI) ===\n");
    if (getuid() == 0) { printf("    refusing to run as root\n"); return 1; }
    snprintf(g_dir, sizeof(g_dir), "/tmp/virp-policy-fi-XXXXXX");
    if (!mkdtemp(g_dir)) { printf("    FAIL: mkdtemp\n"); return 1; }
    snprintf(g_marker, sizeof(g_marker), "%s/device-dispatches", g_dir);

    virp_driver_t driver = { .name = "policy-fi-fixture", .vendor = VIRP_VENDOR_MOCK,
        .connect = fx_connect, .disconnect = fx_disconnect,
        .execute = fx_execute, .route_command = fx_route };
    if (virp_driver_register(&driver) != VIRP_OK) { printf("    FAIL: driver\n"); return 1; }

    case_healthy_baseline();
    case_failure_before_dispatch();
    case_failure_after_dispatch();
    case_binding_failure_after_dispatch();
    case_crash_between_execution_and_evidence();

    if (failures) {
        printf("\n=== %d check(s) FAILED (fixture kept: %s) ===\n\n", failures, g_dir);
        return 1;
    }
    char cmd[128];
    /* Only this test's own freshly created directory. */
    snprintf(cmd, sizeof(cmd), "%s", g_dir);
    printf("\n=== PASS: evidence failures under owner policy (files in %s) ===\n\n", cmd);
    return 0;
}
