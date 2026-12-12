/*
 * Copyright (c) 2026 Third Level IT LLC. All rights reserved.
 * VIRP — port.access.undo THROUGH THE DAEMON, under a mandatory owner policy
 *
 * tests/test_policy.c proves the journal rules on the policy library
 * alone. This suite proves the daemon feeds them the truth: that what the
 * (simulated) switch did with a change, and what its running-config said
 * beforehand, reach the journal from the real execute path, and that a
 * restoration the journal does not support never reaches the device.
 *
 *   A. device REJECTS the forward change      -> undo refused
 *   B. forward never SENT                     -> undo refused
 *   C. port ALREADY in access mode            -> forward runs (changes
 *                                                nothing); undo refused
 *   D. port was a TRUNK                       -> FORWARD refused: it could
 *                                                not be undone
 *   E. prior state never read                 -> FORWARD refused
 *   F. prior state default, change accepted   -> undo runs once, port is
 *                                                back where it was
 *   G. port CHANGED after the approved read   -> forward refused at apply:
 *                                                the daemon re-reads the
 *                                                port, sees a different
 *                                                stanza, sends no change
 *   H. the apply-time re-read fails           -> forward refused
 *
 * The switch is an in-memory driver. The policy is attached through the
 * embedder API (virp_policy_parse): filesystem custody is not exercised,
 * and the profile is `autonomous`, so no approval ceremony runs here (the
 * approved path is tests/test_acceptance_workflow.py).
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
#include <sys/stat.h>

struct virp_conn { int unused; };

#define PORT    "Ethernet0/1"
#define CFG     "show running-config interface " PORT
#define FORWARD "interface " PORT " switchport mode access"
#define UNDO    "interface " PORT " no switchport mode"

/* The simulated switch port. */
enum { M_DEFAULT, M_ACCESS, M_TRUNK };
static int sw_mode;
static int sw_writes;        /* configuration lines the switch APPLIED */
static int sw_dispatches;    /* commands that reached the switch at all */
static int sw_reject_next;   /* the switch refuses the next config line */
static int sw_unsent_next;   /* the next CONFIG line provably never leaves */
static int sw_vlan = 10;     /* the port's access VLAN (a line of its stanza) */
static int sw_reads;         /* `show running-config interface` reads served */
static int sw_read_fail_next;/* the next such read fails on the device */
static int failures;
static char g_dir[64];

#define CHECK(cond, msg) do { \
    if (!(cond)) { printf("    FAIL: %s (line %d)\n", (msg), __LINE__); failures++; } \
} while (0)

static virp_conn_t *fx_connect(const virp_device_t *d) { (void)d; return calloc(1, sizeof(virp_conn_t)); }
static void fx_disconnect(virp_conn_t *c) { free(c); }
static virp_trust_tier_t fx_route(const char *cmd) { (void)cmd; return VIRP_TIER_GREEN; }
static virp_error_t fx_execute(virp_conn_t *c, const char *cmd, virp_exec_result_t *r)
{
    (void)c;
    memset(r, 0, sizeof(*r));
    int config = !strncmp(cmd, "interface ", 10);
    if (config && sw_unsent_next) {
        sw_unsent_next = 0;
        r->no_dispatch = true;
        r->disposition = VIRP_DISPOSITION_NOT_SENT;
        snprintf(r->error_msg, sizeof(r->error_msg), "channel closed before send");
        return VIRP_OK;
    }
    sw_dispatches++;
    if (!strcmp(cmd, CFG) && sw_read_fail_next) {
        sw_read_fail_next = 0;
        r->exit_code_trusted = true;
        r->disposition = VIRP_DISPOSITION_EXECUTED_FAILED;
        snprintf(r->error_msg, sizeof(r->error_msg), "device did not return the stanza");
        return VIRP_OK;
    }
    if (config && sw_reject_next) {
        sw_reject_next = 0;
        r->output_len = (size_t)snprintf(r->output, sizeof(r->output),
            "sw1(config-if)#%s\n%% Invalid input detected at '^' marker.", cmd);
        r->exit_code_trusted = true;
        r->disposition = VIRP_DISPOSITION_EXECUTED_FAILED;
        snprintf(r->error_msg, sizeof(r->error_msg), "device rejected the command");
        return VIRP_OK;
    }
    if (!strcmp(cmd, CFG)) {
        sw_reads++;
        r->output_len = (size_t)snprintf(r->output, sizeof(r->output),
            "sw1#%s\nBuilding configuration...\n\nCurrent configuration : %d bytes\n!\n"
            "interface " PORT "\n description lab\n switchport access vlan %d\n%send\n", cmd,
            80 + sw_reads, sw_vlan,
            sw_mode == M_ACCESS ? " switchport mode access\n" :
            sw_mode == M_TRUNK  ? " switchport trunk allowed vlan 10,20\n switchport mode trunk\n" : "");
    } else if (!strcmp(cmd, FORWARD)) {
        sw_mode = M_ACCESS; sw_writes++;
        r->output_len = (size_t)snprintf(r->output, sizeof(r->output), "sw1(config-if)#");
    } else if (!strcmp(cmd, UNDO)) {
        sw_mode = M_DEFAULT; sw_writes++;
        r->output_len = (size_t)snprintf(r->output, sizeof(r->output), "sw1(config-if)#");
    } else {
        r->output_len = (size_t)snprintf(r->output, sizeof(r->output), "ok");
    }
    r->success = true;
    r->exit_code_trusted = true;
    r->disposition = VIRP_DISPOSITION_EXECUTED_CONFIRMED;
    return VIRP_OK;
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

typedef struct { onode_state_t st; sqlite3 *journal; } node_t;

static int node_open(node_t *n, const char *tag, int mode)
{
    char chain_db[128], chain_key[128], journal[128], sock[128];
    memset(n, 0, sizeof(*n));
    snprintf(chain_db, sizeof(chain_db), "%s/%s-chain.db", g_dir, tag);
    snprintf(chain_key, sizeof(chain_key), "%s/%s-chain.key", g_dir, tag);
    snprintf(journal, sizeof(journal), "%s/%s-policy.db", g_dir, tag);
    snprintf(sock, sizeof(sock), "%s/%s.sock", g_dir, tag);
    sw_mode = mode; sw_writes = sw_dispatches = sw_reject_next = sw_unsent_next = 0;
    sw_vlan = 10; sw_reads = sw_read_fail_next = 0;

    if (onode_init(&n->st, 17, NULL, sock) != VIRP_OK) return -1;
    n->st.ctx = virp_context_new();
    if (!n->st.ctx) return -1;
    virp_device_t d;
    memset(&d, 0, sizeof(d));
    d.device_id = 17; d.node_id = 17; d.vendor = VIRP_VENDOR_CISCO_IOS;
    d.enabled = true; d.port = 22;
    strcpy(d.hostname, "fixture"); strcpy(d.host, "127.0.0.1");
    if (onode_add_device(&n->st, &d) != VIRP_OK) return -1;

    virp_signing_key_t key;
    if (virp_key_generate(&key, VIRP_KEY_TYPE_CHAIN) != VIRP_OK ||
        virp_key_save_file(&key, chain_key) != VIRP_OK) return -1;
    virp_key_destroy(&key);
    if (virp_chain_init(&n->st.chain, chain_db, chain_key, 17, "port-undo") != VIRP_OK) return -1;
    n->st.chain_enabled = true;
    n->st.evidence_required = true;

    if (sqlite3_open(journal, &n->journal) != SQLITE_OK) return -1;
    char *schema = read_all("deploy/policy-schema.sql");
    if (!schema || sqlite3_exec(n->journal, schema, NULL, NULL, NULL) != SQLITE_OK) return -1;
    free(schema);
#define RULE(op, res) "{\"device_id\":\"0000000000000011\",\"host\":\"127.0.0.1\",\"port\":22,\"vendor\":%d,\"operation\":\"" op "\",\"resource\":\"" res "\"}"
    char text[2048];
    int v = (int)VIRP_VENDOR_CISCO_IOS;
    snprintf(text, sizeof(text),
        "{\"version\":1,\"max_calls\":100,\"max_disruptive\":0,\"max_inflight\":1,\"protected\":[],"
        "\"principals\":[{\"uid\":%u,\"profile\":\"autonomous\",\"expires\":4102444800,\"rules\":["
        RULE("port.read", "port:" PORT) "," RULE("port.config.read", "port:" PORT) ","
        RULE("switch.read", "host") "," RULE("port.access", "port:" PORT) "]}]}",
        (unsigned)getuid(), v, v, v, v);
    n->st.policy = virp_policy_parse(text, n->journal);
    return n->st.policy ? 0 : -1;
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

static int rows(node_t *n, const char *where)
{
    char sql[320];
    snprintf(sql, sizeof(sql), "SELECT COUNT(*) FROM policy_attempts WHERE %s", where);
    sqlite3_stmt *st = NULL;
    int c = -1;
    if (sqlite3_prepare_v2(n->journal, sql, -1, &st, NULL) == SQLITE_OK &&
        sqlite3_step(st) == SQLITE_ROW) c = sqlite3_column_int(st, 0);
    sqlite3_finalize(st);
    return c;
}

/* 1 = the daemon returned the device's output as a success observation. */
static int run(node_t *n, const char *cmd)
{
    static uint8_t buf[VIRP_MAX_MESSAGE_SIZE];
    size_t len = 0;
    virp_error_t err = onode_execute_obs_ex(&n->st, "fixture", cmd, 1, NULL,
                                            getuid(), buf, sizeof(buf), &len);
    if (err != VIRP_OK || len <= VIRP_HEADER_SIZE) return 0;
    virp_header_t hdr; virp_observation_t ob; const uint8_t *data; uint16_t dl;
    if (virp_validate_message(buf, len, &n->st.okey, &hdr) != VIRP_OK ||
        virp_parse_observation(buf + VIRP_HEADER_SIZE, len - VIRP_HEADER_SIZE,
                               &ob, &data, &dl) != VIRP_OK) return 0;
    return ob.obs_type == VIRP_OBS_DEVICE_OUTPUT;
}

/* The undo must be refused BEFORE dispatch: nothing reaches the switch,
 * no undo is journalled, and the port is left exactly as it stands. */
static void undo_refused(node_t *n, const char *what)
{
    int d0 = sw_dispatches, w0 = sw_writes, m0 = sw_mode;
    int ok = run(n, UNDO);
    printf("      undo %s: %s, dispatched=%d\n", what, ok ? "EXECUTED" : "refused", sw_dispatches - d0);
    CHECK(!ok, "undo is not reported as executed");
    CHECK(sw_dispatches == d0 && sw_writes == w0, "undo never reached the switch");
    CHECK(sw_mode == m0, "the port is left as it stands");
    CHECK(rows(n, "operation='port.access.undo'") == 0, "no restoration in the journal");
}

/* A forward that must be refused BEFORE the change is sent. `reads` is
 * how many times the daemon may read the port on the way to refusing:
 * 0 when the journal alone refuses, 1 when the apply-time re-read does. */
static void forward_refused(node_t *n, const char *what, int reads)
{
    int d0 = sw_dispatches, w0 = sw_writes, m0 = sw_mode;
    int a0 = rows(n, "operation='port.access' AND outcome='accepted'");
    int ok = run(n, FORWARD);
    printf("      forward %s: %s, dispatched=%d\n", what, ok ? "EXECUTED" : "refused", sw_dispatches - d0);
    CHECK(!ok, "forward is not reported as executed");
    CHECK(sw_writes == w0 && sw_mode == m0, "the change never reached the switch");
    CHECK(sw_dispatches == d0 + reads, "nothing beyond the expected read was sent");
    CHECK(rows(n, "operation='port.access' AND outcome='accepted'") == a0, "no new accepted change in the journal");
}

static void case_rejected(void)
{
    printf("  [A] the switch REJECTS the forward change (EXECUTED_FAILED)\n");
    node_t n;
    if (node_open(&n, "a", M_DEFAULT)) { CHECK(0, "node_open"); return; }
    CHECK(run(&n, CFG), "prior state read");
    sw_reject_next = 1;
    run(&n, FORWARD);
    CHECK(sw_mode == M_DEFAULT && sw_writes == 0, "the switch did not apply the change");
    CHECK(rows(&n, "operation='port.access' AND state='done' AND outcome='rejected'") == 1,
          "journal: forward settled, device REJECTED it");
    undo_refused(&n, "after a rejected forward");
    node_close(&n);
}

static void case_not_sent(void)
{
    printf("  [B] the forward change is never SENT (NOT_SENT)\n");
    node_t n;
    if (node_open(&n, "b", M_DEFAULT)) { CHECK(0, "node_open"); return; }
    CHECK(run(&n, CFG), "prior state read");
    sw_unsent_next = 1;
    run(&n, FORWARD);
    CHECK(sw_writes == 0, "nothing was applied");
    CHECK(rows(&n, "operation='port.access' AND state='done' AND outcome='not_sent'") == 1,
          "journal: forward settled, NOT SENT");
    undo_refused(&n, "after an unsent forward");
    node_close(&n);
}

static void case_already_access(void)
{
    printf("  [C] the port is ALREADY in access mode\n");
    node_t n;
    if (node_open(&n, "c", M_ACCESS)) { CHECK(0, "node_open"); return; }
    CHECK(run(&n, CFG), "prior state read");
    CHECK(rows(&n, "operation='port.config.read' AND outcome='accepted' AND port_mode='access' "
                   "AND length(port_config_sha256)=64") == 1,
          "journal: the read recorded mode access and the stanza digest");
    CHECK(run(&n, FORWARD), "forward accepted by the switch");
    CHECK(rows(&n, "operation='port.access' AND outcome='accepted' AND port_mode='access'") == 1,
          "journal: prior mode access bound to the forward");
    undo_refused(&n, "on an already-access port");
    CHECK(sw_mode == M_ACCESS, "the port keeps the access mode it always had");
    node_close(&n);
}

static void case_trunk(void)
{
    printf("  [D] the port was a TRUNK\n");
    node_t n;
    if (node_open(&n, "d", M_TRUNK)) { CHECK(0, "node_open"); return; }
    CHECK(run(&n, CFG), "prior state read");
    CHECK(rows(&n, "operation='port.config.read' AND outcome='accepted' AND port_mode='trunk'") == 1,
          "journal: the read recorded mode trunk");
    forward_refused(&n, "on a trunk port", 0);
    CHECK(rows(&n, "operation='port.access'") == 0, "no forward reserved at all");
    CHECK(sw_mode == M_TRUNK, "the port is still a trunk");
    undo_refused(&n, "with nothing changed");
    node_close(&n);
}

static void case_uncaptured(void)
{
    printf("  [E] the prior state was never read\n");
    node_t n;
    if (node_open(&n, "e", M_DEFAULT)) { CHECK(0, "node_open"); return; }
    forward_refused(&n, "with no recorded prior state", 0);
    CHECK(rows(&n, "operation='port.access'") == 0, "no forward reserved at all");
    undo_refused(&n, "with nothing changed");
    node_close(&n);
}

static void case_restorable(void)
{
    printf("  [F] prior state default, change accepted\n");
    node_t n;
    if (node_open(&n, "f", M_DEFAULT)) { CHECK(0, "node_open"); return; }
    CHECK(run(&n, CFG), "prior state read");
    int d0 = sw_dispatches;
    CHECK(run(&n, FORWARD) && sw_mode == M_ACCESS, "forward applied");
    CHECK(sw_dispatches == d0 + 2 && sw_reads == 2,
          "the daemon re-read the port, then sent the change: two dispatches");
    CHECK(rows(&n, "operation='port.access' AND outcome='accepted' AND port_mode='default' AND "
                   "port_config_sha256=(SELECT port_config_sha256 FROM policy_attempts "
                   "WHERE operation='port.config.read')") == 1,
          "journal: prior mode default and the read's digest bound to the forward");
    forward_refused(&n, "while that change is outstanding", 0);
    CHECK(run(&n, UNDO) && sw_mode == M_DEFAULT && sw_writes == 2, "undo runs and the port is back at its prior state");
    d0 = sw_dispatches;
    CHECK(!run(&n, UNDO) && sw_dispatches == d0, "a second undo is refused before dispatch");
    node_close(&n);
}

static void case_changed_since_read(void)
{
    printf("  [G] the port CHANGES between the approved read and the apply\n");
    node_t n;
    if (node_open(&n, "g", M_DEFAULT)) { CHECK(0, "node_open"); return; }
    CHECK(run(&n, CFG), "prior state read (access vlan 10)");
    sw_vlan = 20;                                   /* out of band, not through this daemon */
    forward_refused(&n, "after an out-of-band change", 1);
    CHECK(sw_reads == 2, "the daemon read the port again at apply");
    CHECK(rows(&n, "operation='port.access' AND state='done' AND outcome='not_sent'") == 1,
          "journal: the forward settled NOT SENT");
    CHECK(rows(&n, "state IN ('pending','unknown')") == 0, "nothing left pending or uncertain");
    {
        sqlite3_stmt *st = NULL; int c = -1;
        if (sqlite3_prepare_v2(n.st.chain.db, "SELECT COUNT(*) FROM chain_entries e JOIN artifacts a "
                "ON a.artifact_hash = e.artifact_hash WHERE e.artifact_type = 'gate_rejection' AND "
                "a.artifact_content LIKE '%port configuration changed since the approved read%'",
                -1, &st, NULL) == SQLITE_OK && sqlite3_step(st) == SQLITE_ROW) c = sqlite3_column_int(st, 0);
        sqlite3_finalize(st);
        CHECK(c == 1, "chain: the refusal and its reason are recorded");
    }
    undo_refused(&n, "after a change that was never sent");

    /* The mode itself changing is the same refusal. */
    sw_vlan = 10; sw_mode = M_TRUNK;
    forward_refused(&n, "after the port became a trunk", 1);
    sw_mode = M_DEFAULT;

    /* A FRESH read of the port as it now stands is what admits the change. */
    sw_vlan = 20;
    forward_refused(&n, "still citing the old read", 1);
    CHECK(run(&n, CFG), "port read again");
    CHECK(run(&n, FORWARD) && sw_mode == M_ACCESS && sw_writes == 1, "forward applied against the fresh read");
    CHECK(run(&n, UNDO) && sw_mode == M_DEFAULT, "and restored");
    node_close(&n);
}

static void case_reread_fails(void)
{
    printf("  [H] the apply-time re-read fails\n");
    node_t n;
    if (node_open(&n, "h", M_DEFAULT)) { CHECK(0, "node_open"); return; }
    CHECK(run(&n, CFG), "prior state read");
    sw_read_fail_next = 1;
    forward_refused(&n, "when the port cannot be re-read", 1);
    CHECK(rows(&n, "operation='port.access' AND state='done' AND outcome='not_sent'") == 1,
          "journal: the forward settled NOT SENT");
    CHECK(run(&n, FORWARD) && sw_mode == M_ACCESS, "once the port reads again, the change is admitted");
    node_close(&n);
}

int main(void)
{
    printf("\n=== port.access.undo through the daemon: accepted changes only, to the recorded prior state ===\n\n");
    if (getuid() == 0) { printf("    refusing to run as root\n"); return 1; }
    snprintf(g_dir, sizeof(g_dir), "/tmp/virp-port-undo-XXXXXX");
    if (!mkdtemp(g_dir)) { printf("    FAIL: mkdtemp\n"); return 1; }
    virp_driver_t driver = { .name = "port-undo-fixture", .vendor = VIRP_VENDOR_CISCO_IOS,
        .connect = fx_connect, .disconnect = fx_disconnect,
        .execute = fx_execute, .route_command = fx_route };
    if (virp_driver_register(&driver) != VIRP_OK) { printf("    FAIL: driver\n"); return 1; }

    case_rejected();
    case_not_sent();
    case_already_access();
    case_trunk();
    case_uncaptured();
    case_restorable();
    case_changed_since_read();
    case_reread_fails();

    if (failures) {
        printf("\n=== %d check(s) FAILED (fixture kept: %s) ===\n\n", failures, g_dir);
        return 1;
    }
    printf("\n=== PASS: port.access.undo through the daemon (files in %s) ===\n\n", g_dir);
    return 0;
}
