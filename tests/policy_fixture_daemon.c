/*
 * Copyright (c) 2026 Third Level IT LLC. All rights reserved.
 * VIRP — owner-policy integration fixture daemon (TEST ONLY)
 *
 * The production daemon (virp-onode-prod) refuses to start without an
 * owner policy and journal in ROOT custody (virp_policy_load): root-owned
 * files under root-owned, non-writable ancestors. An unprivileged test
 * run cannot satisfy that, and must not be given a switch that skips it.
 *
 * This fixture is the isolated harness for that case. It is a separate
 * executable, never installed, that runs the SAME daemon code
 * (onode_start, the socket dispatcher, the gate, the chain, the response
 * validator, the owner-policy admission and journal) with exactly two
 * substitutions, both stated here so no result is over-read:
 *
 *   1. CUSTODY. The policy is attached through virp_policy_parse(), the
 *      embedder entry point, from a file this user owns. Nothing here
 *      exercises virp_policy_load()'s filesystem-custody checks, and the
 *      one peer that can connect is the daemon's own uid — production
 *      forbids the daemon uid as an agent principal, and a single
 *      unprivileged user cannot be two uids. Root-custody loading is
 *      qualified separately, on a provisioned disposable host.
 *   2. DEVICE TRANSPORT. The device is the in-memory mock driver. No
 *      network I/O happens.
 *
 * Everything else — owner-policy check and durable reservation before
 * dispatch, mandatory execution evidence, signed observations, the
 * policy's refusal of agent chain_append/signing/shutdown — is the
 * production behaviour, because it is the production code.
 *
 * Usage: policy_fixture_daemon <private-dir> <policy-schema.sql>
 *   <private-dir> must exist, be owned by the caller and be mode 0700.
 *   Creates onode.sock, chain.db, chain.key, okey.bin, policy.db,
 *   owner-policy.json inside it. The policy grants the calling uid
 *   system.read on device "mock-1" and nothing else.
 */
#define _DEFAULT_SOURCE
#define _POSIX_C_SOURCE 200809L
#include "virp.h"
#include "virp_onode.h"
#include "virp_driver.h"
#include "virp_chain.h"
#include "virp_crypto.h"
#include "virp_policy.h"
#include "virp_session.h"
#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

extern void virp_driver_mock_init(void);

static onode_state_t node;

#define DIE(msg) do { fprintf(stderr, "policy fixture: %s\n", msg); return 1; } while (0)

static char *read_all(const char *path)
{
    FILE *f = fopen(path, "r");
    if (!f) return NULL;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return NULL; }
    long n = ftell(f);
    rewind(f);
    if (n < 0 || n > 1024 * 1024) { fclose(f); return NULL; }
    char *s = calloc(1, (size_t)n + 1);
    if (s && fread(s, 1, (size_t)n, f) != (size_t)n) { free(s); s = NULL; }
    fclose(f);
    return s;
}

int main(int argc, char **argv)
{
    if (argc != 3 || strlen(argv[1]) > 128) DIE("usage: <private-dir> <policy-schema.sql>");
    if (getuid() == 0) DIE("refusing to run as root: this is an unprivileged fixture");
    struct stat st;
    if (lstat(argv[1], &st) || !S_ISDIR(st.st_mode) ||
        st.st_uid != geteuid() || (st.st_mode & 077))
        DIE("private dir must exist, be owned by the caller and be mode 0700");
    umask(077);

    char sock[160], db[160], chain_key[160], journal[160], policy_path[160];
#define PATH(dst, name) \
    if (snprintf(dst, sizeof(dst), "%s/" name, argv[1]) >= (int)sizeof(dst)) DIE("path too long")
    PATH(sock, "onode.sock"); PATH(db, "chain.db"); PATH(chain_key, "chain.key");
    PATH(journal, "policy.db"); PATH(policy_path, "owner-policy.json");
#undef PATH

    virp_driver_mock_init();
    if (onode_init(&node, 0x00000E2E, NULL, sock) != VIRP_OK) DIE("onode_init");
    /* okey.bin (documented above): this fixture's DISPOSABLE O-Key, so a
     * test can check the HMAC on a frame the daemon returned. */
    {
        char okey_file[256];
        if (snprintf(okey_file, sizeof(okey_file), "%s/okey.bin", argv[1]) >= (int)sizeof(okey_file) ||
            virp_key_save_file(&node.okey, okey_file) != VIRP_OK) DIE("okey.bin");
    }
    node.ctx = virp_context_new();
    if (!node.ctx) DIE("context");
    /* Production posture: ENFORCE, evidence required (the compiled-in
     * defaults), GREEN ceiling. Not relaxed for the fixture. */
    node.gate_default_mode = GATE_MODE_ENFORCE;
    node.gate_max_tier = VIRP_TIER_GREEN;

    virp_device_t dev;
    memset(&dev, 0, sizeof(dev));
    snprintf(dev.hostname, sizeof(dev.hostname), "mock-1");
    snprintf(dev.host, sizeof(dev.host), "127.0.0.1");
    dev.port = 22;
    dev.vendor = VIRP_VENDOR_MOCK;
    dev.node_id = 0x01010101;
    dev.device_id = 0x11;
    dev.enabled = true;
    if (onode_add_device(&node, &dev) != VIRP_OK) DIE("add device");

    virp_signing_key_t key;
    if (virp_key_generate(&key, VIRP_KEY_TYPE_CHAIN) != VIRP_OK ||
        virp_key_save_file(&key, chain_key) != VIRP_OK) DIE("chain key");
    virp_key_destroy(&key);
    if (virp_chain_init(&node.chain, db, chain_key, node.node_id,
                        "policy-fixture") != VIRP_OK) DIE("chain init");
    node.chain_enabled = true;

    /* Owner policy: the caller may READ mock-1. Nothing else is granted,
     * so every other operation is a BLACK-13 refusal before dispatch. */
    char text[1024];
    int n = snprintf(text, sizeof(text),
        "{\"version\":1,\"max_calls\":1000,\"max_disruptive\":0,"
        "\"max_inflight\":1,\"protected\":[],"
        "\"principals\":[{\"uid\":%u,\"profile\":\"observe\","
        "\"expires\":4102444800,\"rules\":["
        "{\"device_id\":\"0000000000000011\",\"host\":\"127.0.0.1\","
        "\"port\":22,\"vendor\":%d,\"operation\":\"system.read\","
        "\"resource\":\"host\"}]}]}",
        (unsigned)getuid(), (int)VIRP_VENDOR_MOCK);
    if (n < 0 || (size_t)n >= sizeof(text)) DIE("policy text");
    FILE *pf = fopen(policy_path, "w");
    if (!pf || fputs(text, pf) < 0 || fclose(pf) != 0) DIE("write policy");

    char *schema = read_all(argv[2]);
    if (!schema) DIE("cannot read policy schema");
    sqlite3 *jdb = NULL;
    if (sqlite3_open(journal, &jdb) != SQLITE_OK ||
        sqlite3_exec(jdb, schema, NULL, NULL, NULL) != SQLITE_OK)
        DIE("policy journal init");
    free(schema);
    node.policy = virp_policy_parse(text, jdb);
    if (!node.policy) DIE("policy rejected by virp_policy_parse");

    fprintf(stderr, "policy fixture: owner policy attached (uid %u, "
            "system.read on mock-1 only); socket %s\n",
            (unsigned)getuid(), sock);
    virp_error_t result = onode_start(&node);
    onode_destroy(&node);
    sqlite3_close(jdb);
    return result == VIRP_OK ? 0 : 1;
}
