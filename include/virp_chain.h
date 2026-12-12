/*
 * Copyright (c) 2026 Third Level IT LLC. All rights reserved.
 * VIRP — Verified Infrastructure Response Protocol
 * Primitive 6: Trust Chain — cryptographic audit trail
 *
 * Session-scoped chains with:
 *   - Canonical JSON serialization (sorted keys, compact separators)
 *   - Transactional sequencing (BEGIN IMMEDIATE, sequence at COMMIT)
 *   - HMAC-SHA256 via K_chain (key type 3, separate from K_obs)
 *   - Milestones every 100 entries for streaming verification
 *   - Crash recovery: no gaps (sequence assigned only at COMMIT)
 */

#ifndef VIRP_CHAIN_H
#define VIRP_CHAIN_H

#include "virp.h"
#include "virp_crypto.h"
#include "virp_chainsign.h"
#include <sqlite3.h>
#include <pthread.h>

/* =========================================================================
 * Constants
 * ========================================================================= */

#define VIRP_CHAIN_MILESTONE_INTERVAL  100

/* Historical inline truncation boundary. Only a mismatching body exactly at
 * this size may be a legacy prefix; larger complete bodies must bind. */
#define VIRP_CHAIN_ARTIFACT_CONTENT_MAX 8191
/* Full maximum-size wire observation, base64 prefix plus encoded bytes. */
#define VIRP_CHAIN_OBSERVATION_CONTENT_MAX (7 + 4 * ((VIRP_MAX_MESSAGE_SIZE + 2) / 3))
#define VIRP_CHAIN_GENESIS_PREFIX      "VIRP_CHAIN_GENESIS:"

/* =========================================================================
 * Chain Entry — all stack-allocated, no dynamic memory
 * ========================================================================= */

typedef struct {
    char     session_id[64];
    int64_t  sequence;
    char     chain_entry_hash[65];      /* SHA-256 hex + NUL */
    char     previous_entry_hash[65];
    uint64_t timestamp_ns;              /* Wall clock (informational) */
    uint64_t monotonic_ns;              /* CLOCK_MONOTONIC (ordering) */
    char     artifact_type[16];         /* "observation", "intent", "outcome" */
    char     artifact_id[128];
    char     artifact_hash[65];         /* SHA-256 hex of artifact */
    char     artifact_hash_alg[8];      /* "sha256" */
    char     artifact_schema_version[8]; /* "1" */
    uint32_t signer_node_id;
    char     signer_org_id[64];
    char     chain_hmac[65];            /* HMAC-SHA256 hex of canonical entry */
    /* D-1 detached Ed25519 signature over the SAME canonical bytes (with
     * the VIRP-CHAIN-ENTRY-SIG-v1 domain tag), and the signing key_id.
     * Empty strings when the entry carries no signature (pre-D-1 session,
     * or signing-off chain). Never part of the canonical — pure sidecar. */
    char     chain_sig[129];            /* 128 hex + NUL, or "" */
    char     chain_sig_key_id[33];      /* 32 hex + NUL,  or "" */
} virp_chain_entry_t;

/* =========================================================================
 * Chain Verify Result
 * ========================================================================= */

/*
 * Which signature era a session belongs to. See sig_era in the verify
 * result for what each value means and why this is a separate axis from
 * `valid`.
 */
typedef enum {
    VIRP_CHAIN_SIG_ERA_NOT_GRADED = 0,
    VIRP_CHAIN_SIG_ERA_UNSIGNED   = 1,
    VIRP_CHAIN_SIG_ERA_FROM_N     = 2,
    VIRP_CHAIN_SIG_ERA_SIGNED     = 3,
} virp_chain_sig_era_t;

/* Stable name for an era, for output and JSON. Never NULL. */
const char *virp_chain_sig_era_name(virp_chain_sig_era_t era);



typedef struct {
    bool     valid;
    int64_t  from_sequence;
    int64_t  to_sequence;
    int64_t  entries_checked;
    int64_t  first_broken;              /* -1 if none */
    char     error_detail[256];
    /* Artifact binding (2026-08-06). Entries whose stored body hashes to
     * the entry's artifact_hash are counted verified; entries the chain
     * format cannot bind — no body retained, or an INDIRECT-commitment
     * type whose hash commits to a signed observation the chain does not
     * hold — are counted UNVERIFIABLE and never as verified. valid stays
     * true for those: unverifiable is a retention limit, not tampering.
     * A body that IS retained and does NOT hash to its commitment is
     * tampering and clears valid. */
    int64_t  artifacts_bound;
    int64_t  artifacts_unverifiable;

    /* =====================================================================
     * D-1 asymmetric tier (Ed25519 detached signatures). All PURE-ADDITION
     * counters — the fields above keep their exact pre-D-1 meaning, and a
     * verifier run without a public key leaves everything here zero/false.
     *
     * Three independent tiers, reported together:
     *   keyless    hash + link + completeness (no secrets). head_authenticated
     *              is false: the head's length claim is unverified.
     *   symmetric  adds HMAC under K_chain. have_chain_key drives it; when
     *              set, head_hmac_ok authenticates the head length claim.
     *   asymmetric adds Ed25519 under the PUBLIC key only. sig_checked is
     *              set when a public key was supplied.
     * ===================================================================== */
    bool     hmac_checked;      /* K_chain was supplied and HMACs verified   */
    bool     sig_checked;       /* a public key was supplied and sigs graded */
    bool     head_authenticated;/* head length claim authenticated (HMAC or
                                 * Ed25519, per tier)                        */
    bool     head_hmac_ok;      /* head HMAC verified (symmetric tier)       */
    bool     head_sig_ok;       /* head Ed25519 signature verified           */

    /* Per-entry signature accounting (asymmetric tier). In a HEAD-SIGNED
     * session every entry MUST carry a signature under the head's key_id;
     * a missing signature or a key_id that differs from the head's is a
     * FAIL at the same severity as a stripped signature (the sig columns
     * sit outside the canonical, so the signature is their only integrity
     * protection). entries_signed counts entries whose Ed25519 verified;
     * a mismatch clears valid and sets first_broken. */
    int64_t  entries_signed;
    int64_t  entries_unsigned;  /* entries with no signature in an UNSIGNED
                                 * (pre-D-1) session — informational, never
                                 * a failure                                 */

    /* Whole-session soft outcome (NOT a failure): the session IS signed but
     * the verifier was not given this session's public key, so signatures
     * could not be checked. Set only when sig_checked would otherwise apply
     * and the key_id did not match verify_key_id. */
    bool     sig_key_unavailable;

    /* =====================================================================
     * SIGNATURE ERA (HAM item 7, reworked 2026-09-07).
     *
     * `valid` answers "is the chain intact". It does NOT answer "were the
     * signatures checked", and conflating the two is how an unsigned-era
     * session came to read exactly like a fully verified one. On 313 that
     * was 17 sessions printing VALID with nothing behind it.
     *
     * The era is a SEPARATE axis, always reported:
     *
     *   NOT_GRADED  no public key supplied, or the columns do not exist:
     *               the asymmetric tier did not run and claims nothing.
     *   UNSIGNED    no signature on any entry and none on the head. There
     *               is nothing to strip because nothing was ever there.
     *               Provably a pre-signing session. NOT clean.
     *   FROM_N      an unsigned PREFIX followed by a signed suffix: the
     *               session was open across the moment signing began.
     *               Allowed only when EVERY one of these holds, each
     *               pinned by its own test:
     *                 1. exactly ONE transition, unsigned -> signed.
     *                    Never signed -> unsigned, never two.
     *                 2. the head is signed.
     *                 3. the first signed entry is at or after the
     *                    CUTOVER INSTANT, derived from the chain itself
     *                    (virp_chain_cutover_ns), never from a flag.
     *                 4. every entry after the transition verifies.
     *                 5. the hash chain is intact across the transition.
     *               sig_transition_seq carries where it happened.
     *               NOT clean.
     *   SIGNED      every entry carries a verifying signature. Clean.
     *
     * Any other shape -- a gap anywhere but sequence 0, or sequence 0
     * unsigned with any other gap -- clears `valid` and is a FAILURE. A
     * verifier cannot tell a cutover gap from a stripped signature by
     * looking at the entry, so it does not try.
     *
     * `valid_signed` is the one flag a caller should gate a clean bill of
     * health on: valid AND the era is SIGNED. It is deliberately not
     * `valid`, so existing callers that check `valid` keep their meaning
     * ("the chain is intact") and have to opt in to the stronger claim.
     * ===================================================================== */
    virp_chain_sig_era_t sig_era;
    bool     valid_signed;      /* valid && sig_era == SIGNED */
    int64_t  first_unsigned;    /* lowest unsigned sequence, or -1 */
    int64_t  sig_transition_seq;/* FROM_N: first SIGNED sequence, else -1 */
    char     sig_key_id[VIRP_CHAINSIGN_KEYID_HEX]; /* the session's signing
                                 * key_id as read from the head/entries, or
                                 * "" if the session is unsigned            */

    /* =====================================================================
     * OPEN EXECUTIONS (Sep 1 review, Task 5). PURE ADDITION, never a
     * failure. Under evidence_required the daemon commits a gate_intent
     * entry BEFORE dispatching a command and a closer (gate_execution, or
     * outcome for an approved apply) AFTER, the closer naming the intent's
     * chain_entry_hash as intent_entry_hash in its stored body. An intent
     * whose closer exists anywhere in the database is CLOSED; one with no
     * closer is OPEN: the daemon died (or was killed) between the two —
     * "attempted, disposition unknown" — and the target must be reconciled
     * out-of-band. valid stays true: every entry present still hashes,
     * links and authenticates; an open execution is a gap in what
     * happened AFTER the chain's last word, not a gap in the chain.
     * ===================================================================== */
    int64_t  executions_open;
    int64_t  executions_closed;

    /* =====================================================================
     * VERIFIER_ERROR (HAM review 2026-09-06, item 13). THE VERIFIER
     * FAILED, not the evidence.
     *
     * A storage or IO failure while verifying is a statement about this
     * RUN, never about the chain. Before this existed, a failed SQLite
     * prepare in the artifact-binding check returned the same 0 that
     * "no body was retained" returns, so an operator saw "binding
     * unverifiable" — an evidence grade — for what was actually the
     * verifier being unable to read the store.
     *
     * When set, `valid` is false and every count in this struct is
     * INCOMPLETE. It is not a tamper signal and must never be rendered
     * as one, and it must never be diluted into UNVERIFIABLE.
     * ===================================================================== */
    bool     verifier_error;
    char     verifier_error_detail[256];
} virp_chain_verify_result_t;

/* =========================================================================
 * Artifact type policy — one definition, used by the external append path
 * (to refuse forgeries) and by the verifier (to grade binding honestly)
 * ========================================================================= */

/*
 * Types the DAEMON mints on internal paths and an external socket client
 * may never claim: "approval" and "proposal" (src/virp_approval.c),
 * "outcome", "gate_rejection" and "gate_execution" (src/virp_onode.c),
 * "validation" (src/virp_validator.c). A chain reader treats these as
 * semantic records of the approval/gate/validation flows, so accepting one
 * from a socket client makes a forged record indistinguishable from a
 * minted one.
 *
 * "gate_execution" is reserved for the same reason as "gate_rejection",
 * and more sharply: it is the record that an action WAS executed and what
 * the device returned (by digest). A client able to mint one could
 * manufacture evidence of an execution that never happened, or of a
 * response body it chooses the digest for.
 *
 * "gate_intent" (Sep 1 review, Task 5) is the pre-execution record that
 * gates dispatch under evidence_required. Reserved because a client able
 * to mint one could plant an OPEN execution the verifier would then
 * report against a device nothing ever touched.
 */
bool virp_chain_type_is_daemon_reserved(const char *artifact_type);

/*
 * INDIRECT-commitment types: artifact_hash commits to a SIGNED
 * OBSERVATION that the chain does not retain, while the stored body is
 * the plain JSON. sha256(body) therefore does not equal artifact_hash by
 * design, and the entry cannot be bound from within the chain. Matches
 * INDIRECT_COMMITMENT_TYPES in report/verify.py.
 *
 * DEFERRED (2026-08-06): the honest fix is an explicit commitment_mode
 * field inside the HMAC'd canonical object, so both modes are defined and
 * verifiable rather than one being UNVERIFIABLE. That changes the
 * canonical form and belongs in the same change window as the provenance
 * field and a chain format version bump.
 */
bool virp_chain_type_is_indirect(const char *artifact_type);

/*
 * Types an external client may submit at all. Anything else — including a
 * wholly invented type — is refused rather than recorded as if meaningful.
 */
bool virp_chain_type_is_external_allowed(const char *artifact_type);

/*
 * The federation-bridge provenance types (fed_request / fed_observation /
 * fed_outcome), whose correlation-keyed artifact_ids promise
 * one-id-one-body. For these — and only these — the append path refuses
 * an id reuse with different bytes (GATE 5), enforced inside the append
 * transaction itself.
 */
bool virp_chain_type_is_federation(const char *artifact_type);

/*
 * SHA-256 hex of the bytes an artifact_hash commits to. Bodies are stored
 * either as "base64:<b64>" (signed wire messages) or as literal text, and
 * the commitment is over the DECODED bytes in the first case — the same
 * rule report/verify.py decode_artifact() applies. Returns
 * VIRP_ERR_INVALID_LENGTH if a base64 body does not decode.
 */
virp_error_t virp_chain_artifact_digest(const char *artifact_content,
                                        char out_hex[65]);

/*
 * The EXACT bytes virp_chain_artifact_digest() hashes, for a caller that
 * must also verify a signature over them (chain_append's observation
 * gate). Deliberately the same decoder: verifying bytes recovered by a
 * second, independent decoder would risk binding a hash to one byte
 * string while checking a signature over another.
 */
virp_error_t virp_chain_artifact_bytes(const char *artifact_content,
                                       uint8_t *out, size_t out_max,
                                       size_t *out_len);

/* =========================================================================
 * Chain State — owns the SQLite database and prepared statements
 * ========================================================================= */

typedef struct {
    sqlite3            *db;
    virp_signing_key_t  chain_key;      /* K_chain, separate from K_obs */
    uint32_t            node_id;
    char                org_id[64];
    sqlite3_stmt       *stmt_insert;
    sqlite3_stmt       *stmt_get_last;
    sqlite3_stmt       *stmt_get_range;
    sqlite3_stmt       *stmt_insert_milestone;
    /* Signed per-session head record (chain_heads table) */
    sqlite3_stmt       *stmt_head_upsert;
    sqlite3_stmt       *stmt_head_get;
    /* Intent store prepared statements */
    sqlite3_stmt       *stmt_intent_insert;
    sqlite3_stmt       *stmt_intent_get;
    sqlite3_stmt       *stmt_intent_execute;
    /* Artifact store */
    sqlite3_stmt       *stmt_artifact_insert;

    /* =====================================================================
     * D-1 detached Ed25519 chain signing — PURE ADDITION. When disabled
     * (the default, and every pre-D-1 deployment) none of this is touched
     * and the append path, the schema on disk and every hash/HMAC are
     * byte-identical to the pre-D-1 tree.
     * ===================================================================== */

    /* Writer side: set by virp_chain_enable_signing(). When true, every
     * append also Ed25519-signs the canonical bytes and the head canonical
     * and stores the signatures + key_id in the sig columns. */
    /* Opt-in native audit-session namespace; set once before workers start. */
    char                   native_epoch[17];
    bool                   sign_enabled;
    virp_chainsign_key_t   sign_key;
    /* Insert / head-upsert variants that also bind the sig columns. Prepared
     * only when sign_enabled; the unsigned statements above are used
     * otherwise, so a signing-off chain issues the exact pre-D-1 SQL. */
    sqlite3_stmt          *stmt_insert_signed;
    sqlite3_stmt          *stmt_head_upsert_signed;

    /* Read side: whether the sig columns exist in this database. Detected
     * at open from PRAGMA table_info; drives which SELECT is used and lets
     * the verifier grade signatures only where they can exist. A chain that
     * never enabled signing has these false and reads exactly as before. */
    bool                   entry_sig_cols;   /* chain_entries has chain_sig */
    bool                   head_sig_cols;    /* chain_heads has head_sig   */

    /* Verifier side (virp_chain_open_verifier_ex): the public key to check
     * chain/head signatures against, and whether one was supplied. No
     * secret material. */
    bool                   verify_sig_enabled;
    uint8_t                verify_pub[VIRP_CHAINSIGN_PK_SIZE];
    char                   verify_key_id_hex[VIRP_CHAINSIGN_KEYID_HEX];
    /* Transient, set by chain_verify_session_locked before it calls the
     * range walker and cleared after: this session IS signed but under a
     * key_id the verifier was not given, so per-entry signatures must be
     * SKIPPED (a soft whole-session outcome) rather than FAILED. Guarded by
     * the chain lock like every other verify field. */
    bool                   sig_key_unavailable_session;

    /* =====================================================================
     * VERIFY-SCOPED LOOKUP MAPS (perf/verify-closer-map, 2026-09-07).
     *
     * The evidence-required grading used to re-scan the whole database
     * once per entry it graded: every gate_intent triggered a full join
     * over all closers WITH their bodies, and every intent carrying an
     * approval hash triggered a full join over all intent bodies. Two
     * quadratic terms. Measured on .211 (349,697 entries, 21,793
     * intents, 95,273 closers): 0.37 s per closer scan x 21,793 = 2.3
     * HOURS, and the intent scan on top of it.
     *
     * Both are now built ONCE per verify call, lazily on first use, and
     * freed when the walk ends. The grading answers are byte-identical:
     * these are the same rows, read once instead of N times.
     *
     * Opaque here; the layout is private to src/virp_chain.c.
     * ===================================================================== */
    void                  *closer_map;      /* chain_closer_ref_t[]  */
    size_t                 closer_map_n;
    bool                   closer_map_built;
    void                  *intent_map;      /* chain_intent_ref_t[]  */
    size_t                 intent_map_n;
    bool                   intent_map_built;
    /* Verifier tier selection: whether K_chain was supplied (HMAC tier).
     * Keyless verification sets this false — hash+link+completeness only,
     * head length claim UNAUTHENTICATED. The writer path always has the
     * key and leaves this true. */
    bool                   have_chain_key;

    /* Set by virp_chain_open_verifier(): the connection is
     * SQLITE_OPEN_READONLY and every mutating entry point returns
     * VIRP_ERR_CHAIN_READONLY. */
    bool                read_only;
    /* Verifier-open only: the database predates the chain_heads table
     * (legacy shape). Chain length cannot be authenticated; sessions
     * report LEGACY_CHAIN / COMPLETENESS_UNPROVABLE instead of the DB
     * being migrated under the auditor. */
    bool                legacy_no_heads;

    /*
     * Serializes ALL chain operations. The db + prepared statements above
     * are shared mutable state; sqlite3_stmt objects are not safe to use
     * from concurrent threads. Snow's cage operator drives concurrent
     * traffic, so every public chain entry point takes this lock for the
     * duration of its DB work. Non-recursive: public wrappers lock once and
     * call an internal *_locked core; cores call other cores directly, so
     * the lock is never re-entered. Held only inside the chain module (which
     * never acquires exec_mutex), so there is no lock-ordering/deadlock risk
     * with the execute path.
     */
    pthread_mutex_t     lock;
} virp_chain_state_t;

/* =========================================================================
 * Lifecycle
 * ========================================================================= */

/*
 * Initialize the chain database.
 *   db_path:       Path to SQLite database file
 *   chain_key_path: Path to 32-byte chain key (VIRP_KEY_TYPE_CHAIN)
 *   node_id:       This node's identity
 *   org_id:        Organization identifier (e.g. "local")
 */
virp_error_t virp_chain_init(virp_chain_state_t *state,
                             const char *db_path,
                             const char *chain_key_path,
                             uint32_t node_id,
                             const char *org_id);

/*
 * D-1: turn on detached Ed25519 chain signing for a chain opened with
 * virp_chain_init(). PURE ADDITION and OPT-IN: a daemon that never calls
 * this behaves exactly as pre-D-1 — signing off, on-disk schema untouched,
 * every hash/HMAC byte-identical. Rollback is simply not calling it.
 *
 * On success:
 *   - loads the per-node chain-signing SECRET key from sk_path (obskey
 *     custody gate: regular file, 0600/0400, owner==euid or root, 64 bytes);
 *   - adds the signature columns to chain_entries (chain_sig,
 *     chain_sig_key_id) and chain_heads (head_sig, head_sig_key_id) via
 *     ALTER TABLE ... ADD COLUMN IF the columns are absent — a metadata-only
 *     change on SQLite (no row rewrite), and NEVER touched when signing is
 *     off, so an opted-out database's schema is bit-for-bit the old one;
 *   - prepares the signing INSERT/head-upsert variants.
 *
 * From the next append on, every entry and head this node writes carries a
 * signature over the SAME canonical bytes already hashed and HMAC'd,
 * domain-separated by the VIRP-CHAIN-ENTRY-SIG-v1 / VIRP-CHAIN-HEAD-SIG-v1
 * tags. Old entries in the same database are left exactly as they are (no
 * migration, no backfill — per-session chains restart at 0, so a node born
 * dual-signed has no old entries in its new sessions).
 *
 * Refuses on a read-only handle (VIRP_ERR_CHAIN_READONLY) and on any key
 * or schema error (the caller must treat failure as fatal if it intended
 * to sign — never fall back to signing-off silently).
 */
virp_error_t virp_chain_enable_signing(virp_chain_state_t *state,
                                       const char *sk_path);

/*
 * Open an existing chain database for VERIFICATION ONLY.
 *
 * virp_chain_init() is the daemon's open: it creates schema, migrates
 * legacy shapes, sets WAL, and backfills trust-on-upgrade head records —
 * every one of which REWRITES the database. An offline verifier must
 * never do any of that: a verifier that manufactures the head record it
 * then checks has blessed the very length claim it exists to test.
 *
 * This open:
 *   - opens the file SQLITE_OPEN_READONLY (missing file is an error,
 *     never created) and additionally sets PRAGMA query_only=ON;
 *   - runs no schema ensure, no migration, no backfill;
 *   - requires chain_entries to exist (else VIRP_ERR_CHAIN_DB — not a
 *     chain database);
 *   - tolerates a legacy database with no chain_heads table: the handle
 *     opens, state->legacy_no_heads is set, and every session verifies
 *     as invalid with "LEGACY_CHAIN ... COMPLETENESS_UNPROVABLE" —
 *     reported, not migrated;
 *   - leaves a legacy UNIQUE(artifact_id) artifacts table untouched
 *     (noted on stderr; verification never reads artifacts).
 *
 * Every mutating chain call on this handle returns
 * VIRP_ERR_CHAIN_READONLY. Close with virp_chain_destroy() as usual.
 *
 * NOTE: a WAL-mode database whose -wal sidecar needs recovery cannot be
 * opened read-only by SQLite; the first query fails and this returns
 * VIRP_ERR_CHAIN_DB. That is fail-closed by design — verify a cleanly
 * copied database file.
 */
virp_error_t virp_chain_open_verifier(virp_chain_state_t *state,
                                      const char *db_path,
                                      const char *chain_key_path,
                                      uint32_t node_id,
                                      const char *org_id);

/*
 * D-1: open an existing chain database read-only for verification at one or
 * more of the three independent tiers. Same read-only, no-migration,
 * no-backfill discipline as virp_chain_open_verifier() (which is now a thin
 * wrapper: HMAC tier, no public key).
 *
 *   chain_key_path == NULL  -> KEYLESS tier: hash + link + completeness
 *                              only. No secret material is loaded. The
 *                              head's length claim is reported
 *                              UNAUTHENTICATED (head_authenticated=false)
 *                              unless a public key authenticates it.
 *   chain_key_path != NULL  -> SYMMETRIC tier: additionally verifies the
 *                              K_chain HMAC on every entry and the head.
 *   pubkey_path    != NULL  -> ASYMMETRIC tier: additionally verifies the
 *                              Ed25519 signature on every entry and the head
 *                              under the PUBLIC key (no secret needed). A
 *                              head-signed session whose signing key_id does
 *                              not match this key verifies at the other
 *                              tiers and is reported sig_key_unavailable
 *                              (a soft, whole-session outcome, never a FAIL).
 *
 * At least one of chain_key_path / pubkey_path SHOULD be given; passing
 * neither is the pure keyless tier and is allowed (the caller asked for it).
 * The tiers compose: e.g. key + pubkey verifies all three. The keyless and
 * HMAC results are byte-for-byte what the pre-D-1 verifier produced.
 */
virp_error_t virp_chain_open_verifier_ex(virp_chain_state_t *state,
                                         const char *db_path,
                                         const char *chain_key_path,
                                         const char *pubkey_path,
                                         uint32_t node_id,
                                         const char *org_id);

/*
 * Append an artifact to the chain for a given session.
 * Transactional: sequence assigned only at COMMIT.
 *
 * On success, populates *entry with the committed chain entry.
 */
/* Start fresh native approval/gate/config sessions without rewriting history.
 * Requires signing, 1..16 ASCII letters/digits/hyphens; immutable per process.
 * Caller-selected observation sessions and every read path remain unchanged. */
virp_error_t virp_chain_set_native_epoch(virp_chain_state_t *state,
                                        const char *epoch);

virp_error_t virp_chain_append(virp_chain_state_t *state,
                               const char *session_id,
                               const char *artifact_type,
                               const char *artifact_id,
                               const char *artifact_hash,
                               virp_chain_entry_t *entry);

/*
 * Append a chain entry AND store the artifact body it commits to, in one
 * SQLite transaction. Either both are durable or neither is: a crash (or
 * a snapshot of the database) can never capture an entry whose committed
 * body is absent, and a failed body store fails the whole append with
 * VIRP_ERR_CHAIN_DB instead of being silently dropped.
 *
 * artifact_content may be NULL or empty, in which case this behaves
 * exactly like virp_chain_append() — an entry-only append (commitment
 * without retained body) remains a deliberate, caller-chosen state, not
 * something a crash can manufacture.
 *
 * Every call site that pairs virp_chain_append() with
 * virp_chain_artifact_store() for the same artifact must use this
 * instead; the split calls are only for bodies stored without a chain
 * entry of their own (e.g. the intent store).
 */
virp_error_t virp_chain_append_with_artifact(virp_chain_state_t *state,
                                             const char *session_id,
                                             const char *artifact_type,
                                             const char *artifact_id,
                                             const char *artifact_hash,
                                             const char *artifact_content,
                                             virp_chain_entry_t *entry);

/*
 * The append for a submission that came from OUTSIDE the daemon — the
 * socket CHAIN_APPEND handler. Same arguments, same transaction and same
 * results as virp_chain_append_with_artifact(), plus one rule that is
 * about external submissions only (security review M6):
 *
 *   ONE OBSERVATION, ONE REGISTRATION. For artifact_type 'observation'
 *   and 'fed_observation', the append is refused with
 *   VIRP_ERR_DUPLICATE_MISMATCH if another entry of either type already
 *   commits to the same artifact_hash under a DIFFERENT artifact_id or in
 *   a DIFFERENT session. A resubmission under the same id in the same
 *   session is not a conflict (it is the retry of a lost ack).
 *
 * The check runs inside the append's own write transaction. Callers that
 * build chains directly (tools, fixtures, the daemon's own records) use
 * the plain appends above and are not subject to it.
 */
virp_error_t virp_chain_append_external(virp_chain_state_t *state,
                                        const char *session_id,
                                        const char *artifact_type,
                                        const char *artifact_id,
                                        const char *artifact_hash,
                                        const char *artifact_content,
                                        virp_chain_entry_t *entry);

/*
 * Verify chain integrity for a sequence range within a session.
 * Re-hashes each entry and verifies HMAC + previous_entry_hash linkage.
 *
 * COMPLETENESS: the caller asserts that entries from_sequence..to_sequence
 * exist. The verifier requires every sequence in that range to be present
 * and valid — a range that ends early (tail truncation), returns zero rows,
 * or is inverted (to < from) yields result->valid == false. Before
 * 2026-08-01 this function verified only the rows the query returned, so
 * deleting the last K entries of a session still verified as valid.
 */
virp_error_t virp_chain_verify(virp_chain_state_t *state,
                               const char *session_id,
                               int64_t from_sequence,
                               int64_t to_sequence,
                               virp_chain_verify_result_t *result);

/*
 * Verify an ENTIRE session against its signed head record.
 *
 * Every append updates, in the same transaction, a per-session head row
 * (chain_heads: last_sequence, last_entry_hash) authenticated by
 * HMAC-SHA256(K_chain). This function:
 *
 *   1. loads the head record and verifies its HMAC;
 *   2. walks sequences 0..head.last_sequence with the completeness rule
 *      above;
 *   3. requires the final verified entry's chain_entry_hash to equal
 *      head.last_entry_hash.
 *
 * This is the call that makes "the whole session verifies" meaningful: a
 * database writer WITHOUT K_chain cannot delete the chain tail undetected,
 * because they can neither forge a head record for the shortened chain nor
 * remove it (a session with entries but no head record fails verification).
 *
 * TRUST BOUNDARY: a holder of K_chain can still rewrite history wholesale,
 * including the head. This authenticates chain length against the same
 * adversary the per-entry HMAC targets — DB write access without the key —
 * and no stronger one. External anchoring remains future work.
 *
 * result->to_sequence is set to the head's last_sequence.
 */
/*
 * THE CUTOVER INSTANT: the timestamp of the earliest signed entry
 * anywhere in this database, or 0 when nothing is signed.
 *
 * Derived from the chain, never from a flag or a config value, because
 * the question SIGNED_FROM_N asks is "was this session open when signing
 * began", and only the chain can answer it. A caller-supplied instant
 * would let whoever supplies it decide which unsigned prefixes are
 * excused.
 */
virp_error_t virp_chain_cutover_ns(virp_chain_state_t *state,
                                   uint64_t *out_ns);

/*
 * Condition 3 of SIGNED_FROM_N, as a predicate: may a session whose
 * first signed entry is at `first_signed_ns` be treated as a cutover
 * session, given `cutover_ns`? Exposed so the rule is testable on its
 * own -- the shape cannot be produced through the append path, because
 * the clock only moves forward and forging it breaks the signature that
 * condition 4 checks first.
 */
bool virp_chain_from_n_temporally_ok(uint64_t first_signed_ns,
                                     uint64_t cutover_ns);

/*
 * CANONICAL-STRING CONFORMANCE (HAM review 2026-09-06, item 12).
 *
 * True iff `s` may appear as a string member of the canonical object
 * that is hashed and HMAC'd per entry. The canonicalizer pastes strings
 * with a raw %s and does not escape, so a value needing escaping would
 * produce canonical bytes that are not JSON -- which producer and
 * verifier would then agree on, identically and wrongly.
 *
 * Rejects '"', '\', control bytes below 0x20, 0x7F, and ill-formed
 * UTF-8. Called at every ingress that populates session_id, artifact_id,
 * artifact_type or signer_org_id, so no caller has to remember.
 *
 * VALIDATION, not a format change: the canonical form is byte-identical
 * for every conformant value, and every entry already written
 * re-verifies unchanged.
 */
bool virp_chain_canonical_string_ok(const char *s);

/* =========================================================================
 * NATIVE SESSION NAMES — one table, used by every producer (issue #34)
 *
 * The daemon mints chain sessions of its own: "gate-enforce:<device>" for
 * every gate verdict and execution, "approval:<device>" for the approval
 * flow, "gate-separator:<device>" for ingress-separator refusals and
 * "node-config:<NODEID>" for the startup configuration record. When a
 * native audit epoch is set, the epoch-scoped kinds are stored as
 * "<name>@<epoch>".
 *
 * Until this table existed each producer pasted its own "prefix:%s"
 * literal, and a consumer that needed to recognise the result (the
 * response validator's manifest session_id check) carried its own,
 * different, idea of what a session name may contain — which is how a
 * manifest citing a real execution came to be MANIFEST_MALFORMED.
 *
 * Producers now build names with virp_chain_native_session_name(); the
 * append path decides epoch scoping from the same table; and consumers
 * recognise names with virp_chain_native_session_parse(). Adding a kind
 * here is the only way to add a native session, and doing so makes every
 * consumer accept it. tests/test_validator_binding.c walks the table and
 * a live daemon's chain to hold that property.
 * ========================================================================= */

typedef enum {
    VIRP_NATIVE_SESSION_APPROVAL = 0,
    VIRP_NATIVE_SESSION_GATE_ENFORCE,
    VIRP_NATIVE_SESSION_GATE_SEPARATOR,
    VIRP_NATIVE_SESSION_NODE_CONFIG,
    /* validate_turn decisions about a turn that names one of the sessions
     * above. The decision is the daemon's record, and it is NOT written
     * into the gate/approval/config session it is about (security review
     * M5): "validation:<subject>" holds it instead. */
    VIRP_NATIVE_SESSION_VALIDATION,
    VIRP_NATIVE_SESSION_KIND_COUNT
} virp_native_session_kind_t;

typedef struct {
    virp_native_session_kind_t kind;
    const char *prefix;         /* text before the ':'                     */
    bool        epoch_scoped;   /* stored as "<name>@<epoch>" when set     */
} virp_native_session_def_t;

/* The definition for a kind, or NULL if kind is out of range. */
const virp_native_session_def_t *
virp_chain_native_session_def(virp_native_session_kind_t kind);

/* The native audit epoch grammar: 1..16 ASCII letters, digits, hyphens. */
#define VIRP_NATIVE_EPOCH_MAX 16
bool virp_chain_native_epoch_ok(const char *epoch);

/*
 * Build the BASE name "<prefix>:<subject>" — what a producer hands to the
 * append path, which adds the epoch itself. Same contract as the snprintf
 * it replaces: returns the would-be length, or a negative value if kind
 * is invalid or an argument is NULL.
 */
int virp_chain_native_session_name(virp_native_session_kind_t kind,
                                   const char *subject,
                                   char *out, size_t out_len);

/*
 * Build the name AS STORED by this chain handle: the base name, plus
 * "@<epoch>" when the kind is epoch-scoped and the handle has a native
 * epoch. This is the session a reader must query. Returns VIRP_OK, or
 * VIRP_ERR_INVALID_LENGTH if the result does not fit out_len or the
 * stored session_id field.
 */
virp_error_t virp_chain_native_session_stored_name(
                                   const virp_chain_state_t *state,
                                   virp_native_session_kind_t kind,
                                   const char *subject,
                                   char *out, size_t out_len);

typedef struct {
    virp_native_session_kind_t kind;
    char subject[64];
    char epoch[VIRP_NATIVE_EPOCH_MAX + 1];   /* "" when no epoch suffix */
} virp_native_session_parts_t;

/*
 * Recognise a native session name, base or stored form. True iff `name`
 * is "<prefix>:<subject>" for a kind in the table, with a non-empty
 * subject that satisfies virp_chain_canonical_string_ok (the only rule
 * the append path itself imposes), optionally followed by "@<epoch>" for
 * an epoch-scoped kind, and the whole name fits the stored session_id
 * field. parts may be NULL.
 */
bool virp_chain_native_session_parse(const char *name,
                                     virp_native_session_parts_t *parts);

/* =========================================================================
 * EVIDENCE RESOLUTION (issue #31)
 *
 * The response validator must know WHAT an evidence_ref points at, not
 * merely that some entry carries the hash. These two calls give it that
 * without teaching it the canonical form or the key material.
 * ========================================================================= */

typedef struct {
    char    session_id[64];
    int64_t sequence;
    char    artifact_type[16];
} virp_chain_ref_t;

/*
 * Every chain entry that commits to artifact_hash, as (session, sequence,
 * type) references, up to out_max. Two indexed lookups, never a table
 * scan: entries whose body is retained are found in ANY session through
 * the artifacts hash index; entries in the `sessions` the caller names
 * are found whether or not a body was retained. A body-less entry in a
 * session the caller did not name is therefore not reported — the caller
 * must treat "not found" as "not usable", never as proof of absence
 * chain-wide. *truncated is set when more than out_max matched.
 *
 * Order: the named sessions first, in the order given, then every other
 * session; and within each, entries of `first_type` (may be NULL) before
 * the rest. A caller looking for one type of record in one session
 * therefore sees it even when out_max is exhausted by other commitments
 * to the same hash.
 */
virp_error_t virp_chain_find_commitments(virp_chain_state_t *state,
                                         const char *artifact_hash,
                                         const char *first_type,
                                         const char *const *sessions,
                                         size_t n_sessions,
                                         virp_chain_ref_t *out,
                                         size_t out_max,
                                         size_t *out_n,
                                         bool *truncated);

typedef enum {
    VIRP_CHAIN_ENTRY_AUTHENTIC = 0,
    VIRP_CHAIN_ENTRY_MISSING,        /* no such (session, sequence)          */
    VIRP_CHAIN_ENTRY_HASH_MISMATCH,  /* canonical does not hash to the entry */
    VIRP_CHAIN_ENTRY_HMAC_MISMATCH,  /* K_chain HMAC does not verify         */
    VIRP_CHAIN_ENTRY_SIG_MISSING,    /* signing node, entry carries no sig   */
    VIRP_CHAIN_ENTRY_SIG_INVALID,    /* wrong key_id or Ed25519 failed       */
    VIRP_CHAIN_ENTRY_BODY_ABSENT,    /* no body retained to bind             */
    VIRP_CHAIN_ENTRY_BODY_MISMATCH   /* retained body does not hash to
                                      * artifact_hash                        */
} virp_chain_entry_auth_t;

/*
 * Authenticate ONE entry and hand back the body it commits to.
 *
 * Checked, in order, every one fail-closed:
 *   1. the entry exists;
 *   2. its canonical form hashes to chain_entry_hash;
 *   3. the K_chain HMAC verifies — and a handle with no K_chain cannot
 *      authenticate anything (VIRP_ERR_KEY_NOT_LOADED);
 *   4. on a handle with chain signing ENABLED, the entry carries an
 *      Ed25519 signature under this node's own signing key and it
 *      verifies. A signing node accepts no unsigned entry;
 *   5. a body is retained and hashes to artifact_hash.
 *
 * This authenticates the entry itself. It does not walk the session's
 * prev-hash linkage or the signed head; virp_chain_verify_session does.
 *
 * On VIRP_CHAIN_ENTRY_AUTHENTIC, *entry is populated and *body is a
 * malloc'd NUL-terminated copy the caller frees. On any other status
 * *body is NULL. Returns VIRP_OK whenever a status was determined.
 */
virp_error_t virp_chain_authenticate_entry(virp_chain_state_t *state,
                                           const char *session_id,
                                           int64_t sequence,
                                           virp_chain_entry_t *entry,
                                           char **body,
                                           virp_chain_entry_auth_t *auth);

/* Artifact commitments are exactly 32 bytes encoded as lowercase hex. */
bool virp_chain_artifact_hash_ok(const char *s);

virp_error_t virp_chain_verify_session(virp_chain_state_t *state,
                                       const char *session_id,
                                       virp_chain_verify_result_t *result);

/*
 * List sessions, most recently written first (2026-09-15, for the
 * operator shell's `show chain`). READ-ONLY. Writes a JSON document
 *
 *   {"sessions":[{"session_id":"…","first_sequence":N,"last_sequence":N,
 *                 "entries":N,"last_timestamp_ns":N}, …],
 *    "count":N,"limit":N,"truncated":false}
 *
 * into out (NUL-terminated), at most `limit` sessions (1..
 * VIRP_CHAIN_LIST_SESSIONS_MAX; 0 means the default). count is the number
 * of sessions actually listed. truncated is true when the buffer filled
 * before `limit` rows were written — rows are whole or absent, never cut.
 * session_id values are embedded raw: every one passed
 * virp_chain_canonical_string_ok at ingress, so none carries a quote,
 * backslash or control byte.
 */
#define VIRP_CHAIN_LIST_SESSIONS_DEFAULT 20
#define VIRP_CHAIN_LIST_SESSIONS_MAX     200
virp_error_t virp_chain_list_sessions(virp_chain_state_t *state, int limit,
                                      char *out, size_t out_len,
                                      size_t *written);

/*
 * Get the last chain entry for a session.
 * Returns VIRP_ERR_CHAIN_SEQUENCE if no entries exist.
 */
virp_error_t virp_chain_get_last(virp_chain_state_t *state,
                                 const char *session_id,
                                 virp_chain_entry_t *entry);

/*
 * Set *exists to true iff any chain entry has the given artifact_id.
 * Used by the approval flow to detect an existing OUTCOME (artifact_id
 * "outcome:<proposal_id>") — the L1 enforcement point. Returns VIRP_OK
 * on a successful query (whether or not it matched), an error otherwise.
 */
virp_error_t virp_chain_artifact_type_exists(virp_chain_state_t *state,
                                             const char *artifact_id,
                                             const char *artifact_type,
                                             bool *exists);

virp_error_t virp_chain_artifact_exists(virp_chain_state_t *state,
                                        const char *artifact_id,
                                        bool *exists);

/*
 * Set *exists to true iff a BODY with the given artifact_hash is stored
 * in the artifacts table — of ANY artifact_type. Distinct from
 * virp_chain_artifact_exists() above in both the table it reads and the
 * question it answers: that one asks whether an entry was appended, this
 * one whether the bytes it committed to were retained. NOT a commitment
 * check and no longer consulted by chain_append's fed_outcome gate (Sep
 * 1 review, Task 3): being type-blind, it let a fed_request body stand
 * in for the observation an outcome cited. GATE 4 asks
 * virp_chain_entry_commits_to() only. Retained for the atomicity fault-
 * injection test, which asks precisely the bytes-retained question.
 * Returns VIRP_OK on a successful query (whether or not it matched).
 */
virp_error_t virp_chain_artifact_body_exists(virp_chain_state_t *state,
                                             const char *artifact_hash,
                                             bool *exists);

/*
 * Set *exists to true iff a chain ENTRY of an observation type
 * ('observation'/'fed_observation') commits to the given artifact_hash —
 * i.e. the observation was appended, whether or not its body bytes were
 * retained. This is what the fed_outcome gate must ask about a citation:
 * an outcome naming a hash the chain committed to is BACKED even if the
 * body is not stored (an oversized, commitment-only observation). Distinct
 * from virp_chain_artifact_body_exists(), which asks whether the BYTES
 * were retained. Returns VIRP_OK on a successful query (matched or not).
 */
virp_error_t virp_chain_entry_commits_to(virp_chain_state_t *state,
                                         const char *artifact_hash,
                                         bool *exists);

/*
 * Set *exists to true iff a chain ENTRY of type 'fed_error' commits to
 * the given artifact_hash. The other half of GATE 4's question: an
 * outcome that cites `error_sha256` is backed by the bridge's own
 * hash-committed account of why the exchange ended, never by signed
 * evidence — such an outcome may not claim execution. Deliberately a
 * separate entry point from virp_chain_entry_commits_to() so the two
 * questions cannot be confused by passing a type string.
 * Returns VIRP_OK on a successful query (matched or not).
 */
virp_error_t virp_chain_error_entry_commits_to(virp_chain_state_t *state,
                                               const char *artifact_hash,
                                               bool *exists);

/*
 * Count committed gate_intent entries whose body cites approval_entry_hash
 * (Sep 1 review, Task 5 / 1.1). The daemon's apply-time replay guard: a
 * count >= 1 before appending a new intent for an approved apply means the
 * approval was already spent (chain is authority; closes the crash window
 * between intent commit and the consumed.list cache write). The verifier
 * flags count > 1 as a double-spend. Returns VIRP_OK on a clean query.
 */
virp_error_t virp_chain_count_intents_for_approval(virp_chain_state_t *state,
                                                   const char *approval_entry_hash,
                                                   int *count);

/*
 * Security review H1 — the two replay keys that do not depend on the
 * unsigned chain-hash line of the on-disk approval record.
 *
 * count_intents_for_proposal: committed gate_intent entries whose body
 * names this proposal id. approval_entry_hash: the entry hash of the
 * 'approval' entry the daemon appended as "approval:<proposal_id>";
 * *count is how many such entries exist and out_hash is filled only when
 * that is exactly one. Both are read-only and return VIRP_OK on a
 * successful query whether or not anything matched.
 */
virp_error_t virp_chain_count_intents_for_proposal(virp_chain_state_t *state,
                                                   const char *proposal_id,
                                                   int *count);
virp_error_t virp_chain_approval_entry_hash(virp_chain_state_t *state,
                                            const char *proposal_id,
                                            char out_hash[65],
                                            int *count);

/*
 * Set *conflict to true iff the artifacts table already holds a body
 * under the given artifact_id whose artifact_hash DIFFERS from the one
 * supplied; a byte-identical resubmission (same id, same hash) is NOT a
 * conflict. Reads only the artifacts table: a commitment-only append
 * stores no body row and so does not arm the gate. Returns VIRP_OK on a
 * successful query (whether or not it matched).
 *
 * READ-ONLY PROBE, NOT ENFORCEMENT (F4, 2026-08-17): an answer obtained
 * here is stale the moment the call returns — nothing stops a concurrent
 * append committing between this check and any act taken on it, which is
 * exactly what happened when GATE 5 relied on it. The enforcing copy of
 * this query runs INSIDE the append transaction (chain_append_locked),
 * where the answer and the act commit atomically. Both read chain_entries,
 * not artifacts: the chain is the authority on what a correlation id
 * committed to, so a commitment-only prior (no body row) is still seen.
 */
virp_error_t virp_chain_artifact_id_conflict(virp_chain_state_t *state,
                                             const char *artifact_id,
                                             const char *artifact_hash,
                                             bool *conflict);

/*
 * Clean up all resources.
 */
void virp_chain_destroy(virp_chain_state_t *state);

/* =========================================================================
 * Durable Intent Store — intents survive process restarts
 *
 * Stored in the same chain.db. The O-Node owns the DB; the MCP server
 * (which may be a short-lived process) calls through the Unix socket.
 * ========================================================================= */

typedef struct {
    char     intent_id[128];
    char     intent_hash[65];
    char     confidence[16];
    int64_t  expires_at_ns;
    int32_t  max_commands;
    int32_t  commands_executed;
    char     signature_hmac[65];
    int64_t  signature_seq;
    int64_t  signature_timestamp_ns;
    int64_t  created_at_ns;
    /* Large text fields — caller provides buffers */
    char     intent_json[8192];
    char     proposed_actions[8192];
    char     constraints[512];
} virp_intent_entry_t;

/*
 * Store an intent in the durable DB. Returns the stored entry
 * with signature fields populated.
 */
virp_error_t virp_chain_intent_store(virp_chain_state_t *state,
                                      virp_intent_entry_t *entry);

/*
 * Retrieve an intent by ID. Returns VIRP_ERR_INTENT_NOT_FOUND if missing.
 */
virp_error_t virp_chain_intent_get(virp_chain_state_t *state,
                                    const char *intent_id,
                                    virp_intent_entry_t *entry);

/*
 * Atomically increment commands_executed. Returns updated entry.
 * Returns VIRP_ERR_INTENT_EXHAUSTED if max_commands already reached.
 */
virp_error_t virp_chain_intent_execute(virp_chain_state_t *state,
                                        const char *intent_id,
                                        virp_intent_entry_t *entry);

/* =========================================================================
 * Artifact Store — persists raw payloads alongside chain hashes
 * ========================================================================= */

/*
 * Store an artifact's raw content in the artifacts table.
 * artifact_id must match the chain_entries.artifact_id for cross-reference.
 * Returns VIRP_ERR_NULL_PTR if any parameter is NULL or content is empty.
 *
 * Storage is keyed by (artifact_id, artifact_hash) — the pair the chain
 * entry commits to — never by artifact_id alone. A colliding artifact_id
 * carrying DIFFERENT content stores a second row; nothing ever displaces
 * previously stored bytes (2026-08-03 production audit: a second-
 * resolution id collision under the old UNIQUE(artifact_id) + OR REPLACE
 * silently destroyed one observation's evidence). An identical
 * (artifact_id, artifact_hash) re-store is idempotent. Readers resolving
 * a chain entry to its body MUST join on both columns; an id-only lookup
 * can return a different entry's evidence.
 */
virp_error_t virp_chain_artifact_store(virp_chain_state_t *state,
                                        const char *artifact_id,
                                        const char *artifact_type,
                                        const char *artifact_content,
                                        const char *artifact_hash,
                                        const char *session_id);

#endif /* VIRP_CHAIN_H */
