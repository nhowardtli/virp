#ifndef VIRP_POLICY_H
#define VIRP_POLICY_H
#include "virp_driver.h"
#include <sqlite3.h>
#include <sys/types.h>

typedef struct virp_policy virp_policy_t;
typedef struct {
    char command[512], operation[48], resource[96];
    unsigned effect; /* 0 read, 1 change, 2 disruptive */
    unsigned vlan;
    virp_trust_tier_t ceiling;
    /* Gate tier of the operation: GREEN for a read, YELLOW for a change
     * or a SENSITIVE read (device configuration), RED for a disruptive
     * operation. The gate compares it with `ceiling`. */
    virp_trust_tier_t tier;
    /* True for a restoration (e.g. port.access.undo). Never granted by a
     * rule of its own: authority is derived from the forward grant and
     * bound, at reservation, to an outstanding forward change in the
     * journal. */
    bool restoration;
    uid_t uid;
    uint64_t device_id;
} virp_policy_action_t;

/* Closed grammar: no arbitrary shell, user scripts, or caller-supplied effects. */
int virp_policy_classify(virp_vendor_t vendor, const char *command,
                         virp_policy_action_t *out);
/* Embedders supply trusted configuration and an already initialized journal.
 * Production MUST use load(), which authenticates filesystem custody. */
virp_policy_t *virp_policy_parse(const char *json, sqlite3 *journal);
virp_policy_t *virp_policy_load(const char *path, const char *journal_path);
int virp_policy_secure_file(const char *path);
int virp_policy_secure_runtime_file(const char *path);
void virp_policy_close(virp_policy_t *policy);
/* Restart recovery: abandoned 'pending' reservations become UNKNOWN. Done
 * by load(); an embedder restarting on an existing journal must call it. */
int virp_policy_adopt_abandoned(virp_policy_t *policy);
/* Explicit non-agent collector role; cannot overlap an execution principal. */
bool virp_policy_can_append(virp_policy_t *, uid_t, const char *artifact_type);
int virp_policy_check(virp_policy_t *, uid_t, const virp_device_t *,
                      const char *, virp_policy_action_t *, const char **reason);
/* Durable reservation BEFORE dispatch; quotas survive restart and policy edits. */
int64_t virp_policy_reserve(virp_policy_t *, const virp_policy_action_t *,
                            const char **reason);
/* What the device did with a dispatched operation, as far as the daemon
 * could establish. Recorded in the journal when an attempt settles 'done'.
 * ACCEPTED is the only outcome that makes a change something to restore. */
typedef enum {
    VIRP_POLICY_NOT_SENT = 0,   /* nothing reached the device */
    VIRP_POLICY_ACCEPTED,       /* dispatched, device confirmed success */
    VIRP_POLICY_REJECTED        /* dispatched, device refused or failed it */
} virp_policy_outcome_t;
/* A port's configured switchport mode, read from the body of a
 * `show running-config interface PORT`. UNCAPTURED means the body was not
 * a complete stanza for that exact port and nothing may be concluded. */
typedef enum {
    VIRP_PORT_MODE_UNCAPTURED = 0,
    VIRP_PORT_MODE_DEFAULT,     /* no `switchport mode` line: platform default */
    VIRP_PORT_MODE_ACCESS,
    VIRP_PORT_MODE_TRUNK,
    VIRP_PORT_MODE_OTHER        /* dynamic, routed (`no switchport`), anything else */
} virp_port_mode_t;
/* What one `show running-config interface PORT` body says about the port:
 * its switchport mode, and a digest of the stanza itself (the lines from
 * `interface PORT` through `end`, each trimmed, joined by '\n'). The
 * digest is what lets a later read be compared with this one. */
typedef struct {
    virp_port_mode_t mode;
    char sha256[65];
} virp_port_config_t;
/* UNCAPTURED (and an empty digest) unless `a` is a port.config.read and
 * `output` holds exactly one complete stanza (`interface PORT` ... `end`)
 * for a's own port. `out` may be NULL. */
virp_port_mode_t virp_policy_port_config(const virp_policy_action_t *a,
                                         const char *output, size_t len,
                                         virp_port_config_t *out);
/* Settle a reservation. known=false leaves it UNKNOWN and records no
 * outcome. `observed` (may be NULL) is stored only on an ACCEPTED
 * port.config.read. */
int virp_policy_finish(virp_policy_t *, int64_t, bool known,
                       virp_policy_outcome_t outcome,
                       const virp_port_config_t *observed);
/* APPLY-TIME CHECK for a reserved port.access. `output` is a
 * `show running-config interface PORT` body the dispatcher has JUST read
 * from the device, under the device's execution lock, immediately before
 * it would send the change. Returns 0 only if that body is a complete
 * stanza for the reservation's port and is byte-for-byte (as digested)
 * the configuration the reservation was bound to — i.e. the port has not
 * changed since the approved read. Anything else is -1 and the change
 * must not be dispatched. Always -1 for a reservation that is not a
 * pending port.access. */
int virp_policy_apply_check(virp_policy_t *, int64_t reservation,
                            const char *output, size_t len);
/* A narrow dispatch capability, never a general BLACK passthrough. */
bool virp_policy_reboot_permitted(const char *command);
void virp_policy_dispatch_enter(const virp_policy_action_t *action);
void virp_policy_dispatch_leave(void);
#endif
