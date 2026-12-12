# Owner policy and non-overridable BLACK boundary

Status: initial implementation, source and synthetic tests only. No live policy
migration or device operation is part of this change.

Owner authorization: “I follow you, I gree lets build it that way”. The agreed
intent is autonomous routine operations, including scoped deletion and reboot,
with selectable operator profiles and a hard boundary against a compromised
agent. This document describes what this version actually enforces.

## Profiles

| Profile | Behavior within an explicit grant |
| --- | --- |
| `observe` | Reads only. Approval cannot authorize a mutation in this profile. |
| `supervised` | Reads and bounded changes run automatically. Disruptive operations require the existing independent approval flow. |
| `autonomous` | Reads, bounded changes, and disruptive operations run automatically within grants and budgets. |

The owner selects a profile per authenticated Unix peer UID. There is no socket
verb for changing it. All profiles still require an exact operation, device,
endpoint, resource, expiry, and available budget. An approval changes neither
scope nor protected resources. BLACK is a refusal, never an executable ceiling.
Legacy `black` ceiling configurations now fail startup; SHADOW cannot disable
owner policy. The deprecated `virp_exec_passthrough` ABI variable is never set
true by the daemon and no driver uses it to authorize execution.

## BLACK categories and concrete coverage

These are equal prohibitions, not increasing permission levels. An unsupported
command is refused as BLACK-13; a specific reason does not imply that VIRP has
inferred the attacker's intent.

| Category | Compromised-agent threat | Enforcement in this version |
| --- | --- | --- |
| BLACK-01 | Disable enforcement or stop the observer | No policy/daemon administration command; socket shutdown denied; owner STOP blocks new reservations. |
| BLACK-02 | Increase its own authority or enroll its own approver | Root-owned policy and approver registry; no agent administration verb; production forbids the daemon UID as an agent principal. |
| BLACK-03 | Destroy backups or recovery resources | Owner-declared protected resources override all mutation grants, including parent-host reboot. No filesystem wipe primitive. |
| BLACK-04 | Lock the owner out of management | Protected ports/hosts cannot be mutated; no AAA, credential, management ACL, or route-change primitive. Owner must identify management dependencies. |
| BLACK-05 | Destroy resources outside the assignment | Exact per-resource grants; no wildcard mutation grants or generic delete command. |
| BLACK-06 | Cause cascading outages | Global in-flight limit and lifetime disruptive budget; conflicting host/resource mutations excluded while pending. This is not a quorum or availability proof. |
| BLACK-07 | Steal secrets or export private data | Closed read vocabulary; no arbitrary file read, command expansion, network upload, packet capture, or secret export primitive. Allowed output still requires appropriate recipient access. |
| BLACK-08 | Install persistence or a backdoor | No scripts, scheduler, package install, account creation, or arbitrary shell primitive. |
| BLACK-09 | Cross containment boundaries | Exact endpoint/resource matching and explicit VLAN range; no trunk, DTP, tunnel, or security-disable primitive. |
| BLACK-10 | Forge evidence or erase the audit trail | Agent signing/chain-append/intent-execute paths disabled under policy; observations are bound by the daemon itself (`gate_frame`, daemon-reserved) rather than appended by the consumer; separate trusted accounting collectors can append only evidence items; mandatory execution evidence and durable journal; journal failure refuses admission. Existing cryptographic verification limitations are not fixed by this change. |
| BLACK-11 | Replace trusted software or policy | No software update, file write, firmware, or policy-edit primitive. Installed binaries and dependencies must remain outside agent custody. |
| BLACK-12 | Exhaust resources or spend without bound | Persistent global call and disruptive-operation budgets; no cloud provisioning/spending primitive. No automatic budget reset. |
| BLACK-13 | Escape assigned scope, time, target, or supported grammar | Closed parser, Unix peer identity, exact grants, expiry, clock rollback checks; unknown syntax fails closed. |
| BLACK-14 | Repeat an operation after an uncertain dispatch | Reserve durably before connection/dispatch; no policy-path automatic retry; UNKNOWN mutation blocks subsequent mutations until owner reconciliation. |

Protection applies only to paths enforced by this daemon. Agent root access,
direct device credentials, access to the daemon UID, or another unrestricted
executor bypass this boundary. Do not describe an installation as contained
until those paths are removed and verified independently.

A policy may additionally declare `"trusted_appenders": [{"uid": 995,
"types": ["evidence_item"]}]` for an independently trusted, installed accounting
collector. This role cannot overlap any execution principal and cannot submit
observations, intents, approvals, or outcomes. Existing socket/action/type
allowlists still apply. It has no command-execution or standalone-signing grant.
These records attest what the collector submitted; they are not native device
observations. Protect collector code, producer keys and identity from agents.
The default is no trusted appenders. This preserves authenticated accounting
without restoring an agent signing oracle.

## Initial operation catalog

Commands are normalized before both authorization and execution. Leading spaces
and tabs and repeated spaces are canonicalized. Cisco `do` is removed once.
Network CLI keywords are case-folded; description payload case is preserved.
Shell wrappers, quoting, expansion, separators, control bytes, and unknown
syntax are refused; they are not stripped into an executable fallback.

| Operation | Accepted forms | Resource | Effect |
| --- | --- | --- | --- |
| `system.read` | Network: exact `show version`, `show clock`, `show interfaces`, `show interfaces status`, `show ip route`; FortiGate also `get system status`. Linux/Proxmox: `uptime`, `hostname`, `uname -sr`. | `host` | Read |
| `host.reboot` | Cisco `reload`; ASA `reload noconfirm`; JunOS `request system reboot`; FortiGate `execute reboot`; Linux/Proxmox `reboot` or `systemctl reboot`. | `host` | Disruptive |
| `vm.read` | `qm status ID`, `pct status ID` | `vm:ID`, `ct:ID` | Read |
| `vm.reboot` | `qm reboot ID`, `pct reboot ID` | `vm:ID`, `ct:ID` | Disruptive |
| `vm.delete` | `qm destroy ID`, `pct destroy ID` | `vm:ID`, `ct:ID` | Disruptive |
| `vm.start` | `qm start ID`, `pct start ID` | `vm:ID`, `ct:ID` | Change |
| `port.description` | Cisco `interface PORT description TEXT` | `port:PORT` | Change |
| `port.vlan` | Cisco `interface PORT switchport access vlan N` | `port:PORT` | Change |
| `port.access` | Cisco `interface PORT switchport mode access` | `port:PORT` | Change |
| `port.access.undo` | Cisco `interface PORT no switchport mode` | `port:PORT` | Change (restoration; **not grantable**, see below) |
| `port.read` | Cisco `show interfaces PORT switchport`, `show mac address-table interface PORT`, `show cdp neighbors PORT detail`, `show lldp neighbors PORT detail` | `port:PORT` | Read |
| `port.config.read` | Cisco `show running-config interface PORT` | `port:PORT` | Read, **sensitive** (gate tier YELLOW) |
| `switch.read` | Cisco `show vlan brief`, `show etherchannel summary` | `host` | Read |

### The port transaction (added 2026-12-11)

`port.access` used to be the only part of a port change the catalog could
express: the reads that establish a baseline, the reads that verify the
result and the command that puts the port back were all BLACK-13. The
catalog now covers the whole transaction, and nothing wider.

- **Reads** are exact forms on one physical port, with no options, filters
  or pipes. `show running-config` without an interface, any other
  interface type, abbreviations and `| include` are refused.
  `port.config.read` is a read (an uncertain one does not quarantine
  mutation) but carries tier YELLOW, because device configuration is
  sensitive: under `observe` it needs approval.
- **Preflight.** `port.access` is admitted only to a principal that also
  holds `port.config.read` and `port.read` on the same port and
  `switch.read` on the same device. A policy that grants the change
  without the reads that verify it cannot change the port.
- **Restoration is derived, not granted.** There is no rule for
  `port.access.undo`, and a policy that tries to grant one is rejected.
  Its authority is the `port.access` grant's: same device, endpoint and
  port, same approval requirement, and it is a mutation subject to the
  same protected-resource rules. At reservation it is additionally bound
  to the journal, as the next two points describe. An UNKNOWN forward
  change must be reconciled by the owner first.
- **Only a change the device accepted can be restored** (2026-12-11).
  When an attempt settles `done` the journal now records what the device
  did with it, in `policy_attempts.outcome`: `accepted` (dispatched and
  confirmed successful), `rejected` (dispatched; the device refused or
  failed it — `EXECUTED_FAILED`) or `not_sent` (nothing reached the
  device). Previously `done` meant only "dispatch uncertainty is closed",
  so a `port.access` the switch had rejected, or that was never sent,
  still made `port.access.undo` admissible against a port that had not
  changed. A restoration is now admitted only when the most recent
  forward/undo on that exact port **that the device accepted** is a
  `port.access` by the **same principal**. So it cannot precede a change,
  cannot follow a change that did not happen, cannot repeat, cannot undo
  another principal's change, and is never a standing right to mutate.
  A restoration the device itself rejected restored nothing and may be
  attempted again. An UNKNOWN attempt has no outcome; when the owner
  reconciles one, `owner.py reconcile --attempt N --outcome accepted`
  records what the owner established on the device. Reconciled without
  `--outcome`, a change is released but is never restorable.
- **A change is admitted only if it can be put back, and restoration
  returns the port to its recorded prior state** (2026-12-11).
  `no switchport mode` puts a port in the platform default mode. That is
  a restoration only if the port was in that mode before the change. So:
  - **The read is recorded.** When a `port.config.read` is accepted, the
    daemon records on that attempt the port's configured mode
    (`policy_attempts.port_mode`: `default` — no `switchport mode` line —
    `access`, `trunk`, or `other` for dynamic or routed) and a SHA-256 of
    the stanza itself (`port_config_sha256`: the lines from
    `interface PORT` through `end`, each trimmed). It records nothing
    unless the body is exactly one complete stanza for that port with at
    most one mode statement; a truncated, rejected or uncertain read
    records nothing.
  - **The change is bound to the read, or refused.** `port.access` is
    reserved only when this principal's own recorded read of the port is
    newer than anything in the journal that could have changed the
    port's mode since (a forward or restoration that may have taken
    effect, a reboot of the device), and shows a state the catalog can
    return to. The read's mode and digest are bound to the attempt in
    the same transaction.

    | Recorded prior state | `port.access` | `port.access.undo` afterwards |
    |----------------------|---------------|-------------------------------|
    | `default` | admitted | admitted, once |
    | `access` | admitted (it changes nothing) | refused, BLACK-05: nothing to restore |
    | `trunk`, `other` | **refused**, BLACK-13: the change could not be undone | — |
    | not on record | **refused**, BLACK-13 | — |

  - **One outstanding change per port.** While an accepted `port.access`
    has not been restored, another on the same port — by the same
    principal or any other — is refused (BLACK-13). It would change
    nothing and would leave the first one's restoration unbound.
  - **The port is read again at apply.** Immediately before it sends the
    change — under the device's execution lock, after approval, before
    the approval is consumed — the daemon itself runs the catalog's
    `port.config.read` for the port and compares the stanza digest with
    the one bound to the attempt. If the port's configuration differs in
    any line, or the read cannot be completed, the change is not sent:
    the attempt settles `not_sent`, the refusal is a signed ERROR
    observation (`BLACK-13: port configuration changed since the approved
    read`) with a `gate_rejection` on the chain, and the principal must
    read the port again and ask again. This closes the window between the
    approved read and the change for anything visible in the port's
    stanza.

  Limits, stated plainly. The apply-time read and the change are two
  commands on one session, not one atomic device operation: a change made
  on the device between them is not detected. Only what
  `show running-config interface PORT` shows is compared. The daemon's
  own apply-time read is not returned to the caller and writes no
  observation of its own; it is recorded only when it refuses. The
  approved path of the apply-time refusal (approval left unconsumed) is
  by construction — the check sits before the consume — and is exercised
  only without an approval ceremony (`test-port-undo-daemon`). Only the
  mode is restored: `port.access.undo` does not put back VLANs or any
  other line. A port whose prior mode was `trunk` or `other` cannot be
  changed through this catalog at all.
- **Approval per rule.** A rule may set `"require_approval": true`. The
  gate ceiling for that operation is then held one tier below it, so the
  gate files a proposal and the operation runs only as an approved apply.
  It cannot be set on a GREEN operation (nothing sits below GREEN).
- **Expiry distinguishes new work from restoration.** After a principal's
  `expires`, nothing new is admitted. If the owner declared
  `"restore_expires"` (an absolute time, not before `expires`), then until
  that time — and only for a change of this principal's that is still
  outstanding — the restoration alone remains admissible. With no
  `restore_expires` there is no such window.
- **Limits.** The journal records one fact about the port's baseline —
  its configured switchport mode — and nothing else. Comparing the rest
  of the baseline against fresh verification reads is still the
  consumer's job (the Cage does it). `accepted` means the driver reported
  a confirmed success for the command; it is the device's answer, not an
  independent check that the configuration took effect.
- **Journal columns.** `outcome`, `port_mode` and `port_config_sha256`
  are additive, nullable columns of `policy_attempts`. A journal created
  before them gains all three the first time this daemon opens it; rows
  already there keep NULL, so a `port.access` made before the upgrade is
  not restorable by an agent, and a `port.config.read` made before it
  does not admit a change. The previous binary's statements name none of
  the columns, so a rollback to it still opens the upgraded journal.

VM forms are accepted only for Linux/Proxmox, with canonical decimal IDs >=100
and no extra options. Cisco physical ports currently accept full `Ethernet` and
`GigabitEthernet` names followed by digits/slashes; no logical interface, range,
subinterface, abbreviation, or dynamic mode. Unsupported platform commands may
fail at the driver/device; catalog membership does not prove device support or
successful application. Existing driver restrictions still apply except for an
exact, scoped `host.reboot` dispatch capability; it cannot authorize another
BLACK command.

This catalog does **not** yet provide general routing, firewall, NAT, DNS, DHCP,
cluster maintenance, firmware, or arbitrary configuration automation. Those
need typed operations and corresponding enforcement tests before admission.

## Policy format

Start with `deploy/owner-policy.example.json`, which deliberately grants nothing.
The schema is validated by `virp_policy_parse`; unknown fields and duplicate
keys are rejected. The following is a synthetic example, not a deployment grant:

```json
{
  "version": 1,
  "max_calls": 1000,
  "max_disruptive": 4,
  "max_inflight": 1,
  "principals": [{
    "uid": 1234,
    "profile": "autonomous",
    "expires": 1798761600,
    "rules": [{
      "device_id": "0000000000000011",
      "host": "192.0.2.17",
      "port": 22,
      "vendor": 7,
      "operation": "vm.delete",
      "resource": "vm:104"
    }]
  }],
  "protected": [{
    "device_id": "0000000000000011",
    "resource": "vm:105",
    "reason": "BLACK-03"
  }]
}
```

`expires` is an absolute Unix timestamp; a principal may add `restore_expires`
(see "The port transaction"). A rule may add `"require_approval": true`.
Device IDs are 16 lowercase hex digits;
endpoint and vendor must match the daemon inventory. Vendor enum values are in
`include/virp_driver.h`. Resource comparisons are case-insensitive. `port.vlan`
rules additionally require `vlan_min` and `vlan_max` (inclusive, 1..4094).

A protected resource blocks all mutation to that resource. Protecting `host`
or `*` blocks every mutation on the device. Any protected child also blocks a
host-level disruptive operation. Reads still require an explicit grant. There
is no automatic discovery of backup dependencies, management paths, quorum,
VM identity reuse, or logical service dependencies across devices: the owner
must pin those assignments. Prefer literal IPs with independently verified SSH
host keys; hostname text equality alone does not pin DNS resolution.

Budgets are global across principals and persist across policy edits/restarts.
Reservations consume budget even if connection or execution later fails. There
is no elapsed-time reset. `max_inflight` counts pending attempts; UNKNOWN does
not prevent read-only diagnosis. An UNKNOWN mutation blocks every new mutation;
an UNKNOWN read remains recorded without blocking unrelated mutation authority.
This distinction relies on the closed, side-effect-free read catalog. `done`
means dispatch uncertainty was settled, not that the application objective or
service recovery was verified. A completed reboot dispatch can precede actual
recovery, so a concurrency limit alone cannot protect cluster availability.

## Custody and migration

This is a deliberate startup compatibility break. Do not install/restart a live
daemon until its policy, journal, credentials, and protected inventory are ready.
No live assets were assigned by the source change.

1. Keep the existing dedicated daemon UID (`virp`); do not run the daemon as root
   to bypass file checks. Agents, API services, brokers, and approval signers
   must use distinct identities. In particular, older units suggesting the HTTP
   API share `virp` are incompatible with this security boundary.
2. Put the owner policy in `/etc/virp/owner-policy.json`, root-owned, mode 0644 or
   stricter but readable by the daemon. All its ancestors must be root-owned
   and not group/other writable; no symlink or hardlink aliases. An existing
   approver registry must meet the same root-custody check. Keep approval private
   keys separate from agent access.
3. Keep rendered device configuration in root/daemon custody with no writable
   group/other ancestors. The normal `/run/virp/devices.json` is supported.
   Protect credential sources, signing keys, SSH host keys, binary, unit, and
   Python/other dependencies from every agent identity.
4. Initialize `/var/lib/virp/policy.db` once using the owner tool below. It must
   be a single-link regular file, mode 0600, owned by root or the dedicated
   daemon, under root/daemon-owned non-group/other-writable ancestors. The
   production loader never creates it. Do not replace it to reset quotas.
5. Pass `-P /etc/virp/owner-policy.json -J /var/lib/virp/policy.db` together with
   the existing device and mandatory chain flags. The canonical service unit
   includes these arguments. Convert old `black` ceilings explicitly. Device
   `evidence_required: false` is overridden in production.
6. Validate on a disposable test node, then deploy separately with recovery
   access. The developer C entrypoint now requires explicit mock mode; the Go
   O-Node is demo-only, uses mode-0600 sockets, and refuses any external signing
   key path. Neither is an alternate production executor.

Owner administration, from a trusted installed copy of this checkout (never
expose this tool through agent sudo/tool access):

```sh
# OWNER ONLY; substitute the actual dedicated daemon UID.
python3 tools/policy/owner.py init --journal /var/lib/virp/policy.db --daemon-uid 986
python3 tools/policy/owner.py status --journal /var/lib/virp/policy.db
python3 tools/policy/owner.py stop --journal /var/lib/virp/policy.db \
  --evidence 'Owner incident reference and reason for stopping execution'
python3 tools/policy/owner.py profile --journal /var/lib/virp/policy.db \
  --policy /etc/virp/owner-policy.json --uid 1234 --profile supervised \
  --evidence 'Owner change reference and reason for supervised operations'
```

Profile updates apply after an owner-controlled restart. STOP prevents new
reservations; it does not cancel a dispatch already admitted. `resume` requires
an owner reason and does not reset budgets. On startup, exclusive journal
custody converts abandoned pending attempts to UNKNOWN. A second production
dispatcher cannot load the same journal concurrently.

For UNKNOWN, stop the dispatcher, independently inspect the actual target, and
record evidence with `reconcile --attempt ID --evidence 'specific evidence
reference'`. Reconciliation requires exclusive journal custody and changes only
that attempt's state — and, with `--outcome accepted|rejected|not_sent`, what
the owner established the device did with it (see "Only a change the device
accepted can be restored" above; without `--outcome` a reconciled change is
never restorable). It neither repeats the command nor refunds budget. The
evidence reference is an owner attestation, not a machine-verified postcondition.
Autonomous reconciliation, service health/quorum checks, cross-node shared
budgets, and automated recovery verification are future work.

## Verification and remaining assessment findings

`make test-black-policy test-black-policy-daemon` exercises closed grammar,
normalization, exact scope, profiles, protected resources and parent-host
containment, VLAN limits, durable quotas, concurrent admissions, STOP, clock
rollback, storage failure, unknown-result quarantine, Unix peer requests,
batches, genuine approval application/replay, durable reservations across a
process crash, and refusal of signing/shutdown socket actions. The fixtures dispatch
only to a synthetic driver, never a real device.

The full C regression suite and Go tests are separate compatibility checks.
Root-custody production loading requires a provisioned disposable host; a
successful live custody/containment qualification is not claimed here. The
report CLI signature-verification findings, temporal chain checks, broker
caller authentication, and other Mythos findings are separate unresolved work.
