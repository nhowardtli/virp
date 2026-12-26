# Single-use owner approvals for Kestrel

These are integration templates for a Linux forced-command deployment. They do not change the default VIRP build. The gate adds an authorization check before existing native policy and recovery checks. It never opens an SSH connection to a target or executes a device command.

## Trust assumptions

The deployment must have a protected administrative broker. Our integration uses a paired-device confirmation and a user-verified FIDO2 assertion over the exact administrative request. The broker checks both before authorizing privileged SSH. The server trusts that administrative identity. It does not independently check those factors. Restrict the identity to the broker and audit other privileged access. The requesting agent must have no access to the administrator, its credentials, or an alternate execution path.

## Integration

1. Review and replace the named @placeholders@ as literals in a protected build environment. Supply absolute paths, the host machine ID, administrator identity, the three fixed target names and digests of the reviewed planner, native read adapter and read-only inventory. Supply the three protected native profiles. Do not derive trust pins from unreviewed live files.
2. Install the rendered gate.py in a root-owned 0700 directory. Keep the directory, dependencies and all parent paths out of agent control. Pin the exact installed gate bytes with SHA-256 in the router hook. Run Python in isolated mode with bytecode writes disabled.
3. Insert the hook after authenticating the fixed caller and parsing the bounded input into q, before every dispatch. The router must expose raw, q, Path, sys and json. Preserve its separate stop handling. Unknown operations fail closed. Ensure the entire router and the emergency stop paths are tested before rollout.
4. Adapt approve.py.in to the trusted local broker client. Its call method must enforce both factors for every privileged registration. Do not create a new general-purpose administration path. The client prints an instruction only after approval.
5. Submit the instruction once. The tool must preserve the reference as the complete rationale. It is a short-lived bearer authorization scoped to a target and exact operation, not tied to a future console job. Treat console history and logs as sensitive. Rewording, a changed policy, reboot, expiration or prior use prevents consumption. A successful consumption does not establish execution. Check the native result and journal before acting again.

A grant lasts 180 seconds after issue. SQLite serializes consumption and commits it before dispatch. Creating HOLD in the protected directory blocks issuance and consumption without cancelling work already in progress. Reconcile any uncertain result. Never automatically replay it.

## Tests

From this directory run `python3 -IB test_gate.py -v`. These tests use the adjacent two-port planner, temporary SQLite state and simulated trust dependencies. They exercise policy, expiry, replay, scope and contention. They do not certify physical factor verification, end-to-end console behavior or deployment-specific access controls.
