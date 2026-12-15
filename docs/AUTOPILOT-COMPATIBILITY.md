# Legacy Autopilot compatibility

Run the checker with Python 3 from the repository root. It needs no credentials, daemon or network access.

    python3 -IB autopilot/check_compatibility.py snapshot.json
    python3 -IB autopilot/check_compatibility.py snapshot.json deploy/autopilot-node.virp-lab.template.json

Use a private reduced snapshot. Never pass a device inventory, credential file or owner policy directly. The JSON object must contain these fields.

- `observed_at` is a Unix timestamp in seconds, no more than 24 hours old.
- `node` matches the `node` in `identity`. The identity contains a list of `frr_nodes` and either both peer fields or neither.
- `registered` lists registered hostnames in the union of both configurations under review. Missing names indicate unknown inventory or unregistered devices. Confirm retirement separately.
- `owner_policy` is a boolean indicating the policy mode observed for the running daemon.
- `jobs` maps each name in JOBS to a boolean `principal` for current unexpired principal membership and an `append` list of declared trusted artifact types.

The checker models the source version in this checkout. Check the installed daemon version independently. It cannot prove exact authorization, successful dispatch, execution, signature authenticity, artifact inclusion or device health. An empty conflict list is marked unchecked. Comparison without a configured observer is unavailable. Exit 1 means a known conflict. Exit 2 means the input needs attention.

The lab candidate drops peer probes only. Keep comparison marked unavailable until a dedicated observer is qualified. Do not use a different host with a similar name. Test with `make test-autopilot`. Run backup and evidence suites separately. A structural chain receipt in the keyless collectors must still be verified independently.
