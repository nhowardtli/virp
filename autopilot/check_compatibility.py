"""Offline consistency checks for the six legacy jobs. No device or daemon I/O.

Supply a reduced JSON snapshot, optionally followed by a candidate identity.
Exit 0 means no known conflict in these checks. It grants no privileges.
Exit 1 indicates known conflicts. Exit 2 indicates incomplete or stale inputs.
"""
import argparse
import json
import time
from pathlib import Path

# Contracts in virp_onode.c, virp_policy.c and the three Python clients.
JOBS = {
    "autopilot": ("observation",),
    "autopilot-comparator": ("observation", "comparator_verd"),
    "autopilot-chainwalk": ("chainwalk_summa",),
    "autopilot-corpus": (),
    "config-backup": ("observation", "no_drift", "drift_alert"),
    "evidence": ("observation", "evidence_item"),
}


def names(value):
    if (not isinstance(value, list)
            or not all(isinstance(x, str) and x.strip() for x in value)
            or len(set(value)) != len(value)):
        raise ValueError("Invalid name list")
    return set(value)


def check(snapshot, candidate=None, *, now):
    identity = snapshot["identity"] if candidate is None else candidate
    if (not isinstance(identity, dict) or not isinstance(snapshot["node"], str)
            or not snapshot["node"] or identity["node"] != snapshot["node"]
            or type(snapshot["owner_policy"]) is not bool
            or type(snapshot["observed_at"]) is not int
            or not 0 <= now - snapshot["observed_at"] <= 86400):
        raise ValueError("Check node identity, policy mode and snapshot age")
    registered = names(snapshot["registered"])
    routers = names(identity["frr_nodes"])
    peer, node = identity.get("peer_device"), identity.get("peer_node")
    for value in (peer, node):
        if value is not None and (not isinstance(value, str) or not value.strip()):
            raise ValueError("Invalid peer identity")
    if bool(peer) != bool(node):
        raise ValueError("Peer name and device must be paired")

    results = {}
    for job, append_types in JOBS.items():
        facts = snapshot["jobs"][job]
        if type(facts["principal"]) is not bool:
            raise ValueError("Unknown principal status")
        allowed = names(facts["append"])
        issues = []
        if job == "autopilot-comparator" and not peer:
            results[job] = {"status": "not_configured", "issues": []}
            continue
        if job in ("autopilot", "autopilot-comparator") and peer:
            if peer not in registered:
                issues.append("peer_not_registered")
        if job in ("autopilot", "config-backup", "evidence"):
            if routers - registered:
                issues.append("router_not_registered")
            if not routers and job != "autopilot":
                issues.append("no_routers")
        if snapshot["owner_policy"]:
            if job != "autopilot-chainwalk" and not facts["principal"]:
                issues.append("no_current_read_principal")
            if job in ("autopilot-comparator", "autopilot-chainwalk"):
                issues.append("legacy_sign_outcome_unsupported")
            if job == "config-backup":
                issues.append("running_config_command_unclassified")
            for kind in append_types:
                if kind != "evidence_item" or kind not in allowed:
                    issues.append("append_unsupported/" + kind)
        results[job] = {"status": "blocked" if issues else "unchecked",
                        "issues": issues}
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("snapshot", type=Path)
    parser.add_argument("candidate", type=Path, nargs="?")
    args = parser.parse_args()
    try:
        snapshot = json.loads(args.snapshot.read_text())
        candidate = json.loads(args.candidate.read_text()) if args.candidate else None
        if args.candidate and not isinstance(candidate, dict):
            raise ValueError
        results = check(snapshot, candidate, now=int(time.time()))
    except (KeyError, TypeError, ValueError, OSError):
        parser.error("Missing, malformed, mismatched or stale inputs")
    print(json.dumps(results, indent=2))
    return int(any(v["issues"] for v in results.values()))


if __name__ == "__main__":
    raise SystemExit(main())
