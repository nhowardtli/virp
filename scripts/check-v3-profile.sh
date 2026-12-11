#!/bin/sh
# The v3 reference profile is one explicit artefact, and three things must
# agree about it: the opt-in drop-in's daemon flags, the flags the daemon's
# option parser accepts, and what the acceptance fixture enables. This reads
# only; it installs nothing and does not look at any installed unit.
#
# Run from the repository root. Exits 1 on a finding.

dropin=deploy/virp-onode-v3-profile.dropin.conf
unit=deploy/virp-onode.service
prod=src/virp_onode_prod.c
fixture=tests/port_native_fixture.c
fail=0
say() { echo "FAIL: $1"; fail=1; }

[ -f "$dropin" ] || { echo "FAIL: $dropin is missing"; exit 1; }

# Every flag of the profile is present in the drop-in's ExecStart...
exec_lines=$(sed -n '/^ExecStart=\/usr/,/^$/p' "$dropin")
for flag in -k -s -d -P -J -c -C -S -3 -E; do
    echo "$exec_lines" | grep -q -- "^ *$flag\( \|$\)\|  *$flag\( \|$\)" \
        || say "$dropin ExecStart does not pass $flag"
done
# ...it clears the base ExecStart first (otherwise systemd refuses two)...
grep -q '^ExecStart=$' "$dropin" || say "$dropin does not reset ExecStart before overriding it"
# ...and the daemon's parser actually knows each of them.
for opt in "'P'" "'J'" "'S'" "'3'" "'E'"; do
    grep -q "case $opt:" "$prod" || say "$prod has no option $opt"
done

# The owner policy stays mandatory in the profile and in the default unit.
for f in "$dropin" "$unit"; do
    grep -q -- '-P /etc/virp/owner-policy.json' "$f" || say "$f does not pass the owner policy"
    grep -q -- '-J /var/lib/virp/policy.db' "$f" || say "$f does not pass the policy journal"
done

# The DEFAULT unit is still the legacy profile: this change does not flip it.
if grep -q -- '^ *-3\( \|$\)\| -3 \\' "$unit"; then
    say "$unit enables -3: the default deployment profile was changed"
fi

# The acceptance fixture runs the same profile: chain signing, v3 execute
# frames, a native epoch, and an owner policy.
grep -q 'virp_chain_enable_signing' "$fixture" || say "$fixture does not enable chain signing"
grep -q 'execute_v3=true' "$fixture"           || say "$fixture does not enable v3 execute frames"
grep -q 'virp_chain_set_native_epoch' "$fixture" || say "$fixture does not set a native epoch"
grep -q 'virp_policy_parse' "$fixture"         || say "$fixture does not attach an owner policy"

[ "$fail" -eq 0 ] || exit 1
echo "  OK: v3 profile drop-in, daemon options and acceptance fixture agree; default unit unchanged"
