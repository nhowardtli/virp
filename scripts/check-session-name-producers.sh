#!/bin/sh
# Native chain session names ("gate-enforce:<device>" and friends) must be
# built with virp_chain_native_session_name() from the one table in
# src/virp_chain.c, so that every consumer recognises what every producer
# emits (issue #34).
#
# This refuses the pattern that caused the drift: a source file formatting
# a "prefix:%s" literal straight into a session variable. It is a lint on
# known variable names and known prefixes, not a proof. The live walk in
# tests/test_validator_binding.c checks what a running daemon really wrote.
#
# Run from the repository root. Reads only; exits 1 on a finding.

fail=0

hand_built=$(grep -nE 'snprintf\((chain_)?session(_id)?,' src/*.c src/drivers/*.c)
if [ -n "$hand_built" ]; then
    echo "FAIL: a session name is formatted by hand:"
    echo "$hand_built"
    fail=1
fi

# The prefixes themselves may appear as a format string only in the table's
# own file. "approval:%s" is also a legitimate artifact_id shape, which is
# why lines assigning artifact_id are not findings.
literals=$(grep -nE '"(approval|gate-enforce|gate-separator|node-config):%' \
               src/*.c src/drivers/*.c \
           | grep -v '^src/virp_chain\.c:' \
           | grep -v 'artifact_id')
if [ -n "$literals" ]; then
    echo "FAIL: a native session prefix is used as a format literal outside src/virp_chain.c:"
    echo "$literals"
    fail=1
fi

if [ "$fail" -ne 0 ]; then
    echo "      Build the name with virp_chain_native_session_name() instead."
    exit 1
fi
echo "  OK: no hand-built native session names"
