#!/usr/bin/env python3
#
# State-reset check, run by `make test`. A check that matches across
# instructions keeps a flag in armlint_state saying that its window is
# open, and armlint_flush closes every window at a barrier -- an
# undecodable word, a constant pool, the end of a region -- by
# clearing those flags one by one. A check whose flag is missing from
# that list would carry a half-matched pattern across the barrier and
# pair a producer with a consumer that data separates from it.
#
# This verifies the list is complete: every flag field of the struct
# -- a bool named *_pending, *_active, *_valid, *_seen or *_recent,
# or an unsigned *_stage -- is assigned false or 0 in armlint_flush,
# or is named below with the reason it need not be. It reads only the
# top-level fields; a flag inside a nested struct (the deferral slots)
# is cleared by the loop over its array, which this does not see.
#
# Exit status: 0 passed, 1 a flag is not cleared.

import os
import re
import sys

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")

# Flags armlint_flush does not assign, and why that is sound.
EXEMPT = {
    "mov_active": "mov_close clears it, and armlint_flush always calls "
                  "mov_close",
    "kv_seen": "says only that the instruction at kv_at was already "
               "applied, and is read against that offset; kv_valid is "
               "the flag a barrier clears",
}

with open(os.path.join(ROOT, "armlint.c"), encoding="utf-8") as f:
    source = f.read()

start = source.index("struct armlint_state {")
struct = source[start:source.index("\n};", start)]
flags = re.findall(
    r"^    bool (\w+_(?:pending|active|valid|seen|recent))(?:\[[^\]]*\])?;",
    struct, re.M)
flags += re.findall(r"^    unsigned (\w+_stage);", struct, re.M)

start = source.index("bool armlint_flush(armlint_state *state, "
                     "armlint_finding *out)\n{")
flush = source[start:source.index("\n}\n", start)]
cleared = set(re.findall(r"state->(\w+)\s*=\s*(?:false|0)\s*;", flush))

failures = []
for flag in flags:
    if flag in cleared:
        if flag in EXEMPT:
            failures.append(f"{flag} is cleared in armlint_flush now; "
                            "remove it from EXEMPT")
    elif flag not in EXEMPT:
        failures.append(f"armlint_state's {flag} is not cleared in "
                        "armlint_flush: its window would stay open "
                        "across a barrier")
for flag in sorted(set(EXEMPT) - set(flags)):
    failures.append(f"EXEMPT names {flag}, which is no longer a flag")
if len(flags) < 50:
    failures.append(f"only {len(flags)} flags found: the struct or the "
                    "naming this script reads has changed")

if failures:
    for msg in failures:
        print(msg, file=sys.stderr)
    print(f"state: {len(failures)} failed", file=sys.stderr)
    sys.exit(1)
print(f"state: passed ({len(flags)} flags, {len(EXEMPT)} exempt)")
