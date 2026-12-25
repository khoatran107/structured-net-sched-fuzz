#!/usr/bin/env python3
# Copyright 2026 syzkaller project authors. All rights reserved.
# Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
"""Generates a shell script that replays the setup + cmdUnderTest commands of all
tdc (tools/testing/selftests/tc-testing) tests in a VM, one fresh network namespace
per test, with the real tc/ip binaries running under the nlshim LD_PRELOAD library.

usage: gen_capture.py [--start N] [--skip ID,ID...] TC_TESTS_DIR > capture.sh
  --start N: skip the first N tests (to resume after a VM hang),
  --skip: tests (ids) to skip, e.g. tests that hang the kernel.
In the VM: sh capture.sh /root/nlshim.so /root/capture.log

Device mapping (all devices live in the test namespace):
  $DEV1, $ETH -> tc_veth0 (8 TX/RX queues, as created by the executor)
  $DEV0, $DEV2 -> tc_veth1 (its peer)
  $DUMMY -> dummy1, $IFB -> ifbtdc0
The log gets marker lines ("T <file> <id>", "C <stage> <i> <exit code>",
"I <dev> <ifindex>") between the records written by nlshim.
"""

import argparse
import glob
import json
import os
import re
import shlex
import sys

NAMES = {
    "TC": "tc",
    "IP": "ip",
    "DEV0": "tc_veth1",
    "DEV1": "tc_veth0",
    "DEV2": "tc_veth1",
    "ETH": "tc_veth0",
    "DUMMY": "dummy1",
    "IFB": "ifbtdc0",
    "ETHTOOL": "true",
    "BATCH_FILE": "/tmp/tcseed_batch.txt",
    "BATCH_DIR": "/tmp/tcseed_batch",
    "EBPFDIR": "/nonexistent",
    "NS": "tcseed",
}

# Commands that can't run in the VM (no python) or that are pointless for capture.
SKIP = re.compile(r"tdc_multibatch|tdc_batch|netdevsim|taprio_wait_for_admin|\bsleep\b")


def subst(cmd):
    return re.sub(r"\$([A-Z_0-9]+)", lambda m: NAMES.get(m.group(1), m.group(0)), cmd)


def command(c):
    if isinstance(c, list):
        c = c[0]
    return c


PROLOGUE = r"""#!/bin/sh
SHIM=$1
LOG=$2
: > $LOG
run() {
	ip netns exec tcseed env LD_PRELOAD=$SHIM NLSHIM_LOG=$LOG timeout 5 sh -c "$3" >/dev/null 2>&1 </dev/null
	echo "C $1 $2 $?" >> $LOG
}
begin() {
	ip netns del tcseed >/dev/null 2>&1
	ip netns add tcseed
	echo "T $1 $2" >> $LOG
	ip -n tcseed link set lo up
	ip -n tcseed link add tc_veth0 numtxqueues 8 numrxqueues 8 type veth peer name tc_veth1 numtxqueues 8 numrxqueues 8
	ip -n tcseed link add dummy1 type dummy
	ip -n tcseed link add ifbtdc0 type ifb
	for d in tc_veth0 tc_veth1 dummy1 ifbtdc0; do ip -n tcseed link set $d up; done
	ip netns exec tcseed sh -c 'for d in lo tc_veth0 tc_veth1 dummy1 ifbtdc0; do echo "I $d $(cat /sys/class/net/$d/ifindex)"; done' >> $LOG
}
"""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--start", type=int, default=0)
    ap.add_argument("--skip", default="")
    ap.add_argument("dir")
    args = ap.parse_args()
    root = args.dir
    skip = set(x for x in args.skip.split(",") if x)
    out = [PROLOGUE]
    n = 0
    for path in sorted(glob.glob(os.path.join(root, "*", "*.json"))):
        rel = os.path.relpath(path, root)
        with open(path) as f:
            tests = json.load(f)
        for t in tests:
            n += 1
            if n <= args.start or t["id"] in skip:
                continue
            out.append("begin %s %s" % (shlex.quote(rel), shlex.quote(t["id"])))
            cmds = [("setup", command(c)) for c in t.get("setup", [])]
            cmds.append(("cmd", t.get("cmdUnderTest", "")))
            for i, (stage, c) in enumerate(cmds):
                if not c or SKIP.search(c):
                    continue
                out.append("run %s %d %s" % (stage, i, shlex.quote(subst(c))))
    out.append("ip netns del tcseed >/dev/null 2>&1")
    out.append("echo DONE >> $LOG")
    print("\n".join(out))


if __name__ == "__main__":
    main()
