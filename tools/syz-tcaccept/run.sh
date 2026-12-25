#!/bin/sh
# Copyright 2026 syzkaller project authors. All rights reserved.
# Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
#
# Measures kernel acceptance of generated TC trees in a running VM.
# usage: run.sh DIR [N] [SEED]
# env: PORT (ssh port of the VM, default 10031), KEY (ssh key), CC (default gcc).
# Requires a VM booted with ssh forwarded to 127.0.0.1:$PORT (root login).
set -e
D=$1
N=${2:-500}
SEED=${3:-1}
PORT=${PORT:-10031}
KEY=${KEY:-/home/khoa/fuzzing/image/trixie.id_rsa}
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$HERE/../..
mkdir -p "$D"
(cd "$REPO" && go build -o "$D/syz-tcaccept" ./tools/syz-tcaccept)
${CC:-gcc} -O2 -static -o "$D/tcreplay" "$HERE/replay/tcreplay.c"
"$D/syz-tcaccept" gen -n "$N" -seed "$SEED" -out "$D"
S="-q -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -i $KEY"
scp $S -P "$PORT" "$D/tcreplay" "$D/msgs.bin" root@127.0.0.1:/root/
ssh $S -p "$PORT" root@127.0.0.1 "./tcreplay msgs.bin" > "$D/results.txt"
"$D/syz-tcaccept" report -dir "$D" -results "$D/results.txt" | tee "$D/report.txt"
