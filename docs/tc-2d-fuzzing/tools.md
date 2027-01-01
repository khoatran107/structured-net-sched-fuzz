# Tools

Three tools support the fuzzer. They're built with `go build` from the repository
root and only use the `linux/amd64` target descriptions.

| Tool | Purpose | Needs a VM |
|---|---|---|
| [`syz-tcaccept`](#syz-tcaccept) | measure how often the kernel accepts generated trees, per kind, with errno/extack | yes (replay) |
| [`syz-tccorpus`](#syz-tccorpus) | statistics of TC trees in a corpus database | no |
| [`syz-tcseed`](#syz-tcseed) | build a seed corpus from the kernel's tc selftests (tdc) | yes (capture) |

The VM steps assume a VM booted from the guest image
([setup.md](setup.md#4-build-the-image)) with ssh forwarded to the host, e.g.:

```sh
qemu-system-x86_64 -m 2048 -smp 2 -enable-kvm -cpu host -snapshot \
    -drive file=$IMAGE/trixie.img,index=0,media=disk -kernel $LINUX/arch/x86/boot/bzImage \
    -append "root=/dev/sda console=ttyS0 net.ifnames=0" -display none \
    -net nic,model=e1000 -net user,hostfwd=tcp:127.0.0.1:10071-:22
S="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -i $IMAGE/trixie.id_rsa"
```

## syz-tcaccept

`tools/syz-tcaccept` measures kernel acceptance of generated TC trees. The fuzzer can't
tell this from `sendmsg` results: `sendmsg` on a netlink socket succeeds even when the
request is rejected. syz-tcaccept extracts the exact netlink bytes the executor would
send (decoded from the exec encoding, for both `syz_tc_nl` and
`sendmsg$nl_route_sched`). `tcreplay` replays them in a VM and reads the acks with
extended ack messages.

Steps:

```sh
# 1. Generate N tree programs.
go build -o syz-tcaccept ./tools/syz-tcaccept
./syz-tcaccept gen -n 500 -seed 1 -out $D [-budget 0] [-dev lo|veth] [-ifindex 1]
# 2. Replay them in the VM.
gcc -O2 -static -o $D/tcreplay tools/syz-tcaccept/replay/tcreplay.c
scp $S -P 10071 $D/tcreplay $D/msgs.bin root@127.0.0.1:/root/
ssh $S -p 10071 root@127.0.0.1 ./tcreplay msgs.bin > $D/results.txt
# 3. Report.
./syz-tcaccept report -dir $D -results $D/results.txt [-v] [-dump role:kind]
```

`tools/syz-tcaccept/run.sh DIR [N] [SEED]` does all three steps against a running VM.
It reads `PORT` (ssh port, default 10031), `KEY` (ssh key) and `CC` from the
environment. Set `KEY`: the default path belongs to the author's machine.

`gen` flags:

| Flag | Default | Meaning |
|---|---|---|
| `-n` | 500 | number of programs |
| `-seed` | 1 | random seed |
| `-out` | `tcaccept` | output directory |
| `-budget` | 0 | tree node budget (0: random) |
| `-dev` | empty | `lo`, `veth` (`tc_veth0`) or empty for the generator's choice |
| `-ifindex` | 1 | ifindex of lo trees |

Outputs: `progs.syz` (all programs, for `syz-execprog`), `NNNN.syz`, `msgs.bin`
(input of tcreplay) and `meta.json` (the tree element and dependency of every message).

`tcreplay` runs every program in a fresh network namespace with lo up and the 8-queue
`tc_veth0`/`tc_veth1` pair, like the executor. Messages of `tc_veth0` programs get its
ifindex. It prints one line per message: `R <prog> <msg> <errno> <extack>`.

`report` flags: `-dir` (directory with `meta.json`), `-results` (tcreplay output), `-v`
(all errors per kind), `-dump role:kind` (print trees in which elements of this kind
failed on their own). The report starts with totals: share of top qdiscs accepted,
fully accepted trees, accepted tree calls, own failures and cascaded failures (the
parent was already rejected). A table follows with one row per kind:

| Row | Counts |
|---|---|
| `qdisc:K`, `class:K`, `filter:K` | all messages creating such elements |
| `root-qdisc:K` | top-level qdiscs only |
| `action:K` | filters with exactly one action, of kind K |
| `filter-noact:K` | filters without actions |

`ok%` excludes cascaded failures. The last column lists the most frequent errno/extack
pairs, which show exactly which option the sanitizer gets wrong.

## syz-tccorpus

`tools/syz-tccorpus` reads a corpus database and reports how much of it the TC
mutators can work on:

```sh
go build -o syz-tccorpus ./tools/syz-tccorpus
cp $WORKDIR/corpus.db /tmp/corpus.db       # the manager keeps the database open
./syz-tccorpus [-v] [-os linux] [-arch amd64] /tmp/corpus.db
```

It prints the number of programs (and how many failed to deserialize), the share with a
lifted TC tree, average tree size (qdiscs plus classes, filters, actions) and timeline
calls per tree program. With `-v` it adds histograms of tree element kinds and timeline
calls. Use it to catch regressions such as minimization stripping the trees (see
[design.md](design.md#tree-preserving-minimization)).

## syz-tcseed

`tools/syz-tcseed` builds seeds from the kernel's tc selftests
(`tools/testing/selftests/tc-testing/tc-tests/*/*.json`, "tdc"). It doesn't
reimplement tc's command line parser. The real `tc` runs each test's `setup` and
`cmdUnderTest` commands in a VM, and the requests it sends are captured together with
the kernel's acks. Only accepted `RTM_NEWQDISC`, `RTM_NEWTCLASS`, `RTM_NEWTFILTER` and
`RTM_NEWACTION` requests are used. [`tools/syz-tcseed/README.md`](../../tools/syz-tcseed/README.md)
has more detail.

### 1. Capture (in a VM)

```sh
D=/path/to/tcseed && mkdir -p $D
python3 tools/syz-tcseed/capture/gen_capture.py \
    $LINUX/tools/testing/selftests/tc-testing/tc-tests > $D/capture.sh
scp $S -P 10071 tools/syz-tcseed/capture/nlshim.c $D/capture.sh root@127.0.0.1:/root/
ssh $S -p 10071 root@127.0.0.1 \
    'gcc -O2 -shared -fPIC -o nlshim.so nlshim.c && sh capture.sh /root/nlshim.so /root/capture.log'
scp $S -P 10071 root@127.0.0.1:/root/capture.log $D/
```

- `gen_capture.py [--start N] [--skip ID,ID...] TC_TESTS_DIR` turns the tdc JSON files
  into a shell script. Each test runs in a fresh network namespace with lo,
  `tc_veth0`/`tc_veth1` (8 queues), `dummy1` and `ifbtdc0`. `$DEV1`/`$ETH` map to
  `tc_veth0`, `$DEV0`/`$DEV2` to `tc_veth1`, `$DUMMY` to `dummy1`, `$IFB` to `ifbtdc0`.
  Commands that need python (tdc batch scripts), netdevsim or sleeps are skipped.
- `capture/nlshim.c` is an `LD_PRELOAD` library. It logs every TC request sent on a
  netlink socket and every `NLMSG_ERROR` ack, using raw syscalls only.
- If a test hangs the kernel, start a fresh VM and resume after it with `--start N`
  and/or `--skip ID`, then concatenate the logs. `syz-tcseed build -skip` (default:
  `831f`, the taprio test that hangs the kernel, see
  [results.md](results.md#2-taprio-soft-lockup-with-a-100-ns-cycle-time)) leaves such tests out of the seeds.

### 2. Build

```sh
go build -o syz-tcseed ./tools/syz-tcseed
./syz-tcseed build -log $D/capture.log -out $D [-combos 200] [-seed 1] [-skip IDS] [-v] [-unacked]
```

| Flag | Default | Meaning |
|---|---|---|
| `-log` | | capture log |
| `-out` | `tcseed` | output directory |
| `-combos` | 200 | number of combined seeds (qdisc tree of one test + filters of another) |
| `-seed` | 1 | random seed |
| `-skip` | one tdc test id | comma-separated tdc test ids to leave out |
| `-v` | false | print rejected messages |
| `-unacked` | false | also use messages that weren't accepted (decoder testing) |

`build` decodes the requests into typed args (`Target.DecodeTCMsg`) and assembles one
tree per device (`TCAssembler`). Changes and replaces update existing nodes, and
standalone actions become a matchall filter on the ingress hook. It then normalizes
the trees with `Fix` and lowers them with `LowerTCTree`. Trees of `tc_veth0` stay on
`tc_veth0`; trees of other devices move to lo. Outputs in `-out`:

| File | Content |
|---|---|
| `seeds.db` | corpus database (same format as `syz-db pack`) |
| `progs/*.syz` | programs, `<category>_<file>-<test id>-<n>.syz` and `comboNNN.syz` |
| `report.txt` | per category and per kind: tests, captured/accepted/decoded messages, trees, programs; top reasons for lost messages |
| `accept/msgs.bin`, `accept/meta.json` | the seeds in `syz-tcaccept` format |

### 3. Check and merge

Check that the re-lowered seeds are still accepted:

```sh
gcc -O2 -static -o tcreplay tools/syz-tcaccept/replay/tcreplay.c
scp $S -P 10071 tcreplay $D/accept/msgs.bin root@127.0.0.1:/root/
ssh $S -p 10071 root@127.0.0.1 ./tcreplay msgs.bin > $D/accept/results.txt
go run ./tools/syz-tcaccept report -dir $D/accept -results $D/accept/results.txt
```

Then merge the seeds into the manager's corpus while the manager is stopped:

```sh
./bin/syz-db merge $WORKDIR/corpus.db $D/seeds.db
```

`syz-db merge` replaces its first argument with the merged database. You can also copy
`seeds.db` to `$WORKDIR/corpus.db` to start from the seeds alone. On restart the
manager triages the new programs as candidates.
