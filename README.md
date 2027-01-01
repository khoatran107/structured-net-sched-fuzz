# structured-net-sched-fuzz: a 2D structure-aware fuzzer for Linux net/sched

Linux traffic control (`net/sched`: qdiscs, classes, filters, actions) is configured
through rtnetlink messages that describe a **tree**: a root qdisc, its classes, the
qdiscs grafted under them, filters attached to qdiscs/classes and the actions of those
filters. Plain syscall fuzzing treats every `sendmsg` as an independent call with a
random nested-attribute payload, so almost all messages die in the netlink policy and
option parsers. Interesting code (enqueue/dequeue, class trees, graft/replace of live
nodes, filter classification) is only reached once the kernel holds a valid tree and
packets flow through it. With the same kernel and syscall list, stock syzkaller covered
about 240 net/sched PCs in 15 minutes; this fuzzer covered about 3,400.

This fork of syzkaller uses the two-dimensional approach of
[Janus](https://taesoo.kim/pubs/2019/xu:janus.pdf) (Xu et al., IEEE S&P 2019), which
fuzzes file systems through an image plus a sequence of operations:

- **Dimension 1, the tree:** a typed TC tree (the "genome") is mutated structurally
  (splice/graft subtrees across corpus trees, kind swaps, cuts, filter edits) and
  lowered by an interpreter into ordinary syzkaller calls.
- **Dimension 2, the timeline:** operations on the live tree with the tree's exact
  handles: traffic steered into classes, runtime change/replace/graft/delete, dumps
  and link events.

The syzkaller program stays the serialization format. A lifter recovers the tree from
any corpus program, so the stock syzkaller machinery (corpus, triage, coverage, crash
reproduction) works unchanged.

## Features

- Tree genome with a kind rules table for 39 qdisc kinds (classful, fixed bands, single
  child, root-only, multiqueue, ingress/clsact), 9 filter kinds and 19 action kinds;
  `Validate`/`Fix` enforce the structural rules and handles are deterministic.
- Interpreter (tree → calls) and lifter (calls → tree). Tree mutations rebuild the
  program and remap handles, `SO_PRIORITY` and `SO_MARK` values in the timeline calls.
- 11 weighted structural tree operators, including a **repair** operator driven by
  kernel rejection feedback.
- 17 timeline op kinds and 6 timeline mutation sub-operators.
- Sane-parameter generation: 88% of generated elements get options the kernel accepts.
  Kernel acceptance of tree calls rose from 26.5% to 87.9%.
- `syz_tc_nl`: a pseudo-syscall that sends a TC request with `NLM_F_ACK` and returns the
  kernel's errno, so the fuzzer knows which tree elements were rejected.
- An 8-queue veth pair (`tc_veth0`/`tc_veth1`) for multiqueue qdiscs (mq, mqprio,
  taprio, multiq, cake_mq), and a per-program reset of the TC state.
- Corpus minimization that preserves the tree.
- A seed corpus built from the kernel's own tc selftests (tdc): 1,114 programs, 98.8%
  of their tree calls accepted.
- Tools: `syz-tcaccept` (kernel acceptance harness), `syz-tccorpus` (corpus
  statistics), `syz-tcseed` (seed builder).
- A fix to syzkaller's coverage report (`pkg/cover`) that matters upstream: a direct
  `call 0` in `.text` used to stop the scan for cover points.

## Quick start

Full instructions: [docs/tc-2d-fuzzing/setup.md](docs/tc-2d-fuzzing/setup.md).

```sh
# 1. Build the fuzzer (Go >= 1.24, gcc, static libstdc++).
git clone https://github.com/khoatran107/structured-net-sched-fuzz.git syzkaller
cd syzkaller && make
SYZKALLER=$PWD

# 2. Build the kernel (tested with Linux v7.4) with the net/sched config fragment.
cd $LINUX
make defconfig kvm_guest.config
scripts/kconfig/merge_config.sh -m .config $SYZKALLER/docs/tc-2d-fuzzing/linux-tc-fuzz.config-fragment
make olddefconfig && make -j$(nproc)

# 3. Build a Debian trixie image ("full" adds iproute2).
mkdir -p $IMAGE && cd $IMAGE && $SYZKALLER/tools/create-image.sh -d trixie -f full

# 4. Edit the paths in custom.config (workdir, kernel_obj, image, sshkey, vm.kernel),
#    then run one memory-capped manager.
cd $SYZKALLER
systemd-run --user --unit=syz-tc2d --collect --same-dir \
    -p MemoryMax=16G -p MemorySwapMax=0 -p RuntimeMaxSec=1h \
    ./bin/syz-manager -config custom.config
# Dashboard: http://127.0.0.1:56741 (coverage: /cover)
```

## Results (preliminary)

These are single runs on one machine, not a rigorous evaluation. See
[docs/tc-2d-fuzzing/results.md](docs/tc-2d-fuzzing/results.md) for methods and caveats.

| Measurement | Value |
|---|---|
| net/sched PCs, 15 min, 2 VMs, same kernel and syscalls | stock 239 vs. 2D 3,359 |
| net/sched PCs, 30 min, same setup | stock 353 vs. 2D 4,424 |
| net/sched PCs, long runs (corpus kept across restarts) | 8,791 (multiqueue) → 9,473 (feedback + seeds) |
| Kernel acceptance of generated tree calls | 26.5% → 87.9% |
| Seed corpus from tdc | 1,114 programs, 98.8% of tree calls / 96.9% of trees accepted |
| Kernel hangs found in net/sched | 2: unkillable livelock in `tc_new_tfilter()` on duplicate action indexes; soft lockup from taprio with a 100 ns cycle-time ([details](docs/tc-2d-fuzzing/results.md#kernel-issues-found)) |

## Documentation

- [Design](docs/tc-2d-fuzzing/design.md): genome, interpreter/lifter, both dimensions,
  feedback, minimization, executor changes.
- [Setup](docs/tc-2d-fuzzing/setup.md): toolchain, kernel, image, manager config, dashboard.
- [Tools](docs/tc-2d-fuzzing/tools.md): `syz-tcaccept`, `syz-tccorpus`, `syz-tcseed`.
- [Results](docs/tc-2d-fuzzing/results.md): measurements, crashes, limitations and future work.

## Based on syzkaller

This project is a fork of [syzkaller](https://github.com/google/syzkaller), Google's
unsupervised coverage-guided kernel fuzzer. It keeps syzkaller's license (Apache 2.0,
see [LICENSE](LICENSE)). The upstream syzkaller documentation is still in
[docs/](docs/), starting with [docs/setup.md](docs/setup.md),
[docs/usage.md](docs/usage.md) and [docs/internals.md](docs/internals.md).
This is not an official Google product.
