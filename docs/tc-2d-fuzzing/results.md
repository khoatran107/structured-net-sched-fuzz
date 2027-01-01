# Results (preliminary)

> **Caveat.** These are single runs on one workstation, taken during development to
> check that each feature helped. They are not a rigorous evaluation: no repetitions,
> no confidence intervals, no ablations, and the long runs reused their corpus across
> restarts while the code changed. Read them as indications, not as claims. A proper
> evaluation is listed under [future work](#known-limitations-and-future-work).

Setup for all measurements: Linux v7.4 built with GCC 16 and
[the config fragment](linux-tc-fuzz.config-fragment), QEMU/KVM VMs with 2 vCPUs and
2 GB each, 3 procs per VM, the syscall list of [`custom.config`](../../custom.config).

## How coverage was counted

Unless stated otherwise, "net/sched PCs" means: the manager's `/rawcover` PCs, resolved
with `addr2line -e vmlinux`, counting PCs whose source file is `net/sched/*.c`. This
counts covered PCs, not cover points. Code inlined from headers counts under the
header's file, so it's excluded. The per-compile-unit table in
[Per-file coverage](#per-file-coverage) uses a different method (`syz-cover`), so its
numbers aren't directly comparable with raw PC counts.

## Stock syzkaller vs. 2D

Both managers ran on the same kernel and image with the same enabled syscalls, 2 VMs
each, at the same time. "Stock" was the same build with TC tree generation and both TC
mutators disabled (`TCTreeGenPercent = 0`, both mutate percentages 0). The run predates
`syz_tc_nl`, rejection feedback, multiqueue support and seeds: tree calls were
`sendmsg$nl_route_sched`, and both configurations used it.

| Time | Configuration | net/sched PCs | net/sched files hit | All PCs | Executions |
|---|---|---|---|---|---|
| 15 min | stock | 239 | 6 | 13,230 | 44,315 |
| 15 min | 2D | 3,359 | 59 | 19,317 | 26,596 |
| 30 min | stock | 353 | | 19,836 | |
| 30 min | 2D | 4,424 | | 21,722 | |

The stock run executed 1.7x more programs, but almost all of its TC messages stopped
in `sch_api.c`/`act_api.c`/`cls_api.c` parsing. In 15 minutes it reached 6 net/sched
files. The 2D run reached 59.

## Long runs

These are the main 2D configuration (3 VMs), with the corpus kept in the workdir
across restarts while features were added.

| Snapshot | Features | net/sched PCs | All PCs | Corpus |
|---|---|---|---|---|
| earlier run | tree + timeline, sane parameters, tree-preserving minimization | 6,480 ¹ | | |
| `run-1h` start | + `tc_veth0` and multiqueue qdiscs, TC reset between programs | 8,791 | 44,481 | 2,989 |
| `run-1h-b`, ~15 min | + `syz_tc_nl` rejection feedback, tdc seeds merged | 9,463 | 46,410 | 3,945 |
| `run-1h-b`, end | same | 9,473 | 46,432 | 3,968 |

¹ Noted during development. No snapshot of that run was archived, so this number can't
be re-derived from the saved data.

Multiqueue support opened files that had (almost) no coverage before, and the
broadened ematch generation opened the ematch modules:

| File | Before ² | `run-1h-b` end |
|---|---|---|
| `sch_taprio.c` | 5 | 374 |
| `sch_mqprio.c` + `sch_mqprio_lib.c` | 0 | 116 |
| `sch_multiq.c` | 0 | 65 |
| `sch_mq.c` | 0 | 57 |
| `em_meta.c` | 0 | 117 |
| `em_canid.c`, `em_text.c`, `em_cmp.c`, `em_nbyte.c` | 0 | 34, 25, 13, 9 |

² From the per-compile-unit report of an earlier run (next section). These are
different units, so the comparison only shows "never reached" vs. "reached".

## Per-file coverage

Selected files: covered cover points per compile unit, from a `syz-cover` report with
the fixed `pkg/cover` (21,765 PCs, before multiqueue support), and raw net/sched PCs at
the end of `run-1h-b`.

| File | Covered / total (compile unit) | % | Raw PCs, `run-1h-b` end |
|---|---|---|---|
| `cls_api.c` | 818 / 1,698 | 48.2 | 822 |
| `sch_api.c` | 560 / 1,289 | 43.4 | 579 |
| `cls_flower.c` | 555 / 2,357 | 23.5 | 405 |
| `sch_htb.c` | 341 / 995 | 34.3 | 416 |
| `sch_cake.c` | 290 / 1,119 | 25.9 | 555 |
| `cls_u32.c` | 268 / 940 | 28.5 | 312 |
| `act_api.c` | 253 / 951 | 26.6 | 347 |
| `sch_netem.c` | 189 / 488 | 38.7 | 246 |
| `sch_hfsc.c` | 149 / 642 | 23.2 | 309 |
| `sch_tbf.c` | 110 / 219 | 50.2 | |
| `sch_ingress.c` | 99 / 169 | 58.6 | |
| **all of net/sched** | **7,319 / 29,784** | **24.6** | **9,473** |

Files with no or very little coverage are listed under [limitations](#known-limitations-and-future-work).

## Kernel acceptance

`syz-tcaccept` generated 500 trees (seed 1) on lo and replayed them on v7.4, before and
after the sane-parameter generators (`prog/tc_sane.go`) and the extra `Fix` invariants.

| Metric | Before | After |
|---|---|---|
| tree calls accepted | 1,185 / 4,476 (26.5%) | 4,031 / 4,586 (87.9%) |
| own failures (not cascaded) | 30.3% | 6.1% |
| top qdiscs accepted | 65.2% | 94.0% |
| trees fully accepted | 15.8% | 59.2% |

Per kind (`ok%` excludes failures caused by a rejected parent):

| Kind | Before | After |
|---|---|---|
| qdisc: tbf / red / etf / cbs / choke | 12.5 / 0.0 / 0.0 / 0.0 / 0.0% | 87.9 / 88.2 / 100 / 81.8 / 79.3% |
| qdisc: ets / netem / gred | 39.6 / 61.4 / 52.9% | 95.2 / 98.8 / 87.5% |
| class: qfq | 8.0% | 91.4% |
| filter: u32 / flower / matchall / route / basic | 1.6 / 12.4 / 3.3 / 0.0 / 5.5% | 85.4 / 94.2 / 92.9 / 91.1 / 89.4% |
| action: gact / mirred / police | 0.0 / 0.0 / 6.2% | 80.6 / 91.9 / 84.4% |
| qdisc: mq / mqprio / taprio / multiq / cake_mq | 0% (EOPNOTSUPP on lo) | not generated on lo |

Multiqueue kinds need a multiqueue device, so they were moved to `tc_veth0`. No
generated-tree acceptance report for `tc_veth0` was archived. In the seed replay below,
all multiqueue roots on `tc_veth0` were accepted (mq 1/1, mqprio 1/1, taprio 9/9,
multiq 6/6, cake_mq 1/1: small numbers).

## Seed corpus

`syz-tcseed` on the v7.4 tdc tests:

| | |
|---|---|
| tdc tests | 1,338 (1,166 sent TC requests) |
| captured `RTM_NEW*` requests / accepted / decoded | 8,194 / 8,078 / 8,078 |
| seed trees | 1,147 + 200 combined |
| unique programs | 1,114 |
| replay: tree calls accepted | 2,767 / 2,801 (98.8%) |
| replay: trees fully accepted | 96.9% |
| replay: top qdiscs accepted | 99.9% |

Gaps (no seeds): qdiscs noqueue and teql0, ets classes, the xt action.

## Crashes

Titles reported by the manager during the long runs. All are listed without analysis.
Several are likely known issues or side effects of fault injection and timeouts:

- general protection fault in dst_dev_put
- unregister_netdevice: waiting for DEV to become free
- BUG: soft lockup in corrupted
- WARNING in __enqueue_entity
- INFO: task hung in inet_rtm_newaddr

## Kernel issues found

Two kernel hangs in net/sched turned up during development. Both were found on
v7.4 (x86_64, KASAN, QEMU). Neither has been reported upstream yet.

### 1. Unkillable livelock in `tc_new_tfilter()` on duplicate action indexes

Found by the fuzzer and confirmed by hand. A filter request (`RTM_NEWTFILTER`) whose
action list holds two actions of the same kind with the same, not yet existing, index
never returns:

```sh
tc qdisc add dev lo clsact
tc filter add dev lo ingress matchall action gact pass index 1 action gact pass index 1
# also hangs: auto index followed by the index the kernel will pick
tc filter add dev lo ingress matchall action gact pass action gact pass index 1
```

It needs only `CAP_NET_ADMIN` in a network namespace, so an unprivileged user can
trigger it with `unshare -Urn`. It happens with every classifier tested (matchall, u32,
flower, basic). The task:

- keeps a CPU at 80-100% system time, replaying the request about 8,500 times a second.
  On clsact/ingress every replay also calls `synchronize_rcu_expedited()`;
- ignores `SIGKILL`: the loop has no signal check. A killed task only exits by chance,
  when a `mutex_lock_killable()` inside a per-CPU allocation happens to be contended;
- drops and re-takes RTNL on every replay. Other RTNL users keep working and no
  hung-task warning appears, which makes the hang easy to miss.

**Root cause.** `tcf_action_init()` reserves the index of each new action with an
`ERR_PTR(-EBUSY)` placeholder in the IDR, and publishes all actions of the batch only at
the end (`tcf_idr_insert_many()`, from 0fedc63fadf0, v5.9). When the second action asks
for the same index, `tcf_idr_check_alloc()` finds the first action's placeholder and
treats it as a concurrent insert by another task: it returns `-EAGAIN`. The error path
releases the reservation, and `tc_new_tfilter()` does `goto replay` on `-EAGAIN` with no
limit. The replay starts from the same state, so it fails the same way forever.

d864319871b0 ("net/sched: act_api: fix possible infinite loop in
tcf_idr_check_alloc()", v6.10) replaced the in-function retry with `-EAGAIN`. That
bounded the `RTM_NEWACTION` path: `tcf_action_add()` retries 10 times, so
`tc actions add ... index 1 ... index 1` now fails with `EAGAIN`. The filter path was
left with an unbounded replay, so the fix is incomplete. v6.10 through v7.4 are
affected, going by the code history; only v7.4 was tested.

**Possible fixes.** Reject a duplicate (kind, index) within one batch with `-EINVAL`, or
bind the later slot to the earlier action. As defence in depth, bound the replays in
`tc_new_tfilter()` (and the `RTM_NEWCHAIN` replay) and stop on `fatal_signal_pending()`.

The fuzzer avoids this hang by default (see
[design.md](design.md#kernel-hang-neutralization)).

### 2. taprio soft lockup with a 100 ns cycle-time

Found while building the seed corpus. tdc test `831f` ("Add taprio Qdisc with too short
cycle-time") expects the kernel to reject this command, and on netdevsim it does. Run on
a veth device (`tc_veth0`, 8 TX queues), the kernel accepts it:

```sh
tc qdisc add dev tc_veth0 root handle 1: taprio num_tc 2 queues 1@0 1@1 \
    sched-entry S 01 200000 sched-entry S 02 200000 cycle-time 100 clockid CLOCK_TAI
```

A few seconds later the VM soft-locks: `watchdog: BUG: soft lockup - CPU#1 stuck for 22s`,
in a task waiting in `smp_call_function_many_cond()` for a TLB-flush IPI that another CPU
never answers. The hang happened twice, once during capture and once when the seed was
replayed.

**Why it is accepted.** The only lower bound on the cycle-time in `parse_taprio_schedule()`
is `num_entries * length_to_duration(q, ETH_ZLEN)`, the time needed to send one
minimum-size frame per entry, at the link speed the driver reports. veth reports
10 Gbit/s, which is 800 ps per byte, so the bound is 2 × 48 ns = 96 ns and 100 ns
passes. netdevsim reports no speed, so taprio assumes 10 Mbit/s, the bound is about
96 µs, and the command is rejected. The test only passes because of the device it runs on.

**Likely cause of the lockup (not yet confirmed by tracing).** taprio's software
scheduler re-arms its `advance_sched` hrtimer once per cycle. With a 100 ns cycle, the CPU
that owns the timer spends nearly all its time in timer interrupts and stops answering
IPIs. A fix would be a floor on the cycle-time that does not depend on the reported link
speed, or one based on timer resolution.

The `BUG: soft lockup in corrupted` and `INFO: task hung in inet_rtm_newaddr` crashes
above may be this hang reached through fuzzing, but this has not been checked.
The fuzzer does not fully avoid it: sane taprio parameters keep the cycle-time at or
above the sum of the intervals, but raw-mode parameters are not filtered.
`syz-tcseed build` skips `831f` by default.

## Coverage report fix

Kernels built with GCC 16 contain a direct `call 0` (a call to an undefined weak symbol)
in `drivers/gpu/drm/i915/gt/intel_rps.c`. syzkaller's `pkg/cover/backend` used call
target 0 as its end-of-scan marker, so it silently dropped every cover point after that
instruction. The report showed 53 cover points instead of 995 for `sch_htb.c`, and
18,066 of 21,765 kcov PCs had no matching cover point. Fixed in commit "pkg/cover/backend:
don't stop scanning .text at a call to address 0". The fix is independent of TC fuzzing
and is worth sending upstream.

## Known limitations and future work

**Unreachable or unseeded code**

- **teql**: the master device exists only in the initial network namespace, so in the
  fuzzer's namespace only `teql_qdisc_init`'s checks are reachable (7 PCs).
- **Seed gaps**: noqueue, teql0, ets classes and the xt action have no seeds (not captured, or
  lost in decoding or tree assembly). Only random generation reaches them, if at all.
- **Barely covered** at the end of `run-1h-b` (raw PCs): `bpf_qdisc.c` (0, needs a
  struct_ops BPF scheduler), `sch_frag.c` (3), `em_ipset.c` (5), `em_ipt.c` (8),
  `sch_plug.c` (21). `act_bpf.c`/`cls_bpf.c` (47/123): the generator builds only
  classic BPF programs, and the eBPF paths need loaded programs. `act_connmark.c`,
  `act_nat.c` and `sch_pie.c` stay around 15-20% of their compile units.

**Model limitations**

- **Single-device trees**: every tree is on one device. Cross-device topologies are
  missing: mirred/ifb redirection between devices, shared filter blocks
  (`TCA_INGRESS_BLOCK`/`TCA_EGRESS_BLOCK`, currently dropped from seeds with filters),
  and filter chains with `goto chain` across trees.
- **Sequential timeline**: ops run in program order in one thread. Races between
  configuration changes and the datapath (e.g. a graft during dequeue) are only reached
  by chance. syzkaller's async/collide modes or explicit concurrent timeline ops could
  target them.
- **Traffic doesn't follow filters**: packets are steered with `SO_PRIORITY`/`SO_MARK`/
  `IP_TOS`, but timeline traffic isn't built to match the tree's u32/flower/basic
  selectors. Classification paths past the first match are under-exercised.
- **Feedback isn't persisted**: `Call.Result` isn't serialized. After a manager restart,
  corpus programs have no recorded results until they're triaged again.

**Performance**

- **Execution speed**: the 2D configuration ran at about 80-120 exec/s with 3 VMs (the
  manager log). In the 15-minute comparison, stock syzkaller executed 1.7x more
  programs on the same VMs. Causes: larger programs, acks in `syz_tc_nl`, the TC reset
  between programs, and timeline traffic. Profiling this is open.

**Evaluation**

- **A proper evaluation**: several runs per configuration (e.g. 5-10 × 24 h), with
  confidence intervals, and ablations: tree-only, timeline-only, rejection feedback on
  and off, seeds on and off, sane parameters on and off. Also a comparison with stock
  syzkaller on its full syscall set, and with other structure-aware approaches.
