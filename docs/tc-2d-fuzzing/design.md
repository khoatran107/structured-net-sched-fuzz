# Design of the 2D net/sched fuzzer

This document describes how the fuzzer represents, generates, executes and mutates
traffic control (TC) configurations. Code references are relative to the repository
root. Constants are quoted from the code; if they disagree with this text, the code
is right.

- [Overview](#overview)
- [The tree genome](#the-tree-genome)
- [Interpreter and lifter](#interpreter-and-lifter)
- [Devices](#devices)
- [Generation](#generation)
- [Dimension 1: tree mutation](#dimension-1-tree-mutation)
- [Dimension 2: the timeline](#dimension-2-the-timeline)
- [Mutation dispatch](#mutation-dispatch)
- [Rejection feedback](#rejection-feedback)
- [Tree-preserving minimization](#tree-preserving-minimization)
- [Executor changes](#executor-changes)
- [Seeds from tc-testing](#seeds-from-tc-testing)
- [Kernel hang neutralization](#kernel-hang-neutralization)
- [Syscall descriptions](#syscall-descriptions)
- [Other changes to syzkaller](#other-changes-to-syzkaller)

## Overview

The design follows Janus (Xu et al.,
[IEEE S&P 2019](https://taesoo.kim/pubs/2019/xu:janus.pdf)). Janus fuzzes a file system
with two inputs, the image and a sequence of file operations. Here the inputs are a TC
tree and a timeline of operations on the live tree. Neither is a new file format: a
corpus entry is an ordinary syzkaller program, and the tree is recovered from it when
needed.

```mermaid
flowchart LR
    G["TCTree genome<br/>prog/tc_tree.go"] -- "LowerTCTree<br/>prog/tc_lower.go" --> P["syzkaller program<br/>socket$nl_route, [ioctl SIOCGIFINDEX_tc],<br/>syz_tc_nl x N, timeline calls"]
    P -- "LiftTCTree<br/>prog/tc_lift.go" --> G
    P --> E["syz-executor<br/>syz_tc_nl, tc_veth0, reset"]
    E -- rtnetlink, sockets --> K["Linux kernel<br/>net/sched"]
    K -- "acks (errno), KCOV" --> E
    E -- "coverage, Call.Result" --> F["pkg/fuzzer<br/>corpus, triage"]
    F -- corpus programs --> M["mutators<br/>tree 45% / timeline 35% / stock 20%"]
    M -- lift, mutate, RebuildTCProg --> P
```

The same flow in plain text:

```
            mutate (tc_mutate.go)                 mutate (tc_timeline.go)
                 |                                       |
  TCTree --LowerTCTree--> [socket, (ioctl), syz_tc_nl...] [timeline calls...]  = syzkaller Prog
    ^                                                                             |
    +------------------------------ LiftTCTree -----------------------------------+
                                                                                  |
                                                              syz-executor --> kernel
                                                              (acks -> Call.Result, KCOV -> corpus)
```

Main files:

| File | Contents |
|---|---|
| `prog/tc_tree.go` | genome types, kind table, `AssignHandles`, `Validate`/`Fix`/`Trim`, livelock index helper |
| `prog/tc_gen.go`, `prog/tc_sane.go` | random tree generation, sane option generators |
| `prog/tc_lower.go` | interpreter (tree → calls), `TCCallRejected` |
| `prog/tc_lift.go` | lifter (calls → tree), `RebuildTCProg`, timeline remapping |
| `prog/tc_mutate.go`, `prog/tc_mutate_repair.go`, `prog/mutator_tc.go` | dimension 1 |
| `prog/tc_timeline.go` | dimension 2: timeline op generators, timeline mutator, generation hook |
| `prog/mutation.go`, `prog/generation.go`, `prog/minimization.go` | hooks into stock syzkaller |
| `prog/tc_decode.go`, `prog/tc_seed.go` | decoding raw rtnetlink TC messages, tree assembly (seeds) |
| `pkg/fuzzer/job.go` | recording call results of corpus programs |
| `executor/common_linux.h` | `syz_tc_nl`, `tc_veth0`/`tc_veth1`, reset between programs |
| `sys/linux/socket_netlink_tc_custom.txt` | descriptions of the added calls |

## The tree genome

A `TCTree` (`prog/tc_tree.go`) is the TC configuration of one device:

| Type | Fields |
|---|---|
| `TCTree` | `Dev` (lo or `tc_veth0`), `Ifindex`, `Root` (egress root qdisc), `Ingress` (ingress or clsact qdisc) |
| `TCNode` | `Role` (qdisc/class), `Kind`, `Implicit`, `Options`, `Extra` (TCA_RATE, TCA_STAB, ...), `Children`, `Filters` |
| `TCFilter` | `Kind`, `Protocol`, `Handle`, `Options`, `Extra`, `Actions`, `Target` (class for `*_CLASSID`) |
| `TCAction` | `Kind`, `Arg` |

Kind-specific parameters are not modelled by hand. They are typed syzkaller `Arg`
subtrees taken from the `sendmsg$nl_route_sched` descriptions (`qdisc_kind_options`,
`tclass_kind_options`, `filter_kind_options`, `tca_actions`). They are always
type-correct, stock argument mutation applies to them once lowered, and moving a node
between trees just moves `Arg` subtrees. `*_ACT` and `*_CLASSID` attributes are never
stored in filter options: they are produced from `Actions` and `Target` at lowering.

### Structural rules

A qdisc's children are always classes. A class's children are either classes (only for
hierarchical kinds) or at most one leaf qdisc. Classes of fixed-band, single-child and
clsact qdiscs are *implicit*: they exist as soon as the qdisc exists, cannot be created
with `RTM_NEWTCLASS`, and their number depends on the qdisc kind and options. The kind
table (`tcQdiscDefs`) gives each kind a model and a placement:

| Model | Kinds | Classes | Filters on qdisc |
|---|---|---|---|
| classless | pfifo, bfifo, pfifo_head_drop, pfifo_fast, blackhole, fq, fq_pie, codel, pie, hhf, choke, gred, skbprio, plug, etf | none | no |
| classless (filters) | sfq, fq_codel, cake, dualpi2 | none | yes |
| classless, root-only | noqueue, teql0; cake_mq (multiqueue) | none | no |
| single child | red, cbs, tbf, netem; sfb (with filters) | one implicit class `maj:1` holding the inner qdisc | sfb only |
| fixed bands | prio (bands from `tc_prio_qopt`), ets (`TCA_ETS_NBANDS`) | implicit `maj:1..N`, each may hold a qdisc | yes |
| multiqueue bands | multiq (anywhere on `tc_veth0`); mq, mqprio, taprio (root-only) | one implicit class per TX queue (`maj:1..8`), each may hold any qdisc | multiq only |
| classful | htb, hfsc (hierarchical, max class depth 8, filters on classes too); drr, qfq | explicit, created with `RTM_NEWTCLASS` | yes |
| ingress slot | ingress | none | yes |
| ingress slot | clsact | implicit hooks `ffff:fff2` (ingress) and `ffff:fff3` (egress) | on the hooks |

Notes:

- Multiqueue kinds (mq, mqprio, taprio, multiq, cake_mq) exist only on trees of
  `tc_veth0`. `Fix` moves a tree that gets one (e.g. by splice) to `tc_veth0`. cake_mq's
  per-queue classes can't be grafted (EOPNOTSUPP), so they aren't modelled.
- teql0 is generated rarely and only for its error paths: its master device exists only
  in the initial network namespace, so the qdisc can never be created in the fuzzer's
  namespace.
- cbq, atm and dsmark were removed from the kernel in v6.3 and are not modelled.
- Per-kind required/forbidden option attributes (e.g. `TCA_TBF_PARMS`, `TCA_HTB_INIT`,
  `TCA_HFSC_FSC` for classes) are added or removed by the generator.

Filter kinds and generator weights: u32 5, flower 5, matchall 5, basic 4, fw 3,
route 2, flow 2, cgroup 2, bpf 1. Action kinds: gact 6, mirred 5, police 5,
skbedit 4, pedit 4, csum 3, vlan 3, tunnel_key 3, ct 3, nat 3, sample 2, connmark 2,
ctinfo 2, mpls 2, simple 2, skbmod 2, ife 2, gate 2, bpf 1. bpf filters and actions
get classic BPF programs from the sanitizer. Their eBPF (fd) variants need a loaded
program and are rarely usable.

Size limits: `TCMaxNodes` 48 (qdiscs plus explicit and implicit classes),
`TCMaxTreeCalls` 32, `TCMaxFilters` 16, `TCMaxActions` 8 per filter, `TCMaxDepth` 16,
at most 8 explicit children per node. `Trim` shrinks a tree to a call budget.

`Validate` checks these rules. `Fix` repairs a tree in place and also keeps
invariants the kernel checks: a prio priomap given as a buffer; ets
nstrict/priomap/quanta consistent with nbands; a route filter handle derived from its
options; non-zero handles for fw/cgroup/flow; index 0 for actions of a kind that occurs
several times in one filter (see [Kernel hang neutralization](#kernel-hang-neutralization)).

### Deterministic handles

Handles are not stored in the genome. `AssignHandles` allocates them:

- egress qdiscs get majors `1:`, `2:`, ... in preorder; the ingress/clsact qdisc gets `ffff:`;
- explicit classes get `maj:1`, `maj:2`, ... in preorder within their qdisc;
- implicit classes get `maj:(index+1)`; clsact hooks get `ffff:fff2` and `ffff:fff3`.

Filters use handle 0 (the kernel chooses) except where `Fix` requires one. As a result,
any two trees with the same shape lower to the same handles, and the timeline can name
objects of the tree exactly.

## Interpreter and lifter

**Lowering** (`LowerTCTree`, `prog/tc_lower.go`) emits `socket$nl_route`, then
`ioctl$sock_SIOCGIFINDEX_tc` for `tc_veth0` trees, then `RTM_NEWQDISC`,
`RTM_NEWTCLASS` and `RTM_NEWTFILTER` messages with `NLM_F_CREATE|NLM_F_EXCL` in
topological order. Messages are sent with `syz_tc_nl` if the target describes it
(`sendmsg$nl_route_sched` otherwise). `LowerTCTreeInfo` also returns the tree element
each call creates; the acceptance tools use it.

**Lifting** (`LiftTCTree`, `prog/tc_lift.go`) walks a program and turns every
`syz_tc_nl`/`sendmsg$nl_route_sched` call that creates a qdisc, class or filter
consistent with the tree built so far into a tree call. Everything else (other
syscalls, deletions, garbage handles, inconsistent parents) becomes a timeline call.
The lifter accepts both call variants, so older corpus programs still lift. It also
records:

- the netlink socket and, for `tc_veth0`, the ifindex resource;
- `OldHandles` and `OldFilterHandles` (handles used in the program → tree elements);
- `Rejected`/`RejectedFilters` from recorded call results (see
  [Rejection feedback](#rejection-feedback)).

Lifting is read-only on the source program, so shared corpus programs can be lifted
concurrently.

**Rebuilding** (`RebuildTCProg`) replaces the tree calls with the lowered mutated tree
at the position of the first old tree call, reusing the socket (and the ifindex
ioctl), and keeps all timeline calls. Values in timeline calls that refer to elements
still in the tree are remapped to their new handles. This covers netlink handles,
`SO_PRIORITY` values (class/qdisc handles used by htb/prio/drr/hfsc/qfq/ets
classification) and `SO_MARK` values (fw filter handles). Dangling handles are moved to
unused majors, so they can't capture unrelated nodes of the renumbered tree.

## Devices

| Device | `TCDev` | How the program names it | Notes |
|---|---|---|---|
| `lo` | `TCDevIfindex` | `tcm_ifindex` = 1 | single TX queue, multiqueue kinds are rejected |
| `tc_veth0` | `TCDevVeth` | ifindex resource from `ioctl$sock_SIOCGIFINDEX_tc` | 8 TX/RX queues |

The executor creates `tc_veth0` ↔ `tc_veth1` in every test network namespace, with 8
TX/RX queues on both ends, address `172.30.0.1/24` on `tc_veth0` and a permanent
neighbor `172.30.0.2`. IPv4 traffic to `172.30.0.2` leaves through `tc_veth0`'s qdisc
tree and is spread over its TX queues; `tc_veth1` has no address and drops it. Its
ifindex isn't fixed, so `tc_veth0` trees resolve it at runtime and use the resource in
every `tcmsg`. The lifter recognizes both forms and recovers the device.

## Generation

`Generate` (`prog/generation.go`) calls `generateTCProgWithTimeline` first. With
`Target.TCTreeGenPercent = -1` ("auto", set in `sys/linux/init.go`), every generated
program is a TC program if the choice table enables `socket$nl_route` and `syz_tc_nl`
or `sendmsg$nl_route_sched` and has at most 64 enabled calls (`tcFocusedMaxCalls`).
Otherwise generation is stock.

Tree generation (`prog/tc_gen.go`):

| Choice | Probability |
|---|---|
| tree on `tc_veth0` (if the ioctl is enabled) | 45% (`tcVethPercent`) |
| multiqueue root on a `tc_veth0` tree | 30% (`tcVethMQRootPercent`) |
| egress root qdisc | 90% |
| ingress/clsact qdisc | always without a root, otherwise 1/3 |
| sane options per element | 88% (`tcSanePercent`) |

When `ncalls >= 8`, up to `min(ncalls/2, 4+rand(9))` calls are reserved for the
timeline. 1 to 6 timeline ops (`tlGenMaxOps`) are appended, and the first one is always
a traffic op.

### Sane parameters

Random options beyond the required attributes are almost always rejected by the
kernel. `prog/tc_sane.go` post-processes generated options into configurations the
kernel accepts. Examples: tbf rate/burst/peakrate; RED/choke/sfq RED parameters and
stab; gred DPs; netem slot/distribution/time; etf clockid; cbs offload;
htb/hfsc/qfq/drr class parameters; estimator/stab/block extras; u32 selectors; flower
safe keys; valid ematch trees (cmp, nbyte, u32, meta, text, canid, with containers and
inversion); classic BPF programs for cls_bpf/act_bpf; flow keys/modes; route; required
per-action parameters, control actions, cookies and flags; mqprio traffic classes and
taprio schedules. The sanitizer runs on 88% of elements (actions follow their filter),
so the other 12% keep raw random options and still exercise the error paths.

## Dimension 1: tree mutation

`mutateTC` (`prog/mutator_tc.go`, `prog/tc_mutate.go`) lifts the tree and applies
weighted operators until the tree changes (up to 8 attempts, `tcMutateAttempts`). It
then normalizes the tree with `Fix`/`Trim` and rebuilds the program. A program without
a tree gets a new random one. The TC mutators only run if the choice table allows the
calls they emit.

| Operator | Weight | What it does |
|---|---|---|
| splice | 22 | graft a class subtree, qdisc subtree or filter from a corpus tree into a compatible position (add or replace) |
| param | 18 | stock argument mutation of a qdisc/class/filter/action's typed options |
| graft | 12 | insert a whole corpus egress tree as an inner qdisc, or wrap the root under a new classful root |
| filter | 12 | add/move/retarget/duplicate filters; add/remove/reorder actions |
| replace | 9 | regenerate a random subtree in place |
| cut | 8 | remove a subtree/filter/action or collapse one level of the hierarchy |
| kind | 8 | change a qdisc's kind, keeping children where possible |
| ingress | 6 | add/remove/swap the ingress/clsact qdisc; move filters between egress and ingress |
| dup | 5 | clone a sibling class subtree or mirror a leaf qdisc into a sibling class |
| dev | 4 | move the tree between lo and `tc_veth0` (mq/mqprio/taprio/multiq → prio, cake_mq → cake; or add a multiqueue root) |
| repair | 30 | only when rejected elements are known, see [Rejection feedback](#rejection-feedback) |

The ten base operators total 104. Repair adds 30 when the program has known rejected
elements. Without a corpus, donors for splice and graft are generated.

## Dimension 2: the timeline

The timeline is the list of calls after the last tree call. Timeline ops
(`prog/tc_timeline.go`) are generators that emit real syzkaller calls and target the
lifted tree with exact handles (`AssignHandles`, or the program's own handles if it
hasn't been rebuilt yet).

| Op | Weight | Calls emitted |
|---|---|---|
| packet | 10 | AF_PACKET frames on lo or `tc_veth0` (on `tc_veth1` to reach `tc_veth0`'s ingress) |
| udp | 9 | UDP send with `SO_PRIORITY`/`SO_MARK`/`IP_TOS` steering |
| udp_burst | 8 | `sendmmsg` bursts of up to 32 datagrams to fill queues (drops, ECN marking, overlimits) |
| tcp | 4 | TCP SYN with data via non-blocking fast open (no listener, answered with RST) |
| icmp | 4 | ICMP/ICMPv6 echo |
| tcp_flow | 3 | a real TCP connection over lo (handshake, data, ACKs) |
| qdisc_change | 6 | change an existing qdisc (`RTM_NEWQDISC` without `NLM_F_CREATE`, or `NLM_F_REPLACE` on the same handle) |
| qdisc_graft | 5 | replace the root or a class's leaf qdisc with a new qdisc of a random kind (`NLM_F_CREATE\|NLM_F_REPLACE`, new handle) |
| class_change | 5 | runtime change of class options |
| filter_change | 4 | runtime change of a filter |
| qdisc_del, class_del, filter_del | 3 each | deletions |
| chain_del | 1 | delete a filter chain |
| action | 2 | standalone actions (`RTM_NEWACTION`/`RTM_DELACTION`) |
| dump | 4 | dump/get qdiscs, classes, filters, chains or actions |
| link | 3 | link down/up, MTU, txqueuelen, GSO/GRO limits (`sendmsg$nl_route_tc_link`) |

On `tc_veth0` trees, traffic goes to `172.30.0.2` (IPv4 only). Several UDP sockets per
op land on different TX queues. Ops use `SO_PRIORITY` 0..15 for mqprio/taprio roots and
`SO_TXTIME` with etf/taprio. Nothing answers on `tc_veth0`, so tcp_flow degrades to a
retransmitted SYN there.

`mutateTCTimeline` picks one of six sub-operators (up to 8 attempts):

| Sub-op | Weight |
|---|---|
| insert a new op | 30 |
| remove an op | 15 |
| duplicate an op | 15 |
| retarget an op to another tree element | 15 |
| mutate the arguments of a timeline call | 15 |
| swap two ops | 10 |

## Mutation dispatch

`MutateWithOpts` (`prog/mutation.go`) keeps the upstream loop. For each mutation step
on a program that contains TC tree calls (`hasTCTree`):

| Mutator | Share | Option |
|---|---|---|
| tree (`mutateTC`) | 45% | `MutateOpts.TCTreeMutatePercent` (`DefaultTCTreeMutatePercent`) |
| timeline (`mutateTCTimeline`) | 35% | `MutateOpts.TCTimelineMutatePercent` (`DefaultTCTimelineMutatePercent`) |
| stock syzkaller operators | 20% | the rest |

If the chosen TC mutator can't do anything, the step falls back to the stock operators.
Programs without a TC tree use the same randomness as upstream.

## Rejection feedback

`sendmsg` on a netlink socket succeeds even when the kernel rejects the request: the
error comes back as an `NLMSG_ERROR` ack. So a plain `sendmsg$nl_route_sched` result
never says whether a qdisc was created. Feedback works in four steps:

1. **`syz_tc_nl`** (`executor/common_linux.h`) takes the same arguments as
   `sendmsg$nl_route_sched`, so messages stay typed and mutable. It sets `NLM_F_ACK` and
   a unique sequence number, drops pending unrelated messages, sends the request and
   reads the ack (at most 64 datagrams, at most 20 ms). It returns 0 if the request was
   accepted and fails with the kernel's errno otherwise, or with ETIMEDOUT if no ack
   arrived. Truncated error acks (large requests) are accepted, because only the error
   code is needed.
2. **`Call.Result`** (`prog/prog.go`) is a per-call errno. It is not serialized, is
   copied by `Clone` and is dropped when the call's arguments are mutated.
   `pkg/fuzzer/job.go` records it for every executed call when a program is triaged into
   the corpus: from the last deflake run, or from the successful minimization run for
   minimized programs.
3. **`LiftTCTree`** maps rejected `syz_tc_nl` tree calls (`TCCallRejected`: errno ≠ 0
   and ≠ ETIMEDOUT) to tree elements. Descendants of a rejected node and actions of a
   rejected filter count as rejected.
4. **The mutators use it:**
   - the **repair** operator (weight 30) picks a topmost rejected node or filter. A node
     is removed, re-sanitized (twice as likely) or, for qdiscs, given another kind. A
     filter is removed, re-sanitized (options and actions) or replaced by a new filter;
   - splice and graft prefer accepted donor subtrees and filters, 80/20
     (`tcAcceptedPercent`);
   - filter owners and targets, duplicated classes and timeline op targets prefer
     accepted elements, 80/20.

Rejected material is still picked 20% of the time, because error paths matter too.
Without recorded results, the mutators behave exactly as before and use no extra
randomness.

## Tree-preserving minimization

Stock corpus minimization reduced lowered trees to single netlink messages: in the
first run about 95% of executions were minimization, and only 10% of corpus programs
still had a tree (1.2 nodes on average). For programs with a TC tree, `Minimize` in
`MinimizeCorpus` mode (`prog/minimization.go`) now:

- rejects without executing any candidate whose lifted tree differs from the original;
- doesn't minimize arguments of tree calls.

Only timeline calls are minimized. Crash minimization is unchanged. This is disabled
when `TCTreeGenPercent == 0`.

## Executor changes

- **`syz_tc_nl`**: see [Rejection feedback](#rejection-feedback).
- **`tc_veth0`/`tc_veth1`**: created by `initialize_tc_netdevices` together with the
  other test devices.
- **Reset between programs**: all tests of a proc share one network namespace, and every
  tree uses root handle `1:` with `NLM_F_EXCL`. A qdisc left over from the previous test
  would make the next tree's root fail with EEXIST. `reset_tc_netdevices` runs in the
  reset loop: it deletes the root and ingress/clsact qdiscs of `lo` and `tc_veth0` and
  brings both devices up again, which undoes link-down timeline events.

## Seeds from tc-testing

`tools/syz-tcseed` builds seeds from the kernel's tc selftests (tdc). The real `tc` runs
every test's setup and command under an `LD_PRELOAD` shim that logs TC requests and
acks. Accepted requests are then decoded into typed args (`Target.DecodeTCMsg`,
`prog/tc_decode.go`: unions are resolved by their constants, length fields bound the
data, unknown attributes are dropped, missing ones are synthesized, lossy decisions are
counted). `TCAssembler` (`prog/tc_seed.go`) builds one tree per device from handles and
parents. Standalone actions become a matchall filter, and `CombineTCTrees` grafts the
filters of one test onto the tree of another. The trees are lowered with
`LowerTCTree`. Usage: [tools.md](tools.md#syz-tcseed).

## Kernel hang neutralization

Two kernel hangs were found during development (described in
[results.md](results.md#kernel-issues-found)). Left alone, they would stall VMs over and over
and keep the fuzzer away from everything else.

- **Duplicate action indexes in one filter request** (the `tc_new_tfilter()` livelock):
  when a filter's action list contains an action kind more than once, `Fix` sets the
  index of every action of that kind to 0 (auto-allocate), because an auto index can
  collide with an explicit one too. The linux `Neutralize` callback applies the same rule
  to `syz_tc_nl`/`sendmsg$nl_route_sched` calls that stock mutations produce
  (`RTM_NEWACTION` is left alone, since its replays are bounded). This is gated by the `tcNeutralizeActionIndexLivelock` flag in
  `sys/linux/init.go`. Set the flag to false once the kernel is fixed.
- **taprio with a tiny cycle-time**: in sane mode, the taprio parameter generator
  (`prog/tc_sane.go`) sets `cycle-time` to at least the sum of the entry intervals.
  Raw-mode parameters (12%) are not filtered, so the fuzzer can still hit this hang.
  `syz-tcseed build` leaves tdc test `831f` out of the seeds by default.

## Syscall descriptions

- `sys/linux/socket_netlink_tc_custom.txt`: `syz_tc_nl`, `sendto$packet_tc`,
  `sendto$inet_icmp_tc`, `sendto$inet6_icmp_tc`, `sendmsg$nl_route_tc_link` (a narrow
  RTM_NEWLINK/SETLINK variant), `ioctl$sock_SIOCGIFINDEX_tc`, `setsockopt$sock_txtime_tc`.
- `sys/linux/socket_netlink_route_sched.txt`: ets (qdisc and class), dualpi2, cake_mq,
  noqueue and teql0 qdiscs, the gate action and `TCF_EM_TEXT`. fq_pie, ets and dualpi2
  options use `NLA_F_NESTED` (`tca_kind_options_nested_t`), as `nla_parse_nested`
  requires.
- `sys/linux/vnet.txt`: `172.30.0.2` as a known IPv4 address.

## Other changes to syzkaller

- `pkg/cover/backend/dwarf.go`: `nextCallTarget` used target 0 as its end-of-data
  marker, so scanning `.text` for cover points stopped at the first legitimate
  `call 0`. Such a call is a direct call to an undefined weak symbol, which GCC 16
  emits in `intel_rps.c`. All cover points after it were dropped, and the coverage
  report showed e.g. 53 cover points for `sch_htb.c` instead of 995. The fix returns an
  explicit `ok` flag. It is relevant upstream.
- `pkg/vminfo/linux_syscalls.go`: `syz_tc_nl` support check.
