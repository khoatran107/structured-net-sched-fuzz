# Setup

This guide sets up the fuzzer on an x86-64 Linux host with QEMU/KVM. It was tested
with Go 1.26, GCC 16.2, QEMU 10.2 on Fedora, Linux v7.4 as the guest kernel, and a
Debian trixie guest image. The steps follow upstream syzkaller's
[Linux setup](../linux/setup.md); only the net/sched-specific parts are explained here.

The examples use these shell variables:

| Variable | Meaning |
|---|---|
| `SYZKALLER` | checkout of this repository |
| `LINUX` | kernel source/build tree |
| `IMAGE` | directory for the guest image and its ssh key |
| `WORKDIR` | manager workdir (corpus, crashes) |

## 1. Host packages

| Package | Why |
|---|---|
| Go ≥ 1.24 (`go.mod`) | build syzkaller |
| gcc, make, flex, bison, bc, libelf/openssl headers | build the kernel and the executor |
| static libstdc++ (Fedora: `libstdc++-static`; Debian/Ubuntu: part of `libstdc++-*-dev`) | the executor is linked statically |
| pahole (`dwarves`) | `CONFIG_DEBUG_INFO_BTF`, see below |
| qemu-system-x86, KVM access (`/dev/kvm`) | run the VMs |
| debootstrap, sudo | `tools/create-image.sh` |

## 2. Build the fuzzer

```sh
git clone https://github.com/khoatran107/structured-net-sched-fuzz.git $SYZKALLER
cd $SYZKALLER
make            # bin/syz-manager, bin/linux_amd64/syz-executor, ...
make db         # bin/syz-db, needed to merge seeds
```

The fuzzer code is on the `tc-2d-fuzz` branch. Check it out if it isn't the default
branch of your clone.

Unit tests of the TC code (they don't need a VM):

```sh
go test ./prog/ -run 'TC'
```

## 3. Build the kernel

The kernel config fragment is
[`linux-tc-fuzz.config-fragment`](linux-tc-fuzz.config-fragment). It enables the
syzkaller features (KCOV with comparisons, debug info, namespaces), bug detectors
(KASAN, lockdep, UBSAN, fault injection, hung task/soft lockup detectors, refcount
trackers), the networking core and devices (veth, ifb, dummy, tun, bridge, ...),
the netfilter pieces used by act_ct/act_connmark/act_ctinfo, and every option in
`net/sched/Kconfig` as built-in (`CONFIG_MODULES` is off).

```sh
cd $LINUX
make defconfig kvm_guest.config
scripts/kconfig/merge_config.sh -m .config $SYZKALLER/docs/tc-2d-fuzzing/linux-tc-fuzz.config-fragment
make olddefconfig
make -j$(nproc)
```

`merge_config.sh` prints the values that `olddefconfig` didn't take. Look out for
options whose dependencies are missing:

- `CONFIG_NET_EMATCH_CANID` (em_canid) needs `CONFIG_CAN`;
- `CONFIG_NET_SCH_BPF` (sch_bpf / bpf_qdisc) needs `CONFIG_DEBUG_INFO_BTF`, which needs
  pahole on the host;
- clsact is part of `CONFIG_NET_SCH_INGRESS`;
- cbq, atm, dsmark, rsvp and tcindex were removed in v6.3 and can't be enabled.

The fragment was written for v7.4. On other versions, check that the `net/sched`
options still exist (`grep NET_SCH_ .config`).

The result is `$LINUX/vmlinux` (used for symbolization and coverage) and
`$LINUX/arch/x86/boot/bzImage`.

## 4. Build the image

```sh
mkdir -p $IMAGE && cd $IMAGE
$SYZKALLER/tools/create-image.sh -d trixie -f full
```

This creates `trixie.img` and `trixie.id_rsa`. `-f full` adds iproute2, ping, ethtool
and tcpdump. `tc` isn't needed for fuzzing, but `syz-tcseed` runs the real `tc` in the
VM and `gcc` (always installed) compiles its capture shim and the replay helper.

## 5. Manager config

[`custom.config`](../../custom.config) at the repository root is the configuration
used for all runs. Its paths point to the author's machine. Change them before use:

| Field | Value in `custom.config` | Change to |
|---|---|---|
| `workdir` | `/home/.../fuzzing/workdir` | `$WORKDIR` |
| `kernel_obj` | `/home/.../fuzzing/linux` | `$LINUX` |
| `image` | `/home/.../fuzzing/image/trixie.img` | `$IMAGE/trixie.img` |
| `sshkey` | `/home/.../fuzzing/image/trixie.id_rsa` | `$IMAGE/trixie.id_rsa` |
| `syzkaller` | `/home/.../custom-syzkaller` | `$SYZKALLER` |
| `vm.kernel` | `/home/.../fuzzing/linux/arch/x86/boot/bzImage` | `$LINUX/arch/x86/boot/bzImage` |

Fields that matter for TC fuzzing:

| Field | Value | Reason |
|---|---|---|
| `http` | `127.0.0.1:56741` | dashboard only on localhost |
| `sandbox` | `none` | each proc still gets its own network namespace, so TC trees of different procs don't interfere |
| `procs` | 3 | executor processes per VM |
| `enable_syscalls` | 34 calls | must stay at most 64, or the TC generation hook (auto mode) turns itself off |
| `vm.count`, `vm.cpu`, `vm.mem` | 3, 2, 2048 | see [Memory](#memory) |
| `vm.cmdline` | see below | turn warnings, oopses and lockups into crashes |

The enabled calls are:

- `socket$nl_route`, `syz_tc_nl` (tree calls with acks), `sendmsg$nl_route_sched`
  (dumps, older corpus programs);
- `sendmsg$nl_route_tc_link` (link events);
- packet/UDP/TCP/ICMP sockets, `sendto`/`sendmmsg`, `bind`, `listen`,
  `syz_emit_ethernet` (timeline traffic);
- `setsockopt$sock_int`/`inet_int`/`inet6_int` (`SO_PRIORITY`, `SO_MARK`, `IP_TOS`,
  `IPV6_TCLASS` steering) and `setsockopt$sock_txtime_tc`;
- `ioctl$sock_SIOCGIFINDEX` and `ioctl$sock_SIOCGIFINDEX_tc` (ifindex of `tc_veth0`);
- `close`;
- three resource constructors required by transitive enablement:
  `bpf$BPF_PROG_GET_FD_BY_ID`, `bpf$BPF_PROG_GET_NEXT_ID`, `syz_extract_tcp_res`.

`sendmsg$nl_route_sched_retired` stays disabled: it only covers the qdiscs and filters
removed in v6.3. The comments in `custom.config` explain each entry.

Kernel command line (`vm.cmdline`):

```
net.ifnames=0 biosdevname=0 oops=panic panic_on_warn=1 panic=86400 nmi_watchdog=panic earlyprintk=serial vsyscall=native
```

`oops=panic`, `panic_on_warn=1` and `nmi_watchdog=panic` make oopses, `WARN`s and hard
lockups crash the VM so the manager records them. `panic=86400` keeps the VM from
rebooting by itself before the console log is collected.

## 6. Run

Run exactly one manager at a time, inside a transient systemd unit with a memory cap and
a time limit:

```sh
cd $SYZKALLER
systemd-run --user --unit=syz-tc2d --collect --same-dir \
    -p MemoryMax=16G -p MemorySwapMax=0 -p RuntimeMaxSec=1h \
    ./bin/syz-manager -config custom.config
journalctl --user -u syz-tc2d -f     # manager log
systemctl --user stop syz-tc2d       # stop early
```

If the cap is reached, the OOM killer hits the manager and its VMs, not your desktop
session. `RuntimeMaxSec` stops the run after the given time. Drop it for open-ended
runs. The corpus stays in `$WORKDIR/corpus.db`, so a later run continues from it.

### Memory

| Consumer | Memory |
|---|---|
| each VM | `vm.mem` (2 GB in `custom.config`) plus QEMU overhead |
| `syz-manager` | about 1-8 GB, growing with corpus and coverage |

Three VMs at 2 GB plus the manager fit comfortably in a 16 GB cap. Don't run
several managers (e.g. for comparisons) at the same time on a machine without lots of
spare memory. On a 30 GB host, two managers plus 8 VMs triggered the global OOM killer.

### Seeds (optional)

To start from the tdc seed corpus, build `seeds.db` with
[`syz-tcseed`](tools.md#syz-tcseed) and merge it before starting the manager:

```sh
./bin/syz-db merge $WORKDIR/corpus.db seeds.db    # or copy seeds.db to $WORKDIR/corpus.db
```

## 7. Dashboard

Open `http://127.0.0.1:56741` (the `http` field). Useful pages:

| Page | Content |
|---|---|
| `/` | stats, crashes, per-syscall coverage |
| `/corpus` | corpus programs |
| `/cover` | coverage report by file and function |
| `/rawcover` | covered PCs, one per line (for scripts such as `addr2line -e $LINUX/vmlinux`) |

The `/cover` numbers are accurate for kernels built with GCC 16 thanks to the
`pkg/cover` fix in this fork. Upstream syzkaller stopped scanning `vmlinux` for cover
points at the first `call 0` instruction and dropped most of them.
[results.md](results.md#coverage-report-fix) has the details. To watch net/sched only,
filter `/cover` by `net/sched`, or count raw PCs:

```sh
curl -s http://127.0.0.1:56741/rawcover | addr2line -e $LINUX/vmlinux \
    | grep -o 'net/sched/[a-z0-9_]*\.c' | sort | uniq -c | sort -rn
```

To check that the TC mutators really work on the corpus, use
[`syz-tccorpus`](tools.md#syz-tccorpus) on a copy of `corpus.db`.
