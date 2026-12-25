# syz-tcseed

Builds a seed corpus of TC tree programs (see `prog/tc_tree.go`) from the kernel's tc
selftests (`tools/testing/selftests/tc-testing/tc-tests/*/*.json`, "tdc").

Instead of reimplementing tc's command line parser, the real `tc` runs every test's
`setup` + `cmdUnderTest` commands in a VM and the rtnetlink requests it sends are
captured together with the kernel's acks. Only accepted (acked with 0) RTM_NEWQDISC,
RTM_NEWTCLASS, RTM_NEWTFILTER and RTM_NEWACTION requests are used.

Pipeline:

1. `capture/gen_capture.py TC_TESTS_DIR > capture.sh` turns the tdc JSON files into a
   shell script. Every test runs in a fresh network namespace with lo,
   tc_veth0/tc_veth1 (8 TX/RX queues, like the executor), dummy1 and ifbtdc0.
   `$DEV1`/`$ETH` are tc_veth0, `$DEV0`/`$DEV2` tc_veth1, `$DUMMY` dummy1, `$IFB` ifbtdc0.
   Commands that need python (tdc batch scripts), netdevsim or sleeps are skipped.
2. `capture/nlshim.c` is an `LD_PRELOAD` library that logs every TC request sent on a
   netlink socket (`S <pid> <hex>`) and every NLMSG_ERROR ack (`A <pid> <seq> <errno>`).
   It uses raw syscalls only and is compiled in the VM image (gcc is available there).
3. `syz-tcseed build` parses the log, decodes the requests into typed args
   (`Target.DecodeTCMsg`, `prog/tc_decode.go`), assembles one TC tree per device
   from handles and parents (`TCAssembler`, `prog/tc_seed.go`: qdiscs, classes, filters
   with their actions and target classes; changes/replaces update existing nodes;
   standalone actions become a matchall filter on the ingress hook), normalizes them
   with `Fix` and lowers them with `LowerTCTree`. Trees of tc_veth0 stay on tc_veth0,
   trees of other devices go to lo. It also emits "combined" seeds: a classful qdisc
   tree of one test plus the filters (and ingress qdisc) of another test.

Usage (the VM is the usual trixie image; ssh port 10071 is just an example):

```
D=/home/khoa/fuzzing/tcseed
python3 tools/syz-tcseed/capture/gen_capture.py \
    $LINUX/tools/testing/selftests/tc-testing/tc-tests > $D/capture.sh
# boot a VM: qemu-system-x86_64 -m 2048 -smp 2 -enable-kvm -cpu host -snapshot \
#   -drive file=trixie.img,index=0,media=disk -kernel bzImage \
#   -append "root=/dev/sda console=ttyS0 net.ifnames=0" -display none \
#   -net nic,model=e1000 -net user,hostfwd=tcp:127.0.0.1:10071-:22
S="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -i trixie.id_rsa"
scp $S -P 10071 tools/syz-tcseed/capture/nlshim.c $D/capture.sh root@127.0.0.1:/root/
ssh $S -p 10071 root@127.0.0.1 \
    'gcc -O2 -shared -fPIC -o nlshim.so nlshim.c && sh capture.sh /root/nlshim.so /root/capture.log'
scp $S -P 10071 root@127.0.0.1:/root/capture.log $D/
go build -o syz-tcseed ./tools/syz-tcseed
./syz-tcseed build -log $D/capture.log -out $D [-combos 200] [-seed 1] [-v]
```

If a test hangs the kernel (tdc's taprio test 831f, "too short cycle-time", is accepted
by the kernel and soft-locks it a few seconds later), resume after it with
`gen_capture.py --start N --skip ID ...` in a fresh VM and concatenate the logs.
`build -skip 831f` (the default) leaves such tests out of the seeds.

Outputs in `-out`:

- `seeds.db`: corpus database (pkg/db, as made by `syz-db pack`), to be merged into
  the manager's corpus (e.g. `syz-db merge`) or put into the workdir as `corpus.db`.
- `progs/*.syz`: the programs, named `<category>_<file>-<test id>-<n>.syz` and `comboNNN.syz`.
- `report.txt`: per-category and per-kind numbers (tests, captured/accepted/decoded
  messages, trees, programs) and the main reasons for lost messages.
- `accept/msgs.bin`, `accept/meta.json`: the raw messages of all programs in the format
  of `tools/syz-tcaccept`, to check kernel acceptance of the re-lowered seeds:

```
gcc -O2 -static -o tcreplay tools/syz-tcaccept/replay/tcreplay.c
scp $S -P 10071 tcreplay $D/accept/msgs.bin root@127.0.0.1:/root/
ssh $S -p 10071 root@127.0.0.1 ./tcreplay msgs.bin > $D/accept/results.txt
go run ./tools/syz-tcaccept report -dir $D/accept -results $D/accept/results.txt
```

The capture log (about 1-2 MB) is kept out of the repository; regenerate it with the
steps above.
