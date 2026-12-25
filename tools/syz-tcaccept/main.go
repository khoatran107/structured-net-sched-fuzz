// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

// syz-tcaccept measures how often generated TC trees are accepted by the kernel.
//
// Usage:
//
//	tools/syz-tcaccept/run.sh DIR [N] [SEED]   (does all of the below against a VM)
//
//	syz-tcaccept gen -n 500 -seed 1 -out DIR
//	    generates N TC tree programs (DIR/progs.syz for syz-execprog, DIR/NNNN.syz),
//	    the raw rtnetlink messages they send (DIR/msgs.bin, input of tcreplay)
//	    and metadata (DIR/meta.json).
//	tcreplay DIR/msgs.bin > results.txt   (in the VM, see replay/tcreplay.c)
//	syz-tcaccept report -dir DIR -results results.txt [-v]
//	    prints acceptance tables (per qdisc/class/filter/action kind) with the most
//	    frequent errno/extack messages; -dump role:kind prints a tree with a failure.
//
// Programs of trees on tc_veth0 (the executor's 8-queue veth) are replayed with the
// ifindex of tc_veth0, which tcreplay creates in every namespace like the executor.
//
// Rows: "qdisc:K"/"class:K"/"filter:K" are all messages creating such elements,
// "root-qdisc:K" only top-level qdiscs, "action:K" filters with exactly one action
// of kind K, "filter-noact:K" filters without actions. "ok%" excludes cascaded
// failures (the parent was rejected before).
//
// sendmsg on a netlink socket returns success even if the request is rejected
// (the error is delivered as an ack message), so syz-execprog call results are
// useless here; tcreplay sends exactly the bytes the executor would send (decoded
// from the exec encoding) and reads acks with extended ack messages.
package main

import (
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/google/syzkaller/prog"
	_ "github.com/google/syzkaller/sys"
)

type Meta struct {
	Progs []ProgMeta
}

type ProgMeta struct {
	Tree string
	Msgs []MsgMeta
}

type MsgMeta struct {
	Call    int
	Role    string // qdisc, class, filter
	Kind    string
	Root    bool     // qdisc at the egress root / ingress slot
	Actions []string `json:",omitempty"`
	// Dep is the index of the message creating the node this message depends on (-1 if none).
	Dep int
}

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	switch os.Args[1] {
	case "gen":
		gen(os.Args[2:])
	case "report":
		report(os.Args[2:])
	default:
		usage()
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, "usage: syz-tcaccept gen|report [flags]\n")
	os.Exit(1)
}

func gen(args []string) {
	fs := flag.NewFlagSet("gen", flag.ExitOnError)
	n := fs.Int("n", 500, "number of programs")
	seed := fs.Int64("seed", 1, "random seed")
	out := fs.String("out", "tcaccept", "output dir")
	budget := fs.Int("budget", 0, "tree node budget (0 - random)")
	ifindex := fs.Uint64("ifindex", 1, "device ifindex (lo trees)")
	dev := fs.String("dev", "", "device: lo, veth (tc_veth0) or empty for the generator's choice")
	fs.Parse(args)
	target, err := prog.GetTarget("linux", "amd64")
	check(err)
	check(os.MkdirAll(*out, 0755))
	rs := rand.NewSource(*seed)
	var meta Meta
	var bin []byte
	bin = binary.LittleEndian.AppendUint32(bin, uint32(*n))
	var all strings.Builder
	for i := 0; i < *n; i++ {
		t := target.GenerateTCTree(rs, *budget)
		for *dev == "lo" && t.Dev != prog.TCDevIfindex || *dev == "veth" && t.Dev != prog.TCDevVeth {
			t = target.GenerateTCTree(rs, *budget)
		}
		if t.Dev == prog.TCDevIfindex {
			t.Ifindex = *ifindex
		}
		p, origins, err := target.LowerTCTreeInfo(rs, t)
		check(err)
		pm := ProgMeta{Tree: t.String()}
		msgs := extractMessages(target, p)
		index := make(map[any]int)
		for ci, o := range origins {
			if o.Node == nil && o.Filter == nil {
				continue
			}
			mm := MsgMeta{Call: ci, Dep: -1}
			var dep *prog.TCNode
			switch {
			case o.Node != nil:
				mm.Role = o.Node.Role.String()
				mm.Kind = o.Node.Kind
				mm.Root = o.Node.Parent == nil
				index[o.Node] = len(pm.Msgs)
				dep = o.Node.Parent
			default:
				mm.Role = "filter"
				mm.Kind = o.Filter.Kind
				for _, a := range o.Filter.Actions {
					mm.Actions = append(mm.Actions, a.Kind)
				}
				dep = o.Filter.Owner
			}
			for dep != nil && dep.Implicit {
				dep = dep.Parent
			}
			if dep != nil {
				mm.Dep = index[dep]
			}
			pm.Msgs = append(pm.Msgs, mm)
		}
		if len(msgs) != len(pm.Msgs) {
			check(fmt.Errorf("prog %v: %v messages, %v origins", i, len(msgs), len(pm.Msgs)))
		}
		// The high bit tells tcreplay to put the ifindex of tc_veth0 into tcm_ifindex
		// (the program resolves it at runtime).
		hdr := uint32(len(msgs))
		if t.Dev == prog.TCDevVeth {
			hdr |= 1 << 31
		}
		bin = binary.LittleEndian.AppendUint32(bin, hdr)
		for _, m := range msgs {
			bin = binary.LittleEndian.AppendUint32(bin, uint32(len(m)))
			bin = append(bin, m...)
		}
		meta.Progs = append(meta.Progs, pm)
		data := p.Serialize()
		check(os.WriteFile(filepath.Join(*out, fmt.Sprintf("%04d.syz", i)), data, 0644))
		all.Write(data)
		all.WriteString("\n\n")
	}
	check(os.WriteFile(filepath.Join(*out, "progs.syz"), []byte(all.String()), 0644))
	check(os.WriteFile(filepath.Join(*out, "msgs.bin"), bin, 0644))
	js, err := json.MarshalIndent(meta, "", "\t")
	check(err)
	check(os.WriteFile(filepath.Join(*out, "meta.json"), js, 0644))
}

// extractMessages simulates the executor's copyin of every sendmsg/syz_tc_nl call and
// returns the netlink message bytes (the single iovec) of each of them.
func extractMessages(target *prog.Target, p *prog.Prog) [][]byte {
	data, err := p.SerializeForExec()
	check(err)
	ep, err := target.DeserializeExec(data, nil)
	check(err)
	mem := make(map[uint64]byte)
	var res [][]byte
	for _, c := range ep.Calls {
		for _, ci := range c.Copyin {
			copyin(mem, ci.Addr, ci.Arg)
		}
		// Tree messages are sent with syz_tc_nl (same arguments as sendmsg).
		if !strings.HasPrefix(c.Meta.Name, "sendmsg") && c.Meta.Name != "syz_tc_nl" {
			continue
		}
		msghdr := c.Args[1].(prog.ExecArgConst).Value
		iov := read64(mem, msghdr+16)
		base, size := read64(mem, iov), read64(mem, iov+8)
		buf := make([]byte, size)
		for i := range buf {
			buf[i] = mem[base+uint64(i)]
		}
		res = append(res, buf)
	}
	return res
}

func read64(mem map[uint64]byte, addr uint64) uint64 {
	var v uint64
	for i := 0; i < 8; i++ {
		v |= uint64(mem[addr+uint64(i)]) << (8 * i)
	}
	return v
}

func copyin(mem map[uint64]byte, addr uint64, arg prog.ExecArg) {
	switch a := arg.(type) {
	case prog.ExecArgConst:
		val := a.Value
		switch a.Format {
		case prog.FormatNative, prog.FormatBigEndian:
		default:
			var s string
			switch a.Format {
			case prog.FormatStrDec:
				s = fmt.Sprintf("%020d", val)
			case prog.FormatStrHex:
				s = fmt.Sprintf("0x%016x", val)
			case prog.FormatStrOct:
				s = fmt.Sprintf("%023o", val)
			}
			for i := 0; i < int(a.Size) && i < len(s); i++ {
				mem[addr+uint64(i)] = s[i]
			}
			return
		}
		size := a.Size
		if a.Format == prog.FormatBigEndian {
			val = swap(val, size)
		}
		if a.BitfieldLength != 0 {
			old := uint64(0)
			for i := uint64(0); i < size; i++ {
				old |= uint64(mem[addr+i]) << (8 * i)
			}
			if a.Format == prog.FormatBigEndian {
				old = swap(old, size)
				val = swap(val, size)
			}
			mask := (uint64(1)<<a.BitfieldLength - 1) << a.BitfieldOffset
			val = old&^mask | (val<<a.BitfieldOffset)&mask
			if a.Format == prog.FormatBigEndian {
				val = swap(val, size)
			}
		}
		for i := uint64(0); i < size; i++ {
			mem[addr+i] = byte(val >> (8 * i))
		}
	case prog.ExecArgResult:
		// Resource values are not known statically; use the default.
		for i := uint64(0); i < a.Size; i++ {
			mem[addr+i] = byte(a.Default >> (8 * i))
		}
	case prog.ExecArgData:
		for i, b := range a.Data {
			mem[addr+uint64(i)] = b
		}
	default:
		check(fmt.Errorf("unsupported copyin %#v", arg))
	}
}

func swap(v, size uint64) uint64 {
	var r uint64
	for i := uint64(0); i < size; i++ {
		r = r<<8 | (v>>(8*i))&0xff
	}
	return r
}

type result struct {
	errno  int
	extack string
}

type stat struct {
	total, ok, own, cascade int
	errs                    map[string]int
}

func (s *stat) add(r result, cascade bool) {
	s.total++
	switch {
	case r.errno == 0:
		s.ok++
	case cascade:
		s.cascade++
	default:
		s.own++
		if s.errs == nil {
			s.errs = make(map[string]int)
		}
		s.errs[fmt.Sprintf("%v %q", errnoName(r.errno), r.extack)]++
	}
}

func report(args []string) {
	fs := flag.NewFlagSet("report", flag.ExitOnError)
	dir := fs.String("dir", "tcaccept", "dir with meta.json")
	resFile := fs.String("results", "", "tcreplay output")
	verbose := fs.Bool("v", false, "print all errors per kind")
	dumpKind := fs.String("dump", "", "print trees with own failures of this kind (role:kind)")
	fs.Parse(args)
	var meta Meta
	data, err := os.ReadFile(filepath.Join(*dir, "meta.json"))
	check(err)
	check(json.Unmarshal(data, &meta))
	data, err = os.ReadFile(*resFile)
	check(err)
	results := make(map[[2]int]result)
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.HasPrefix(line, "R ") {
			continue
		}
		parts := strings.SplitN(line, " ", 5)
		if len(parts) < 4 {
			continue
		}
		p, _ := strconv.Atoi(parts[1])
		m, _ := strconv.Atoi(parts[2])
		e, _ := strconv.Atoi(parts[3])
		ext := ""
		if len(parts) == 5 {
			ext = strings.TrimSpace(parts[4])
		}
		results[[2]int{p, m}] = result{e, ext}
	}
	stats := make(map[string]*stat)
	get := func(key string) *stat {
		if stats[key] == nil {
			stats[key] = &stat{}
		}
		return stats[key]
	}
	var total, ok, own, missing int
	var trees, rootOK, fullOK int
	for pi, pm := range meta.Progs {
		failed := make([]bool, len(pm.Msgs))
		trees++
		allOK, rootFailed := true, false
		dumped := false
		for mi, mm := range pm.Msgs {
			r, found := results[[2]int{pi, mi}]
			if !found {
				missing++
				r = result{errno: -1}
			}
			cascade := mm.Dep >= 0 && failed[mm.Dep]
			failed[mi] = r.errno != 0
			total++
			if r.errno == 0 {
				ok++
			} else {
				allOK = false
				if !cascade {
					own++
				}
			}
			if mm.Root && mm.Role == "qdisc" && r.errno != 0 {
				rootFailed = true
			}
			key := mm.Role + ":" + mm.Kind
			get(key).add(r, cascade)
			if mm.Role == "qdisc" && mm.Root {
				get("root-qdisc:"+mm.Kind).add(r, cascade)
			}
			if mm.Role == "filter" && len(mm.Actions) == 1 {
				get("action:"+mm.Actions[0]).add(r, cascade)
			}
			if mm.Role == "filter" && len(mm.Actions) == 0 {
				get("filter-noact:"+mm.Kind).add(r, cascade)
			}
			if *dumpKind == key && r.errno != 0 && !cascade && !dumped {
				dumped = true
				fmt.Printf("=== prog %v msg %v: %v %q\n%v\n", pi, mi, errnoName(r.errno), r.extack, pm.Tree)
			}
		}
		if !rootFailed {
			rootOK++
		}
		if allOK {
			fullOK++
		}
	}
	fmt.Printf("trees: %v, top qdiscs accepted: %.1f%%, fully accepted: %.1f%%\n",
		trees, pct(rootOK, trees), pct(fullOK, trees))
	fmt.Printf("tree calls: %v, accepted: %v (%.1f%%), own failures: %v (%.1f%%), cascaded: %v, missing results: %v\n",
		total, ok, pct(ok, total), own, pct(own, total), total-ok-own, missing)
	var keys []string
	for k := range stats {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	fmt.Printf("\n%-28s %6s %6s %7s %6s %6s  %s\n", "kind", "total", "ok", "ok%", "own", "casc", "top own errors")
	for _, k := range keys {
		s := stats[k]
		type kv struct {
			k string
			v int
		}
		var errs []kv
		for e, v := range s.errs {
			errs = append(errs, kv{e, v})
		}
		sort.Slice(errs, func(i, j int) bool {
			if errs[i].v != errs[j].v {
				return errs[i].v > errs[j].v
			}
			return errs[i].k < errs[j].k
		})
		limit := 2
		if *verbose {
			limit = len(errs)
		}
		var top []string
		for i := 0; i < len(errs) && i < limit; i++ {
			top = append(top, fmt.Sprintf("%v x%v", errs[i].k, errs[i].v))
		}
		// ok% excludes cascaded failures (the node was never tried with an existing parent).
		fmt.Printf("%-28s %6d %6d %6.1f%% %6d %6d  %s\n", k, s.total, s.ok,
			pct(s.ok, s.total-s.cascade), s.own, s.cascade, strings.Join(top, "; "))
	}
}

func pct(a, b int) float64 {
	if b == 0 {
		return 0
	}
	return 100 * float64(a) / float64(b)
}

var errnoNames = map[int]string{
	1: "EPERM", 2: "ENOENT", 7: "E2BIG", 9: "EBADF", 11: "EAGAIN", 12: "ENOMEM", 13: "EACCES",
	16: "EBUSY", 17: "EEXIST", 19: "ENODEV", 22: "EINVAL", 28: "ENOSPC", 34: "ERANGE",
	75: "EOVERFLOW", 95: "EOPNOTSUPP", 90: "EMSGSIZE", 105: "ENOBUFS", 524: "ENOTSUPP", -1: "NORESULT",
}

func errnoName(e int) string {
	if s, ok := errnoNames[e]; ok {
		return s
	}
	return fmt.Sprintf("errno%d", e)
}

func check(err error) {
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(1)
	}
}
