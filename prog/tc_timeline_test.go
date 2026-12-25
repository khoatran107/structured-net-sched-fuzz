// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package prog

import (
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// tlTestCalls returns the syscalls enabled in custom.config (enable_syscalls).
func tlTestCalls(t *testing.T) []string {
	data, err := os.ReadFile(filepath.Join("..", "custom.config"))
	if err != nil {
		t.Skipf("no custom.config: %v", err)
	}
	text := string(data)
	start := strings.Index(text, `"enable_syscalls"`)
	if start < 0 {
		t.Fatalf("no enable_syscalls in custom.config")
	}
	text = text[start:]
	text = text[strings.Index(text, "[")+1 : strings.Index(text, "]")]
	var calls []string
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, `"`) {
			calls = append(calls, strings.Trim(line, `",`))
		}
	}
	return calls
}

func tlTestChoiceTable(t *testing.T, target *Target) *ChoiceTable {
	enabled := make(map[*Syscall]bool)
	for _, name := range tlTestCalls(t) {
		meta := target.SyscallMap[name]
		if meta == nil {
			t.Fatalf("syscall %v does not exist", name)
		}
		enabled[meta] = true
	}
	return target.BuildChoiceTable(nil, enabled)
}

// TestTCTimelineConfig checks that custom.config enables every call emitted by timeline
// ops, that all enabled calls survive transitive enablement and that the TC generation
// hook auto-enables for the config.
func TestTCTimelineConfig(t *testing.T) {
	target, _, _ := initTCTest(t)
	enabled := make(map[*Syscall]bool)
	for _, name := range tlTestCalls(t) {
		meta := target.SyscallMap[name]
		if meta == nil {
			t.Fatalf("syscall %v does not exist", name)
		}
		enabled[meta] = true
	}
	_, disabled := target.TransitivelyEnabledCalls(enabled)
	for c, reason := range disabled {
		t.Errorf("%v is transitively disabled: %v", c.Name, reason)
	}
	for _, name := range tlEmittedCalls {
		if !enabled[target.SyscallMap[name]] {
			t.Errorf("timeline op call %v is not enabled in custom.config", name)
		}
	}
	ct := target.BuildChoiceTable(nil, enabled)
	if pct := target.tcTreeGenPercent(ct); pct != 100 {
		t.Errorf("TC generation is not auto-enabled for custom.config (%v calls): %v", len(enabled), pct)
	}
}

// tlEmittedCalls are all calls timeline ops may emit.
var tlEmittedCalls = []string{
	"socket$nl_route", "syz_tc_nl", "sendmsg$nl_route_sched", "sendmsg$nl_route_tc_link",
	"socket$packet", "sendto$packet_tc",
	"socket$inet_udp", "sendto$inet", "sendmmsg$inet",
	"socket$inet6_udp", "sendto$inet6", "sendmmsg$inet6",
	"socket$inet_tcp", "socket$inet6_tcp", "bind$inet", "bind$inet6", "listen",
	"socket$inet_icmp", "socket$inet6_icmp", "sendto$inet_icmp_tc", "sendto$inet6_icmp_tc",
	"setsockopt$sock_int", "setsockopt$inet_int", "setsockopt$inet6_int",
	"ioctl$sock_SIOCGIFINDEX_tc", "setsockopt$sock_txtime_tc",
}

func tlTestProg(t *testing.T, target *Target, r *randGen) *Prog {
	p, err := target.LowerTCTree(rand.NewSource(r.Int63()), r.generateTCTree(0))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// tlPrefix returns serialization of the first n calls of p (one call per line).
func tlPrefix(p *Prog, n int) string {
	return strings.Join(strings.Split(string(p.Serialize()), "\n")[:n], "\n")
}

// TestTCTimelineOps checks that every op generator produces valid programs that
// target existing tree objects.
func TestTCTimelineOps(t *testing.T) {
	target, rs, _ := initTCTest(t)
	r := newRand(target, rs)
	for _, ct := range []*ChoiceTable{nil, tlTestChoiceTable(t, target)} {
		for _, op := range tlOps {
			ok := 0
			for i := 0; i < 150; i++ {
				p := tlTestProg(t, target, r)
				l := LiftTCTree(p)
				treeBefore := l.Tree.String()
				s := analyze(ct, nil, p, nil)
				g := r.newTLGen(s, l, 16)
				calls := g.gen(op)
				if calls == nil {
					continue
				}
				ok++
				if len(calls) > 16 {
					t.Fatalf("op %v: %v calls", op.name, len(calls))
				}
				for _, c := range calls {
					found := false
					for _, name := range tlEmittedCalls {
						found = found || c.Meta.Name == name
					}
					if !found {
						t.Fatalf("op %v: emitted unexpected call %v", op.name, c.Meta.Name)
					}
				}
				if ct != nil {
					for _, c := range calls {
						if !ct.Generatable(c.Meta.ID) {
							t.Fatalf("op %v: emitted disabled call %v", op.name, c.Meta.Name)
						}
					}
				}
				start := len(p.Calls)
				p.Calls = append(p.Calls, calls...)
				checkTCProg(t, target, p)
				tlCheckHandles(t, op, g, p.Calls[start:])
				l1 := LiftTCTree(p)
				if l1.Tree.String() != treeBefore {
					t.Fatalf("op %v changed the tree:\n%v\nvs\n%v\n%s", op.name, treeBefore, l1.Tree, p.Serialize())
				}
				if len(l1.TreeCalls) != 0 && l1.TreeCalls[len(l1.TreeCalls)-1] >= start {
					t.Fatalf("op %v: timeline call lifted as tree call", op.name)
				}
			}
			if ok == 0 {
				t.Errorf("op %v never succeeded (ct=%v)", op.name, ct != nil)
			}
		}
	}
}

func tlCheckHandles(t *testing.T, op *tlOp, g *tlGen, calls []*Call) {
	t.Helper()
	known := map[uint32]bool{0: true, tcHRoot: true, tcHIngress: true}
	for _, h := range g.h {
		known[h] = true
	}
	for _, c := range calls {
		m := g.d.parseTCMsg(c)
		if m == nil || m.handle == nil {
			continue
		}
		if m.fd == nil || m.fd.Res == nil {
			t.Fatalf("op %v: sched call does not use a socket", op.name)
		}
		if g.t.Dev == TCDevVeth && (m.ifindex.Res == nil || m.ifindex.Res != g.dev) ||
			g.t.Dev != TCDevVeth && (m.ifindex.Res != nil || m.ifindex.Val != g.t.Ifindex) {
			t.Fatalf("op %v: wrong ifindex %v (dev %v)", op.name, m.ifindex.Val, g.t.Dev)
		}
		handle, parent := tcHandleVal(m.handle), tcHandleVal(m.parent)
		if !known[parent] {
			t.Fatalf("op %v: %v: unknown parent %v", op.name, m.op, FormatTCHandle(parent))
		}
		switch m.op {
		case "newqdisc", "delqdisc", "getqdisc", "newtclass", "deltclass", "gettclass":
			if !known[handle] && op.name != "qdisc_graft" {
				t.Fatalf("op %v: %v: unknown handle %v", op.name, m.op, FormatTCHandle(handle))
			}
		}
	}
}

func TestTCTimelineGenerate(t *testing.T) {
	target, rs, _ := initTCTest(t)
	ct := tlTestChoiceTable(t, target)
	traffic := 0
	const n = 200
	for i := 0; i < n; i++ {
		p := target.Generate(rs, RecommendedCalls, ct)
		if len(p.Calls) > RecommendedCalls {
			t.Fatalf("too many calls: %v", len(p.Calls))
		}
		checkTCProg(t, target, p)
		l := LiftTCTree(p)
		if l.Tree.Empty() || len(l.TreeCalls) == 0 {
			t.Fatalf("expected a TC tree program:\n%s", p.Serialize())
		}
		last := l.TreeCalls[len(l.TreeCalls)-1]
		if last == len(p.Calls)-1 {
			t.Fatalf("no timeline ops after the tree:\n%s", p.Serialize())
		}
		for _, c := range p.Calls[last+1:] {
			if tlIsSend(c) {
				traffic++
				break
			}
		}
	}
	if traffic < n*3/4 {
		t.Fatalf("only %v/%v generated programs have traffic", traffic, n)
	}
}

func TestTCTimelineMutate(t *testing.T) {
	target, rs, _ := initTCTest(t)
	r := newRand(target, rs)
	ct := tlTestChoiceTable(t, target)
	var p *Prog
	ok := 0
	const iters = 2000
	for i := 0; i < iters; i++ {
		if i%10 == 0 {
			p = tlTestProg(t, target, r)
		}
		ncalls := max(MaxCalls, len(p.Calls))
		l := LiftTCTree(p)
		start := l.TreeCalls[len(l.TreeCalls)-1] + 1
		prefix := tlPrefix(p, start)
		ctx := &mutator{p: p, r: r, ncalls: ncalls, ct: ct, opts: DefaultMutateOpts}
		if ctx.mutateTCTimeline() {
			ok++
		}
		if err := p.validate(); err != nil {
			t.Fatalf("invalid program: %v\n%s", err, p.Serialize())
		}
		if len(p.Calls) > ncalls || len(p.Calls) < start {
			t.Fatalf("bad number of calls %v (ncalls %v, tree %v)", len(p.Calls), ncalls, start)
		}
		if tlPrefix(p, start) != prefix {
			t.Fatalf("timeline mutation changed the tree region")
		}
		if i%10 == 9 {
			checkTCProg(t, target, p)
		}
	}
	if ok < iters*3/4 {
		t.Fatalf("mutateTCTimeline succeeded only %v/%v times", ok, iters)
	}
	// Programs without a TC tree are left alone.
	p = &Prog{Target: target}
	ctx := &mutator{p: p, r: r, ncalls: MaxCalls, ct: ct, opts: DefaultMutateOpts}
	if ctx.mutateTCTimeline() || len(p.Calls) != 0 {
		t.Fatalf("mutateTCTimeline mutated a program without a tree")
	}
}

func TestTCTimelineMutateLimit(t *testing.T) {
	target, rs, _ := initTCTest(t)
	r := newRand(target, rs)
	ct := target.DefaultChoiceTable()
	for i := 0; i < 200; i++ {
		p := tlTestProg(t, target, r)
		ncalls := len(p.Calls) + r.Intn(3)
		for j := 0; j < 10; j++ {
			ctx := &mutator{p: p, r: r, ncalls: ncalls, ct: ct, opts: DefaultMutateOpts}
			ctx.mutateTCTimeline()
			if len(p.Calls) > ncalls {
				t.Fatalf("%v calls, limit %v", len(p.Calls), ncalls)
			}
		}
		checkTCProg(t, target, p)
	}
}

func TestTCTimelineDispatch(t *testing.T) {
	target, rs, iters := initTCTest(t)
	r := newRand(target, rs)
	ct := tlTestChoiceTable(t, target)
	for i := 0; i < iters; i++ {
		p := target.Generate(rand.NewSource(r.Int63()), RecommendedCalls, ct)
		for j := 0; j < 3; j++ {
			p.Mutate(rand.NewSource(r.Int63()), RecommendedCalls, ct, nil, nil)
			checkTCProg(t, target, p)
			if len(p.Calls) > RecommendedCalls {
				t.Fatalf("too many calls: %v", len(p.Calls))
			}
		}
	}
	// Only the timeline dimension.
	opts := DefaultMutateOpts
	opts.TCTreeMutatePercent, opts.TCTimelineMutatePercent = 0, 100
	for i := 0; i < iters; i++ {
		p := tlTestProg(t, target, r)
		p.MutateWithOpts(rand.NewSource(r.Int63()), MaxCalls, ct, nil, nil, opts)
		checkTCProg(t, target, p)
	}
}
