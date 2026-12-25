// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package prog

import (
	"fmt"
	"math/rand"
	"sync"
	"testing"
)

// TestTCLiftReadOnly checks that LiftTCTree does not modify the source program,
// in particular the resource bookkeeping of resources linked inside of kind options
// (corpus programs are lifted concurrently by several fuzzer goroutines; run with -race).
func TestTCLiftReadOnly(t *testing.T) {
	target, rs, _ := initTCTest(t)
	d := target.tcDesc()
	var p *Prog
	var linked []*ResultArg
	for i := 0; i < 1000 && len(linked) == 0; i++ {
		tree := target.GenerateTCTree(rs, 0)
		var err error
		p, err = target.LowerTCTree(rs, tree)
		if err != nil {
			t.Fatal(err)
		}
		sock := p.Calls[0].Ret
		for _, c := range p.Calls {
			m := d.parseTCMsg(c)
			if m == nil {
				continue
			}
			ForeachSubArg(m.attrs, func(arg Arg, _ *ArgCtx) {
				res, ok := arg.(*ResultArg)
				if !ok || res.Res != nil || res.Dir() == DirOut {
					return
				}
				// Link the resource like a stock mutation would (types don't matter here).
				res.Res = sock
				if sock.uses == nil {
					sock.uses = make(map[*ResultArg]bool)
				}
				sock.uses[res] = true
				linked = append(linked, res)
			})
		}
	}
	if len(linked) == 0 {
		t.Skip("no resources inside of tree options")
	}
	before := string(p.Serialize())
	uses := len(p.Calls[0].Ret.uses)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				l := LiftTCTree(p)
				if l.Tree.Empty() {
					t.Errorf("lifted empty tree")
				}
				if err := l.Tree.Validate(); err != nil {
					t.Errorf("lifted invalid tree: %v", err)
				}
			}
		}()
	}
	wg.Wait()
	if after := string(p.Serialize()); after != before {
		t.Fatalf("source program changed:\n%v\nvs\n%v", before, after)
	}
	if got := len(p.Calls[0].Ret.uses); got != uses {
		t.Fatalf("source resource uses changed: %v -> %v", uses, got)
	}
	for _, res := range linked {
		if res.Res == nil || !p.Calls[0].Ret.uses[res] {
			t.Fatalf("source resource link was dropped")
		}
	}
}

// TestTCRebuildRemapSockopts checks that SO_PRIORITY values equal to class handles and
// SO_MARK values equal to filter handles in timeline calls (both before and after the
// tree calls) follow the class/filter when the tree is rebuilt with new handles.
func TestTCRebuildRemapSockopts(t *testing.T) {
	target, rs, iters := initTCTest(t)
	r := newRand(target, rs)
	prio, mark := tcConst(target, "SO_PRIORITY", 12), tcConst(target, "SO_MARK", 36)
	const unrelated = 0x7
	tested, classChanged, markChanged := 0, 0, 0
	for i := 0; i < 50*iters && tested < iters; i++ {
		tree := r.generateTCTree(0)
		if tree.Root == nil {
			continue
		}
		p, err := target.LowerTCTree(rand.NewSource(r.Int63()), tree)
		if err != nil {
			t.Fatal(err)
		}
		l := LiftTCTree(p)
		var classH, filterH uint32
		for h, n := range l.OldHandles {
			if n.Role == TCClass && n.OwnerQdisc() != l.Tree.Ingress && h > classH {
				classH = h
			}
		}
		for h := range l.OldFilterHandles {
			filterH = max(filterH, h)
		}
		if classH == 0 || filterH == 0 || classH == filterH || classH == unrelated || filterH == unrelated {
			continue
		}
		text := fmt.Sprintf("r100 = socket$inet_udp(0x2, 0x2, 0x0)\n"+
			"setsockopt$sock_int(r100, 0x1, 0x%x, &(0x7f0000000000)=0x%x, 0x4)\n"+
			"%s"+
			"setsockopt$sock_int(r100, 0x1, 0x%x, &(0x7f0000000000)=0x%x, 0x4)\n"+
			"setsockopt$sock_int(r100, 0x1, 0x%x, &(0x7f0000000000)=0x%x, 0x4)\n",
			prio, classH, p.Serialize(), mark, filterH, prio, unrelated)
		p, err = target.Deserialize([]byte(text), NonStrict)
		if err != nil {
			t.Fatalf("failed to deserialize: %v\n%s", err, text)
		}
		l = LiftTCTree(p)
		cl, f := l.OldHandles[classH], l.OldFilterHandles[filterH]
		if cl == nil || f == nil {
			t.Fatalf("class %x / filter %x not lifted:\n%v", classH, filterH, l.Tree)
		}
		// Prepend a new root: all qdisc majors shift. Change the filter handle.
		old := l.Tree.Root
		g := r.newTCGen(l.Tree, 4)
		newRoot := g.qdiscOfKind(target.tcDesc().qdiscDef("prio"), 0)
		newRoot.Children[0].Children = []*TCNode{old}
		l.Tree.Root = newRoot
		f.Handle += 0x100
		l.Tree.Fix()
		RebuildTCProg(rand.NewSource(r.Int63()), p, l, l.Tree)
		checkTCProg(t, target, p)
		inTree := func(f *TCFilter) bool {
			for _, f1 := range l.Tree.Filters() {
				if f1 == f {
					return true
				}
			}
			return false
		}
		h := l.Tree.AssignHandles()
		if _, ok := h[cl]; !ok || !inTree(f) || f.Handle == 0 {
			continue // dropped by caps
		}
		var vals []uint64
		for _, c := range p.Calls {
			if c.Meta.Name == "setsockopt$sock_int" {
				vals = append(vals, tlOptval(c).Val)
			}
		}
		want := []uint64{uint64(h[cl]), uint64(f.Handle), unrelated}
		if fmt.Sprint(vals) != fmt.Sprint(want) {
			t.Fatalf("sockopt values %x, want %x (class %x, filter %x)\n%v\n%s",
				vals, want, classH, filterH, l.Tree, p.Serialize())
		}
		if h[cl] != classH {
			classChanged++
		}
		if f.Handle != filterH {
			markChanged++
		}
		tested++
	}
	if tested == 0 || classChanged == 0 || markChanged == 0 {
		t.Fatalf("not enough trees with classes and filters: tested %v, class changed %v, mark changed %v",
			tested, classChanged, markChanged)
	}
}

// TestTCRebuildDanglingHandles checks that timeline handles that don't refer to tree nodes
// don't start referring to nodes of the rebuilt (renumbered) tree.
func TestTCRebuildDanglingHandles(t *testing.T) {
	target, _, _ := initTCTest(t)
	// htb root 5: and a netem qdisc under the non-existing class 1:1.
	prog := `r0 = socket$nl_route(0x10, 0x3, 0x0)
sendmsg$nl_route_sched(r0, &(0x7f0000000000)={0x0, 0x0, &(0x7f0000000040)={&(0x7f0000000080)=@newqdisc={0x30, 0x24, 0x601, 0x0, 0x0, {0x0, 0x0, 0x0, 0x1, {0x0, 0x5}, {0xffff, 0xffff}, {0x0, 0x0}}, [@qdisc_kind_options=@q_htb={{0x8}, {0x4}}]}}, 0x0, 0x0, 0x0}, 0x0)
sendmsg$nl_route_sched(r0, &(0x7f0000000200)={0x0, 0x0, &(0x7f0000000240)={&(0x7f0000000280)=@newqdisc={0x30, 0x24, 0x601, 0x0, 0x0, {0x0, 0x0, 0x0, 0x1, {0x0, 0x2}, {0x1, 0x1}, {0x0, 0x0}}, [@qdisc_kind_options=@q_netem={{0xa}, {0x4}}]}}, 0x0, 0x0, 0x0}, 0x0)
`
	p, err := target.Deserialize([]byte(prog), NonStrict)
	if err != nil {
		t.Fatal(err)
	}
	l := LiftTCTree(p)
	want := l.Tree.String()
	if len(l.TreeCalls) != 1 {
		t.Fatalf("tree calls %v, want [1]\n%v", l.TreeCalls, want)
	}
	RebuildTCProg(rand.NewSource(0), p, l, l.Tree)
	checkTCProg(t, target, p)
	m := target.tcDesc().parseTCMsg(p.Calls[len(p.Calls)-1])
	if parent := tcHandleVal(m.parent); parent>>16 == 1 {
		t.Fatalf("dangling parent 1:1 was captured by the new root 1:")
	}
	if got := LiftTCTree(p).Tree.String(); got != want {
		t.Fatalf("rebuild changed the tree: %v", tcTreeDiff(want, got))
	}
}

// TestTCMinimizeKeepsTree checks that corpus minimization keeps the TC tree of a program
// and does not execute programs with a different tree.
func TestTCMinimizeKeepsTree(t *testing.T) {
	target, rs, iters := initTCTest(t)
	r := newRand(target, rs)
	enabled := make(map[*Syscall]bool)
	for _, name := range []string{"socket$nl_route", "sendmsg$nl_route_sched", "socket$inet_udp",
		"sendto$inet", "setsockopt$sock_int", "socket$packet", "sendto$packet_tc"} {
		enabled[target.SyscallMap[name]] = true
	}
	ct := target.BuildChoiceTable(nil, enabled)
	for i := 0; i < iters/10+1; i++ {
		p := target.Generate(rand.NewSource(r.Int63()), RecommendedCalls, ct)
		want := LiftTCTree(p).Tree.String()
		if LiftTCTree(p).Tree.Empty() {
			t.Fatalf("no tree:\n%s", p.Serialize())
		}
		calls := 0
		p1, _ := Minimize(p, -1, MinimizeCorpus, func(p1 *Prog, _ int) bool {
			calls++
			if got := LiftTCTree(p1).Tree.String(); got != want {
				t.Fatalf("executed a program with a changed tree: %v", tcTreeDiff(want, got))
			}
			return true
		})
		if got := LiftTCTree(p1).Tree.String(); got != want {
			t.Fatalf("minimization changed the tree: %v", tcTreeDiff(want, got))
		}
		if calls == 0 {
			t.Fatalf("nothing was tried")
		}
	}
}
