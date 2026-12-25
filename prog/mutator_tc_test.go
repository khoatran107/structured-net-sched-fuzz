// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package prog

import (
	"fmt"
	"math/rand"
	"strings"
	"testing"
)

// tcTreeDiff returns the first differing line of two tree dumps.
func tcTreeDiff(a, b string) string {
	la, lb := strings.Split(a, "\n"), strings.Split(b, "\n")
	for i := 0; i < len(la) || i < len(lb); i++ {
		var x, y string
		if i < len(la) {
			x = la[i]
		}
		if i < len(lb) {
			y = lb[i]
		}
		if x != y {
			return fmt.Sprintf("line %v:\n%v\nvs\n%v", i, x, y)
		}
	}
	return ""
}

func initTCTest(t *testing.T) (*Target, rand.Source, int) {
	target, rs, iters := initTest(t)
	if !target.TCSupported() {
		t.Fatalf("linux/amd64 does not support TC trees")
	}
	// TC programs are large, keep the tests reasonably fast.
	return target, rs, min(iters, 200)
}

func TestTCKindTable(t *testing.T) {
	target, _, _ := initTCTest(t)
	d := target.tcDesc()
	for _, def := range tcQdiscDefs {
		if d.qdiscDef(def.Kind) == nil {
			t.Logf("qdisc kind %v is not available in descriptions", def.Kind)
		}
		if def.Model == tcClassless && (def.Hierarchical || def.ClassFilters) {
			t.Errorf("%v: classless kind with class properties", def.Kind)
		}
	}
	for _, kind := range []string{"htb", "hfsc", "drr", "qfq", "prio", "tbf", "netem", "clsact", "ingress"} {
		if d.qdiscDef(kind) == nil {
			t.Errorf("qdisc kind %v is not available", kind)
		}
	}
	for kind := range tcFilterKinds {
		if _, ok := d.filterKindIdx[kind]; !ok {
			t.Errorf("filter kind %v is not available", kind)
		}
		if kind != "cgroup" && kind != "flow" && d.filterClassid[kind] < 0 {
			t.Errorf("filter kind %v has no classid attribute", kind)
		}
		if d.filterAct[kind] < 0 {
			t.Errorf("filter kind %v has no actions attribute", kind)
		}
	}
	for kind := range tcActionKinds {
		if _, ok := d.actionKindIdx[kind]; !ok {
			t.Logf("action kind %v is not available", kind)
		}
	}
	if d.qdiscKindIdx["qfq"] < 0 || tcKindName(d.qdiscKinds.Fields[d.qdiscKindIdx["qfq"]].Type, 0) != "qfq" {
		t.Errorf("bad qfq kind mapping")
	}
}

// checkTCProg checks that p is valid and survives serialization round trip.
func checkTCProg(t *testing.T, target *Target, p *Prog) {
	t.Helper()
	// The TC mutators are called directly in tests; Mutate sanitizes the result
	// (e.g. the tc action index neutralization of stock argument mutations in timeline calls).
	p.sanitizeFix()
	if err := p.validate(); err != nil {
		t.Fatalf("invalid program: %v\n%s", err, p.Serialize())
	}
	data := p.Serialize()
	p1, err := target.Deserialize(data, NonStrict)
	if err != nil {
		t.Fatalf("failed to deserialize: %v\n%s", err, data)
	}
	if data1 := p1.Serialize(); string(data) != string(data1) {
		t.Fatalf("serialization round trip mismatch:\n%s\nvs\n%s", data, data1)
	}
	if _, err := p.SerializeForExec(); err != nil {
		t.Fatalf("failed to serialize for exec: %v", err)
	}
}

func TestTCGenerateValidate(t *testing.T) {
	target, rs, _ := initTCTest(t)
	r := newRand(target, rs)
	kinds := make(map[string]bool)
	multiLevel := 0
	for i := 0; i < 1000; i++ {
		tree := r.generateTCTree(0)
		if err := tree.Validate(); err != nil {
			t.Fatalf("generated invalid tree: %v\n%v", err, tree)
		}
		if tree.Empty() {
			t.Fatalf("generated empty tree")
		}
		if tree.CallCount() > TCMaxTreeCalls || tree.NodeCount() > TCMaxNodes {
			t.Fatalf("tree is too large: %v calls, %v nodes", tree.CallCount(), tree.NodeCount())
		}
		// Fix must be idempotent on valid trees.
		before := tree.String()
		tree.Fix()
		if after := tree.String(); before != after {
			t.Fatalf("Fix changed a valid tree:\n%v\nvs\n%v", before, after)
		}
		levels := 0
		tree.Walk(func(n *TCNode, depth int) bool {
			kinds[n.Role.String()+" "+n.Kind] = true
			if n.Role == TCQdisc && depth > levels {
				levels = depth
			}
			return true
		})
		if levels >= 2 {
			multiLevel++
		}
		for _, f := range tree.Filters() {
			kinds["filter "+f.Kind] = true
			for _, a := range f.Actions {
				kinds["action "+a.Kind] = true
			}
		}
	}
	if multiLevel < 100 {
		t.Errorf("too few multi-level trees: %v", multiLevel)
	}
	if len(kinds) < 50 {
		t.Errorf("too few kinds generated: %v", len(kinds))
	}
	t.Logf("multi-level trees: %v, kinds: %v", multiLevel, len(kinds))
}

func TestTCLowerLiftRoundTrip(t *testing.T) {
	target, rs, iters := initTCTest(t)
	r := newRand(target, rs)
	for i := 0; i < iters; i++ {
		tree := r.generateTCTree(0)
		want := tree.String()
		p, err := target.LowerTCTree(rand.NewSource(r.Int63()), tree)
		if err != nil {
			t.Fatal(err)
		}
		pre := tree.preludeCalls()
		if len(p.Calls) != tree.CallCount()+pre {
			t.Fatalf("lowered %v calls, want %v", len(p.Calls), tree.CallCount()+pre)
		}
		checkTCProg(t, target, p)
		l := LiftTCTree(p)
		if len(l.Timeline) != pre || l.Timeline[0] != 0 || l.Timeline[pre-1] != pre-1 {
			t.Fatalf("unexpected timeline calls %v\n%v\n%s", l.Timeline, want, p.Serialize())
		}
		if l.Dev != tree.Dev || (tree.Dev == TCDevVeth) != (l.DevRes != nil) {
			t.Fatalf("bad lifted device %v %v, want %v", l.Dev, l.DevRes, tree.Dev)
		}
		if got := l.Tree.String(); got != want {
			t.Fatalf("lift(lower(T)) != T: %v", tcTreeDiff(want, got))
		}
		// Lift from the deserialized program too.
		p1, err := target.Deserialize(p.Serialize(), NonStrict)
		if err != nil {
			t.Fatal(err)
		}
		if got := LiftTCTree(p1).Tree.String(); got != want {
			t.Fatalf("lift(deserialize(lower(T))) != T: %v", tcTreeDiff(want, got))
		}
	}
}

func TestTCLowerDeterministicHandles(t *testing.T) {
	target, rs, _ := initTCTest(t)
	r := newRand(target, rs)
	d := target.tcDesc()
	for i := 0; i < 100; i++ {
		tree := r.generateTCTree(0)
		h := tree.AssignHandles()
		p, err := target.LowerTCTree(rand.NewSource(0), tree)
		if err != nil {
			t.Fatal(err)
		}
		seen := make(map[uint32]bool)
		var dev *ResultArg
		if tree.Dev == TCDevVeth {
			var name string
			name, dev = tcIfindexCallInfo(p.Calls[1])
			if name != tcVethName || dev == nil {
				t.Fatalf("bad ifindex call %v %q", p.Calls[1].Meta.Name, name)
			}
		}
		for _, c := range p.Calls[tree.preludeCalls():] {
			m := d.parseTCMsg(c)
			if m == nil {
				t.Fatalf("can't parse %v", c.Meta.Name)
			}
			handle, parent := tcHandleVal(m.handle), tcHandleVal(m.parent)
			if m.flags != tcNlmFRequest|tcNlmFCreate|tcNlmFExcl {
				t.Fatalf("bad flags 0x%x", m.flags)
			}
			if dev == nil && (m.ifindex.Val != 1 || m.ifindex.Res != nil) ||
				dev != nil && m.ifindex.Res != dev || m.fd.Res != p.Calls[0].Ret {
				t.Fatalf("bad ifindex/fd")
			}
			switch m.op {
			case "newqdisc", "newtclass":
				if seen[handle] {
					t.Fatalf("duplicate handle %v", FormatTCHandle(handle))
				}
				seen[handle] = true
				if parent != tcHRoot && parent != tcHIngress && !seen[parent] && !seen[parent&0xffff0000] {
					t.Fatalf("parent %v of %v is not created yet", FormatTCHandle(parent), FormatTCHandle(handle))
				}
				if m.op == "newqdisc" && parent != tcHRoot && parent != tcHIngress && parent&0xffff == 0 {
					t.Fatalf("qdisc %v parent %v is not a class", FormatTCHandle(handle), FormatTCHandle(parent))
				}
			case "newtfilter":
				if !seen[parent] && !seen[parent&0xffff0000] {
					t.Fatalf("filter parent %v is not created", FormatTCHandle(parent))
				}
			default:
				t.Fatalf("unexpected op %v", m.op)
			}
		}
		if tree.Root != nil && h[tree.Root] != 1<<16 {
			t.Fatalf("root handle %v", FormatTCHandle(h[tree.Root]))
		}
		if tree.Ingress != nil && h[tree.Ingress] != tcHIngressMaj {
			t.Fatalf("ingress handle %v", FormatTCHandle(h[tree.Ingress]))
		}
	}
}

func TestTCLiftTolerance(t *testing.T) {
	target, rs, iters := initTCTest(t)
	r := newRand(target, rs)
	ct := target.DefaultChoiceTable()
	for i := 0; i < iters; i++ {
		tree := r.generateTCTree(0)
		p, err := target.LowerTCTree(rand.NewSource(r.Int63()), tree)
		if err != nil {
			t.Fatal(err)
		}
		// Apply stock mutations: the lifter must not crash and the rebuilt
		// program must be valid.
		p.Mutate(rand.NewSource(r.Int63()), 30, ct, nil, nil)
		checkTCProg(t, target, p)
		l := LiftTCTree(p)
		if err := l.Tree.Validate(); err != nil {
			t.Fatalf("lifted invalid tree: %v", err)
		}
		if len(l.TreeCalls)+len(l.Timeline) != len(p.Calls) {
			t.Fatalf("bad lift partition")
		}
		// Rebuild moves timeline calls interleaved with tree calls after the tree,
		// where they may become tree calls (e.g. a filter that preceded its class).
		// The tree must be stable only if there are no such calls.
		interleaved := false
		if n := len(l.TreeCalls); n != 0 {
			for _, idx := range l.Timeline {
				interleaved = interleaved || idx > l.TreeCalls[0] && idx < l.TreeCalls[n-1]
			}
		}
		RebuildTCProg(rand.NewSource(r.Int63()), p, l, l.Tree)
		checkTCProg(t, target, p)
		l2 := LiftTCTree(p)
		if got, want := l2.Tree.String(), l.Tree.String(); !interleaved && got != want {
			t.Fatalf("rebuild changed the tree: %v", tcTreeDiff(want, got))
		}
	}
}

func TestTCRebuildKeepsTimeline(t *testing.T) {
	target, rs, iters := initTCTest(t)
	r := newRand(target, rs)
	for i := 0; i < iters; i++ {
		tree := r.generateTCTree(0)
		if tree.Root == nil {
			continue
		}
		p, err := target.LowerTCTree(rand.NewSource(r.Int63()), tree)
		if err != nil {
			t.Fatal(err)
		}
		// Append a timeline call that deletes the root qdisc (handle 1:).
		pre := tree.preludeCalls()
		del := p.Calls[pre].cloneForTest()
		m := target.tcDesc().parseTCMsg(del)
		if m.op != "newqdisc" {
			t.Fatalf("first tree call is %v", m.op)
		}
		p.Calls = append(p.Calls, del)
		l := LiftTCTree(p)
		if len(l.Timeline) != pre+1 || l.Timeline[pre] != len(p.Calls)-1 {
			t.Fatalf("duplicate root qdisc must be timeline: %v", l.Timeline)
		}
		// Prepend a new root to the tree: old root 1: becomes 2:.
		old := l.Tree.Root
		newRoot := &TCNode{Role: TCQdisc, Kind: "prio"}
		g := r.newTCGen(l.Tree, 4)
		newRoot = g.qdiscOfKind(target.tcDesc().qdiscDef("prio"), 0)
		newRoot.Children[0].Children = []*TCNode{old}
		l.Tree.Root = newRoot
		l.Tree.Fix()
		RebuildTCProg(rand.NewSource(r.Int63()), p, l, l.Tree)
		checkTCProg(t, target, p)
		last := target.tcDesc().parseTCMsg(p.Calls[len(p.Calls)-1])
		h := l.Tree.AssignHandles()
		if old.Parent == nil {
			continue // dropped by caps
		}
		if got := tcHandleVal(last.handle); got != h[old] {
			t.Fatalf("timeline handle not remapped: %v, want %v", FormatTCHandle(got), FormatTCHandle(h[old]))
		}
		if last.fd.Res != p.Calls[0].Ret {
			t.Fatalf("timeline call does not use the socket")
		}
	}
}

func (c *Call) cloneForTest() *Call {
	return cloneCall(c, nil)
}

func TestTCMutate(t *testing.T) {
	target, rs, iters := initTCTest(t)
	r := newRand(target, rs)
	ct := target.DefaultChoiceTable()
	failed, total := 0, 0
	for i := 0; i < iters; i++ {
		p, err := target.LowerTCTree(rand.NewSource(r.Int63()), r.generateTCTree(0))
		if err != nil {
			t.Fatal(err)
		}
		for j := 0; j < 5; j++ {
			ctx := &mutator{p: p, r: r, ncalls: RecommendedCalls, ct: ct, opts: DefaultMutateOpts}
			total++
			// All tried operators may leave a tiny tree (e.g. a single classless root
			// qdisc without options) unchanged; Mutate falls back to stock operators then.
			if !ctx.mutateTC() {
				failed++
				continue
			}
			checkTCProg(t, target, p)
			if err := LiftTCTree(p).Tree.Validate(); err != nil {
				t.Fatal(err)
			}
		}
	}
	if failed*20 > total {
		t.Fatalf("mutateTC failed %v out of %v times", failed, total)
	}
	// mutateTC on a program without a tree generates one.
	p := &Prog{Target: target}
	ctx := &mutator{p: p, r: r, ncalls: RecommendedCalls, ct: ct, opts: DefaultMutateOpts}
	if !ctx.mutateTC() || LiftTCTree(p).Tree.Empty() {
		t.Fatalf("mutateTC did not generate a tree")
	}
	checkTCProg(t, target, p)
}

// TestTCMutateChoiceTable checks that mutateTC does nothing if the choice table does not
// allow the calls the tree is lowered into.
func TestTCMutateChoiceTable(t *testing.T) {
	target, rs, _ := initTCTest(t)
	r := newRand(target, rs)
	for _, disabled := range []string{"sendmsg$nl_route_sched", "socket$nl_route"} {
		enabled := map[*Syscall]bool{
			target.SyscallMap["socket$nl_route"]:        true,
			target.SyscallMap["sendmsg$nl_route_sched"]: true,
			target.SyscallMap["close"]:                  true,
		}
		delete(enabled, target.SyscallMap[disabled])
		ct := target.BuildChoiceTable(nil, enabled)
		p, err := target.LowerTCTree(rand.NewSource(r.Int63()), r.generateTCTree(0))
		if err != nil {
			t.Fatal(err)
		}
		before := string(p.Serialize())
		for i := 0; i < 10; i++ {
			ctx := &mutator{p: p, r: r, ncalls: RecommendedCalls, ct: ct, opts: DefaultMutateOpts}
			if ctx.mutateTC() {
				t.Fatalf("mutateTC succeeded with %v disabled", disabled)
			}
		}
		if after := string(p.Serialize()); after != before {
			t.Fatalf("mutateTC changed the program with %v disabled", disabled)
		}
		// Empty program: no tree must be generated either.
		p = &Prog{Target: target}
		ctx := &mutator{p: p, r: r, ncalls: RecommendedCalls, ct: ct, opts: DefaultMutateOpts}
		if ctx.mutateTC() || len(p.Calls) != 0 {
			t.Fatalf("mutateTC generated a tree with %v disabled", disabled)
		}
	}
}

func TestTCGenerateHook(t *testing.T) {
	target, rs, _ := initTCTest(t)
	enabled := map[*Syscall]bool{
		target.SyscallMap["socket$nl_route"]:        true,
		target.SyscallMap["sendmsg$nl_route_sched"]: true,
	}
	ct := target.BuildChoiceTable(nil, enabled)
	for i := 0; i < 20; i++ {
		p := target.Generate(rs, RecommendedCalls, ct)
		checkTCProg(t, target, p)
		l := LiftTCTree(p)
		// Timeline: the netlink socket plus timeline ops (see tc_timeline.go).
		if l.Tree.Empty() || len(l.Timeline) == 0 || l.Timeline[0] != 0 {
			t.Fatalf("expected a TC tree program:\n%s", p.Serialize())
		}
	}
	// Full choice table: normal generation.
	if pct := target.tcTreeGenPercent(target.DefaultChoiceTable()); pct != 0 {
		t.Fatalf("TC tree generation enabled for the default choice table: %v", pct)
	}
}

func TestTCLiftManual(t *testing.T) {
	target, _, _ := initTCTest(t)
	// htb root with a class holding netem, a u32 filter into the class with a gact action,
	// and garbage: a class with a handle of a non-existing qdisc and a deletion.
	prog := `r0 = socket$nl_route(0x10, 0x3, 0x0)
sendmsg$nl_route_sched(r0, &(0x7f0000000000)={0x0, 0x0, &(0x7f0000000040)={&(0x7f0000000080)=@newqdisc={0x30, 0x24, 0x601, 0x0, 0x0, {0x0, 0x0, 0x0, 0x1, {0x0, 0x1}, {0xffff, 0xffff}, {0x0, 0x0}}, [@qdisc_kind_options=@q_htb={{0x8}, {0x4}}]}}, 0x0, 0x0, 0x0}, 0x0)
sendmsg$nl_route_sched(r0, &(0x7f0000000100)={0x0, 0x0, &(0x7f0000000140)={&(0x7f0000000180)=@newtclass={0x30, 0x28, 0x601, 0x0, 0x0, {0x0, 0x0, 0x0, 0x1, {0x1, 0x1}, {0x0, 0x1}, {0x0, 0x0}}, [@tclass_kind_options=@c_htb={{0x8}, {0x4}}]}}, 0x0, 0x0, 0x0}, 0x0)
sendmsg$nl_route_sched(r0, &(0x7f0000000200)={0x0, 0x0, &(0x7f0000000240)={&(0x7f0000000280)=@newqdisc={0x30, 0x24, 0x601, 0x0, 0x0, {0x0, 0x0, 0x0, 0x1, {0x0, 0x2}, {0x1, 0x1}, {0x0, 0x0}}, [@qdisc_kind_options=@q_netem={{0xa}, {0x4}}]}}, 0x0, 0x0, 0x0}, 0x0)
sendmsg$nl_route_sched(r0, &(0x7f0000000300)={0x0, 0x0, &(0x7f0000000340)={&(0x7f0000000380)=@newtclass={0x30, 0x28, 0x601, 0x0, 0x0, {0x0, 0x0, 0x0, 0x1, {0x1, 0x7}, {0x0, 0x7}, {0x0, 0x0}}, [@tclass_kind_options=@c_htb={{0x8}, {0x4}}]}}, 0x0, 0x0, 0x0}, 0x0)
sendmsg$nl_route_sched(r0, &(0x7f0000000400)={0x0, 0x0, &(0x7f0000000440)={&(0x7f0000000480)=@delqdisc={0x24, 0x25, 0x1, 0x0, 0x0, {0x0, 0x0, 0x0, 0x1, {0x0, 0x2}, {0x1, 0x1}, {0x0, 0x0}}}}, 0x0, 0x0, 0x0}, 0x0)
`
	p, err := target.Deserialize([]byte(prog), NonStrict)
	if err != nil {
		t.Fatal(err)
	}
	l := LiftTCTree(p)
	if want := []int{1, 2, 3}; len(l.TreeCalls) != 3 || l.TreeCalls[0] != 1 || l.TreeCalls[2] != 3 {
		t.Fatalf("tree calls %v, want %v\n%v", l.TreeCalls, want, l.Tree)
	}
	got := l.Tree.String()
	for _, want := range []string{"qdisc htb 1:0", "class htb 1:1", "qdisc netem 2:0", "class netem 2:1 implicit"} {
		if !strings.Contains(got, want) {
			t.Fatalf("lifted tree does not contain %q:\n%v", want, got)
		}
	}
	// Remove the htb class: netem goes away too, the deletion of 2: stays as is.
	l.Tree.Root.Children = nil
	RebuildTCProg(rand.NewSource(0), p, l, l.Tree)
	checkTCProg(t, target, p)
	if len(p.Calls) != 4 {
		t.Fatalf("rebuilt program has %v calls:\n%s", len(p.Calls), p.Serialize())
	}
}
