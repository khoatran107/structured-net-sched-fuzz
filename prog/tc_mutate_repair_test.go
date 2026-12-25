// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package prog

import (
	"math/rand"
	"strings"
	"testing"
)

const tcTestEINVAL = 22

// tcTestReject records results for the tree calls of p: each of them is rejected
// with probability pct (in percent), the other calls succeed.
func tcTestReject(r *randGen, p *Prog, pct int) {
	for _, idx := range LiftTCTree(p).TreeCalls {
		res := &CallResult{}
		if r.Intn(100) < pct {
			res.Errno = tcTestEINVAL
		}
		p.Calls[idx].Result = res
	}
}

// TestTCAckCallLowerLift checks that trees are lowered into syz_tc_nl calls, that lifting
// round-trips, and that legacy programs (sendmsg$nl_route_sched tree calls) are lifted
// into the same tree and rebuilt with syz_tc_nl.
func TestTCAckCallLowerLift(t *testing.T) {
	target, rs, iters := initTCTest(t)
	r := newRand(target, rs)
	d := target.tcDesc()
	if d.ackCall == nil {
		t.Fatalf("no %v", tcAckCall)
	}
	for i := 0; i < iters; i++ {
		tree := r.generateTCTree(0)
		p, origins, err := target.LowerTCTreeInfo(rand.NewSource(r.Int63()), tree)
		if err != nil {
			t.Fatal(err)
		}
		checkTCProg(t, target, p)
		for j, c := range p.Calls {
			if (origins[j].Node != nil || origins[j].Filter != nil) != (c.Meta == d.ackCall) {
				t.Fatalf("call %v %v has origin %+v", j, c.Meta.Name, origins[j])
			}
		}
		want := tree.String()
		l := LiftTCTree(p)
		if got := l.Tree.String(); got != want {
			t.Fatalf("lifted tree differs: %v", tcTreeDiff(want, got))
		}
		legacy := strings.ReplaceAll(string(p.Serialize()), tcAckCall+"(", "sendmsg$nl_route_sched(")
		p1, err := target.Deserialize([]byte(legacy), NonStrict)
		if err != nil {
			t.Fatalf("failed to deserialize the legacy program: %v\n%s", err, legacy)
		}
		l1 := LiftTCTree(p1)
		if got := l1.Tree.String(); got != want {
			t.Fatalf("lifted legacy tree differs: %v", tcTreeDiff(want, got))
		}
		if len(l1.TreeCalls) != len(l.TreeCalls) {
			t.Fatalf("legacy tree calls: %v, want %v", len(l1.TreeCalls), len(l.TreeCalls))
		}
		RebuildTCProg(rand.NewSource(r.Int63()), p1, l1, l1.Tree)
		checkTCProg(t, target, p1)
		l2 := LiftTCTree(p1)
		if got := l2.Tree.String(); got != want {
			t.Fatalf("rebuilt legacy tree differs: %v", tcTreeDiff(want, got))
		}
		for _, idx := range l2.TreeCalls {
			if p1.Calls[idx].Meta != d.ackCall {
				t.Fatalf("rebuilt tree call %v is %v", idx, p1.Calls[idx].Meta.Name)
			}
		}
	}
}

// TestTCAckCallChoiceTable checks which call tree and timeline messages are sent with
// depending on the enabled calls.
func TestTCAckCallChoiceTable(t *testing.T) {
	target, rs, _ := initTCTest(t)
	d := target.tcDesc()
	for _, test := range []struct {
		calls []string
		want  *Syscall
	}{
		{[]string{"socket$nl_route", "sendmsg$nl_route_sched"}, d.sendmsg},
		{[]string{"socket$nl_route", tcAckCall}, d.ackCall},
		{[]string{"socket$nl_route", tcAckCall, "sendmsg$nl_route_sched"}, d.ackCall},
	} {
		enabled := make(map[*Syscall]bool)
		for _, name := range test.calls {
			enabled[target.SyscallMap[name]] = true
		}
		ct := target.BuildChoiceTable(nil, enabled)
		if pct := target.tcTreeGenPercent(ct); pct != 100 {
			t.Fatalf("%v: TC generation is not auto-enabled: %v", test.calls, pct)
		}
		for i := 0; i < 10; i++ {
			p := target.Generate(rs, RecommendedCalls, ct)
			checkTCProg(t, target, p)
			l := LiftTCTree(p)
			if l.Tree.Empty() {
				t.Fatalf("%v: no tree:\n%s", test.calls, p.Serialize())
			}
			for _, idx := range l.TreeCalls {
				if p.Calls[idx].Meta != test.want {
					t.Fatalf("%v: tree call %v is %v", test.calls, idx, p.Calls[idx].Meta.Name)
				}
			}
			for _, c := range p.Calls {
				if !enabled[c.Meta] {
					t.Fatalf("%v: disabled call %v:\n%s", test.calls, c.Meta.Name, p.Serialize())
				}
			}
		}
	}
}

// TestTCCallResult checks that call results are copied by Clone, survive minimization,
// are not serialized and are dropped by argument mutation.
func TestTCCallResult(t *testing.T) {
	target, rs, _ := initTCTest(t)
	r := newRand(target, rs)
	for i := 0; i < 20; i++ {
		p, err := target.LowerTCTree(rand.NewSource(r.Int63()), r.generateTCTree(0))
		if err != nil {
			t.Fatal(err)
		}
		for j, c := range p.Calls {
			c.Result = &CallResult{Errno: int32(j)}
		}
		p1 := p.Clone()
		for j, c := range p1.Calls {
			if c.Result == nil || c.Result.Errno != int32(j) {
				t.Fatalf("call %v: result %+v after Clone", j, c.Result)
			}
		}
		p2, err := target.Deserialize(p.Serialize(), NonStrict)
		if err != nil {
			t.Fatal(err)
		}
		for j, c := range p2.Calls {
			if c.Result != nil {
				t.Fatalf("call %v: deserialized result %+v", j, c.Result)
			}
		}
		// Minimization removes calls, the results stay with their calls.
		p3, _ := Minimize(p1, -1, MinimizeCallsOnly, func(p *Prog, _ int) bool {
			return r.bin()
		})
		for _, c := range p3.Calls {
			if c.Result == nil {
				t.Fatalf("no result after minimization:\n%s", p3.Serialize())
			}
		}
		idx := len(p1.Calls) - 1
		ctx := &mutator{p: p1, r: r, ncalls: 2 * len(p1.Calls), ct: target.DefaultChoiceTable(),
			opts: DefaultMutateOpts}
		c := p1.Calls[idx]
		if ctx.mutateCallArgs(idx) && c.Result != nil {
			t.Fatalf("result was not dropped after argument mutation")
		}
	}
}

// TestTCLiftRejected checks the mapping of rejected tree calls to tree elements.
func TestTCLiftRejected(t *testing.T) {
	target, rs, iters := initTCTest(t)
	r := newRand(target, rs)
	tested := 0
	for i := 0; i < iters; i++ {
		tree := r.generateTCTree(0)
		p, origins, err := target.LowerTCTreeInfo(rand.NewSource(r.Int63()), tree)
		if err != nil {
			t.Fatal(err)
		}
		var calls []int
		for j := range p.Calls {
			if origins[j].Node != nil || origins[j].Filter != nil {
				calls = append(calls, j)
				p.Calls[j].Result = &CallResult{}
			}
		}
		if len(calls) == 0 {
			continue
		}
		tested++
		k := calls[r.Intn(len(calls))]
		if l := LiftTCTree(p); l.HasRejected() {
			t.Fatalf("rejected elements without rejected calls")
		}
		p.Calls[k].Result = &CallResult{Errno: tcAckTimeout}
		if l := LiftTCTree(p); l.HasRejected() {
			t.Fatalf("rejected elements for a timed out call")
		}
		p.Calls[k].Result = &CallResult{Errno: tcTestEINVAL}
		l := LiftTCTree(p)
		switch o := origins[k]; {
		case o.Filter != nil:
			if len(l.Rejected) != 0 || len(l.RejectedFilters) != 1 {
				t.Fatalf("rejected filter: %v nodes, %v filters", len(l.Rejected), len(l.RejectedFilters))
			}
			for f := range l.RejectedFilters {
				if f.Kind != o.Filter.Kind || !l.rejectedFilter(f) {
					t.Fatalf("rejected filter kind %v, want %v", f.Kind, o.Filter.Kind)
				}
			}
		default:
			want := 1
			if o.Node.Role == TCQdisc {
				want += tcImplicitClasses(o.Node)
			}
			if len(l.Rejected) != want || len(l.RejectedFilters) != 0 {
				t.Fatalf("rejected %v %v: %v nodes (want %v), %v filters",
					o.Node.Role, o.Node.Kind, len(l.Rejected), want, len(l.RejectedFilters))
			}
			for n := range l.Rejected {
				if n.Kind != o.Node.Kind {
					t.Fatalf("rejected node kind %v, want %v", n.Kind, o.Node.Kind)
				}
				for _, f := range n.Filters {
					if !l.rejectedFilter(f) {
						t.Fatalf("filter of a rejected node is not rejected")
					}
				}
			}
		}
		// Results of sendmsg$nl_route_sched calls say nothing.
		legacy := strings.ReplaceAll(string(p.Serialize()), tcAckCall+"(", "sendmsg$nl_route_sched(")
		p1, err := target.Deserialize([]byte(legacy), NonStrict)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range p1.Calls {
			c.Result = &CallResult{Errno: tcTestEINVAL}
		}
		if l := LiftTCTree(p1); l.HasRejected() {
			t.Fatalf("rejected elements in a legacy program")
		}
	}
	if tested == 0 {
		t.Fatalf("nothing tested")
	}
}

// tcTestMut returns a tree mutation state for p (as mutateTCTreeOps creates it).
func tcTestMut(target *Target, r *randGen, p *Prog, corpus []*Prog) (*tcMut, *TCLift) {
	l := LiftTCTree(p)
	return &tcMut{r: r, d: target.tcDesc(), t: l.Tree, corpus: corpus, maxCalls: TCMaxTreeCalls,
		rejected: l.Rejected, rejectedFilters: l.RejectedFilters}, l
}

// TestTCRepairOp checks that the repair operator fixes (removes, resanitizes or changes
// the kind of) a topmost rejected element and keeps the program valid.
func TestTCRepairOp(t *testing.T) {
	target, rs, iters := initTCTest(t)
	r := newRand(target, rs)
	ct := target.DefaultChoiceTable()
	corpus := tcTestCorpus(t, target, r, 30)
	repaired := 0
	for i := 0; i < 4*iters; i++ {
		p := corpus[r.Intn(len(corpus))].Clone()
		tcTestReject(r, p, 30)
		m, _ := tcTestMut(target, r, p, nil)
		nodes, filters := m.rejectedRoots()
		before := len(nodes) + len(filters)
		if !m.hasRejected() {
			if before != 0 || m.repair() {
				t.Fatalf("repair without rejected elements")
			}
			continue
		}
		if before == 0 {
			t.Fatalf("no rejected roots")
		}
		if !m.repair() {
			continue
		}
		repaired++
		nodes, filters = m.rejectedRoots()
		if after := len(nodes) + len(filters); after >= before {
			t.Fatalf("rejected roots: %v -> %v", before, after)
		}
		if err := m.t.Validate(); err != nil {
			t.Fatalf("invalid tree after repair: %v", err)
		}
		// The whole mutation path.
		p = corpus[r.Intn(len(corpus))].Clone()
		tcTestReject(r, p, 30)
		ctx := &mutator{p: p, r: r, ncalls: RecommendedCalls, ct: ct, opts: DefaultMutateOpts}
		if ctx.mutateTCTreeOps(tcRepairOp, 1) {
			checkTCProg(t, target, p)
		}
	}
	if repaired < iters/2 {
		t.Fatalf("repaired only %v times", repaired)
	}
}

// TestTCRepairWeight checks that the repair operator is chosen only if there are
// rejected elements.
func TestTCRepairWeight(t *testing.T) {
	target, rs, _ := initTCTest(t)
	r := newRand(target, rs)
	corpus := tcTestCorpus(t, target, r, 10)
	for _, p := range corpus {
		p = p.Clone()
		m, _ := tcTestMut(target, r, p, nil)
		for i := 0; i < 200; i++ {
			if m.chooseOp() == tcRepairOp {
				t.Fatalf("repair chosen without results")
			}
		}
		tcTestReject(r, p, 100)
		m, _ = tcTestMut(target, r, p, nil)
		count := 0
		for i := 0; i < 1000; i++ {
			if m.chooseOp() == tcRepairOp {
				count++
			}
		}
		want := 1000 * tcRepairWeight / (tcMutateOpsWeight + tcRepairWeight)
		if count < want/2 || count > want*2 {
			t.Fatalf("repair chosen %v times, want ~%v", count, want)
		}
	}
}

// TestTCAcceptedBias checks that donors and targets are biased towards accepted
// elements, but rejected ones are still used sometimes.
func TestTCAcceptedBias(t *testing.T) {
	target, rs, _ := initTCTest(t)
	r := newRand(target, rs)
	tested := 0
	for i := 0; i < 1000 && tested < 5; i++ {
		p, err := target.LowerTCTree(rand.NewSource(r.Int63()), r.generateTCTree(0))
		if err != nil {
			t.Fatal(err)
		}
		tcTestReject(r, p, 50)
		l := LiftTCTree(p)
		var nodes []*TCNode
		rejected := 0
		for _, n := range l.Tree.Nodes() {
			nodes = append(nodes, n)
			if l.Rejected[n] {
				rejected++
			}
		}
		if rejected == 0 || rejected == len(nodes) {
			continue
		}
		tested++
		// Donor: the corpus consists of p only.
		m, _ := tcTestMut(target, r, tcTestSmallProg(t, target, r), []*Prog{p})
		dl := m.donor()
		dnodes := dl.Tree.Nodes()
		const n = 4000
		check := func(what string, pick func() bool, total, rej int) {
			got := 0
			for j := 0; j < n; j++ {
				if pick() {
					got++
				}
			}
			// Expected: (100-pct)% of the uniform share.
			want := float64(n) * float64(rej) / float64(total) * float64(100-tcAcceptedPercent) / 100
			if float64(got) > 2*want+20 || got == 0 {
				t.Fatalf("%v: picked rejected %v/%v times, want ~%.0f", what, got, n, want)
			}
		}
		drej := 0
		for _, x := range dnodes {
			if dl.Rejected[x] {
				drej++
			}
		}
		if drej != rejected {
			t.Fatalf("donor has %v rejected nodes, want %v", drej, rejected)
		}
		check("donor", func() bool { return dl.Rejected[m.pickDonorNode(dl, dnodes)] }, len(dnodes), drej)
		// Mutation targets.
		m2, _ := tcTestMut(target, r, p, nil)
		tnodes := m2.t.Nodes()
		check("target", func() bool { return m2.rejected[m2.pickNode(tnodes)] }, len(tnodes), rejected)
		// Timeline targets.
		g := r.newTLGen(newState(target, nil, nil), l, 10)
		check("timeline", func() bool { return l.Rejected[g.pickNode(nodes)] }, len(nodes), rejected)
	}
	if tested == 0 {
		t.Fatalf("nothing tested")
	}
}

// tcTestSmallProg returns a program with a small tree.
func tcTestSmallProg(t *testing.T, target *Target, r *randGen) *Prog {
	p, err := target.LowerTCTree(rand.NewSource(r.Int63()), r.generateTCTree(1))
	if err != nil {
		t.Fatal(err)
	}
	return p
}
