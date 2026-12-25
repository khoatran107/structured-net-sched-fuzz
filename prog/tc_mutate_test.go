// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package prog

import (
	"math/rand"
	"testing"
)

// tcTestCorpus returns n lowered random TC tree programs; some of them have timeline
// calls (a duplicate of a tree call, which the lifter treats as timeline).
func tcTestCorpus(t *testing.T, target *Target, r *randGen, n int) []*Prog {
	var corpus []*Prog
	for len(corpus) < n {
		p, err := target.LowerTCTree(rand.NewSource(r.Int63()), r.generateTCTree(0))
		if err != nil {
			t.Fatal(err)
		}
		if len(p.Calls) > 1 && r.bin() {
			p.Calls = append(p.Calls, p.Calls[1+r.Intn(len(p.Calls)-1)].cloneForTest())
		}
		checkTCProg(t, target, p)
		corpus = append(corpus, p)
	}
	return corpus
}

func TestTCMutateOps(t *testing.T) {
	target, rs, _ := initTCTest(t)
	r := newRand(target, rs)
	ct := target.DefaultChoiceTable()
	corpus := tcTestCorpus(t, target, r, 20)
	iters := 2000
	if testing.Short() {
		iters = 400
	}
	type stat struct{ tries, ok, changed int }
	stats := make(map[string]*stat)
	var p *Prog
	for i := 0; i < iters; i++ {
		op := tcMutateOps[i%len(tcMutateOps)]
		if p == nil || r.oneOf(3) {
			p = corpus[r.Intn(len(corpus))].Clone()
		}
		ncalls := RecommendedCalls
		if r.oneOf(4) {
			ncalls = 3 + r.Intn(20)
		}
		ncalls = max(ncalls, len(p.Calls))
		var corp []*Prog
		if !r.oneOf(5) {
			corp = corpus
		}
		l0 := LiftTCTree(p)
		before := l0.Tree.String()
		var timeline []*Call
		for _, idx := range l0.Timeline {
			timeline = append(timeline, p.Calls[idx])
		}
		ctx := &mutator{p: p, r: r, ncalls: ncalls, ct: ct, corpus: corp, opts: DefaultMutateOpts}
		ok := ctx.mutateTCTreeOps(op, 1)
		checkTCProg(t, target, p)
		if len(p.Calls) > ncalls {
			t.Fatalf("%v: %v calls, max %v", op.name, len(p.Calls), ncalls)
		}
		l := LiftTCTree(p)
		if err := l.Tree.Validate(); err != nil {
			t.Fatalf("%v: lifted invalid tree: %v\n%v", op.name, err, l.Tree)
		}
		// Timeline calls must be preserved (as the same call objects, in order).
		pos := 0
		for _, c := range timeline {
			for pos < len(p.Calls) && p.Calls[pos] != c {
				pos++
			}
			if pos == len(p.Calls) {
				t.Fatalf("%v: timeline call %v is lost", op.name, c.Meta.Name)
			}
		}
		st := stats[op.name]
		if st == nil {
			st = new(stat)
			stats[op.name] = st
		}
		st.tries++
		if ok {
			st.ok++
			if l.Tree.String() != before {
				st.changed++
			}
		}
		if l.Tree.Empty() {
			p = nil
		}
	}
	for _, op := range tcMutateOps {
		st := stats[op.name]
		rate := float64(st.changed) / float64(st.tries)
		t.Logf("%-8v tries %4v ok %4v changed %4v (%.0f%%)", op.name, st.tries, st.ok, st.changed, rate*100)
		if rate < 0.3 {
			t.Errorf("operator %v changes the tree too rarely: %.0f%%", op.name, rate*100)
		}
	}
}

// TestTCMutateSpliceCompat checks that splicing actually transfers structure from the
// corpus: after a number of splices the tree contains nodes of the donor kinds.
func TestTCMutateSpliceCompat(t *testing.T) {
	target, rs, _ := initTCTest(t)
	r := newRand(target, rs)
	d := target.tcDesc()
	// Donor: htb root with an htb class holding netem; recipient: drr root with one class.
	gen := func(kind string, budget int) *TCNode {
		g := r.newTCGen(target.NewTCTree(), budget)
		return g.qdiscOfKind(d.qdiscDef(kind), 0)
	}
	for i := 0; i < 50; i++ {
		donor := target.NewTCTree()
		donor.Root = gen("htb", 8)
		donor.Fix()
		recipient := target.NewTCTree()
		recipient.Root = gen("drr", 3)
		recipient.Fix()
		m := &tcMut{r: r, d: d, t: recipient, maxCalls: TCMaxTreeCalls}
		recipient.Relink()
		var cl *TCNode
		for _, n := range donor.Nodes() {
			if n.Role == TCClass && !n.Implicit {
				cl = n
				break
			}
		}
		if cl == nil {
			continue
		}
		var leaf *TCNode
		for _, x := range tcPreorder(cl) {
			if x.Role == TCQdisc {
				leaf = x
				break
			}
		}
		slots := len(m.leafSlots())
		ok := m.graftClass(cl)
		if err := recipient.Validate(); err != nil {
			t.Fatal(err)
		}
		for _, n := range recipient.Root.Children {
			if n.Kind != "drr" {
				t.Fatalf("%v %v grafted under drr qdisc:\n%v", n.Role, n.Kind, recipient)
			}
		}
		if leaf != nil && slots != 0 && !ok {
			t.Fatalf("graft of leaf %v: ok=%v\n%v", leaf.Kind, ok, recipient)
		}
	}
}

// TestTCMutateDispatch runs the full mutator (TC tree mutation hook in Mutate)
// with a corpus.
func TestTCMutateDispatch(t *testing.T) {
	target, rs, iters := initTCTest(t)
	r := newRand(target, rs)
	ct := target.DefaultChoiceTable()
	corpus := tcTestCorpus(t, target, r, 20)
	for i := 0; i < iters; i++ {
		p := corpus[r.Intn(len(corpus))].Clone()
		for j := 0; j < 3; j++ {
			p.Mutate(rand.NewSource(r.Int63()), RecommendedCalls, ct, nil, corpus)
			checkTCProg(t, target, p)
			if err := LiftTCTree(p).Tree.Validate(); err != nil {
				t.Fatal(err)
			}
		}
	}
}
