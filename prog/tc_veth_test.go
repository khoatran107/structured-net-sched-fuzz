// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package prog

import (
	"math/rand"
	"testing"
)

// tcGenVethTree generates a random tree on tc_veth0 (with a multiqueue root if mqRoot).
func tcGenVethTree(r *randGen, mqRoot bool) *TCTree {
	for {
		tree := r.generateTCTree(0)
		if tree.Dev != TCDevVeth {
			continue
		}
		if mqRoot && (tree.Root == nil || !tcQdiscDefOf(tree.Root.Kind).MultiQueue) {
			continue
		}
		return tree
	}
}

// TestTCVethLowerLift checks lowering/lifting of tc_veth0 trees: the ifindex is resolved
// at runtime with ioctl$sock_SIOCGIFINDEX_tc and the lifter recovers the device.
func TestTCVethLowerLift(t *testing.T) {
	target, rs, iters := initTCTest(t)
	r := newRand(target, rs)
	queueQdiscs := 0
	for i := 0; i < iters; i++ {
		tree := tcGenVethTree(r, i%2 == 0)
		want := tree.String()
		p, err := target.LowerTCTree(rand.NewSource(r.Int63()), tree)
		if err != nil {
			t.Fatal(err)
		}
		checkTCProg(t, target, p)
		if name, res := tcIfindexCallInfo(p.Calls[1]); name != tcVethName || res == nil {
			t.Fatalf("call 1 is %v %q, want %v", p.Calls[1].Meta.Name, name, tcIfindexCall)
		}
		for _, p1 := range []*Prog{p, tcReparse(t, p)} {
			l := LiftTCTree(p1)
			if l.Tree.Dev != TCDevVeth || l.DevRes == nil {
				t.Fatalf("lifted device %v", l.Tree.Dev)
			}
			if got := l.Tree.String(); got != want {
				t.Fatalf("lift(lower(T)) != T: %v", tcTreeDiff(want, got))
			}
		}
		if root := tree.Root; root != nil && tcQdiscDefOf(root.Kind).Model == tcBands &&
			tcQdiscDefOf(root.Kind).MultiQueue {
			if len(root.Children) != tcVethQueues {
				t.Fatalf("%v has %v queue classes", root.Kind, len(root.Children))
			}
			for _, cl := range root.Children {
				queueQdiscs += len(cl.Children)
			}
		}
		// A lo program that refers to the ifindex of tc_veth1 is not a tc_veth0 tree.
		if ioctl := p.Calls[1]; true {
			ptr := ioctl.Args[2].(*PointerArg)
			ForeachSubArg(ptr.Res, func(a Arg, _ *ArgCtx) {
				if d, ok := a.(*DataArg); ok && d.Dir() != DirOut {
					buf := make([]byte, len(d.Data()))
					copy(buf, tcVethPeerName)
					d.SetData(buf)
				}
			})
			if l := LiftTCTree(p); len(l.TreeCalls) != 0 {
				t.Fatalf("lifted %v tree calls on tc_veth1", len(l.TreeCalls))
			}
		}
	}
	if queueQdiscs == 0 {
		t.Errorf("no qdiscs grafted to multiqueue classes")
	}
}

func tcReparse(t *testing.T, p *Prog) *Prog {
	p1, err := p.Target.Deserialize(p.Serialize(), NonStrict)
	if err != nil {
		t.Fatal(err)
	}
	return p1
}

// TestTCValidateDevices validates many random trees on both devices and checks the
// device rules of Fix.
func TestTCValidateDevices(t *testing.T) {
	target, rs, _ := initTCTest(t)
	r := newRand(target, rs)
	trees := 10000
	if testing.Short() {
		trees = 2000
	}
	devs := make(map[TCDev]int)
	moved := 0
	for i := 0; i < trees; i++ {
		tree := r.generateTCTree(0)
		devs[tree.Dev]++
		if err := tree.Validate(); err != nil {
			t.Fatalf("generated invalid tree: %v\n%v", err, tree)
		}
		hasMQ := false
		for _, n := range tree.Nodes() {
			hasMQ = hasMQ || n.Role == TCQdisc && tcQdiscDefOf(n.Kind).MultiQueue
		}
		if !hasMQ {
			continue
		}
		// A multiqueue qdisc on lo violates the device rule; Fix moves the tree to tc_veth0.
		c := tree.Clone()
		c.Dev = TCDevIfindex
		if err := c.Validate(); err == nil {
			t.Fatalf("multiqueue tree on lo is valid:\n%v", c)
		}
		c.Fix()
		if c.Dev != TCDevVeth || c.String() != tree.String() {
			t.Fatalf("Fix did not move the tree to tc_veth0:\n%v\nvs\n%v", c, tree)
		}
		moved++
	}
	if devs[TCDevIfindex] == 0 || devs[TCDevVeth] == 0 || moved == 0 {
		t.Fatalf("devices %v, moved %v", devs, moved)
	}
}

// TestTCSetDev checks the device switch: tc_veth0 -> lo removes all multiqueue qdiscs,
// lo -> tc_veth0 keeps the tree (possibly under a new multiqueue root).
func TestTCSetDev(t *testing.T) {
	target, rs, iters := initTCTest(t)
	r := newRand(target, rs)
	d := target.tcDesc()
	wrapped := 0
	for i := 0; i < iters; i++ {
		tree := tcGenVethTree(r, true)
		m := &tcMut{r: r, d: d, t: tree, maxCalls: TCMaxTreeCalls, vethOK: true}
		if !m.setDev(TCDevIfindex) {
			t.Fatalf("setDev failed")
		}
		if err := tree.Validate(); err != nil {
			t.Fatalf("invalid tree after setDev(lo): %v\n%v", err, tree)
		}
		if tree.Dev != TCDevIfindex || tree.Ifindex != 1 {
			t.Fatalf("bad device %v %v", tree.Dev, tree.Ifindex)
		}
		for _, n := range tree.Nodes() {
			if n.Role == TCQdisc && tcQdiscDefOf(n.Kind).MultiQueue {
				t.Fatalf("multiqueue qdisc %v left on lo:\n%v", n.Kind, tree)
			}
		}
		before := tree.Root
		if !m.switchDev() {
			t.Fatalf("switchDev failed")
		}
		if err := tree.Validate(); err != nil {
			t.Fatalf("invalid tree after switchDev: %v\n%v", err, tree)
		}
		if tree.Dev != TCDevVeth {
			t.Fatalf("switchDev did not move the tree to tc_veth0")
		}
		if before != nil && tree.Root != before {
			wrapped++
		}
	}
	if wrapped == 0 {
		t.Errorf("lo -> tc_veth0 never wrapped the root into a multiqueue qdisc")
	}
}

// TestTCVethMutateRebuild mutates programs of both devices and checks that the rebuilt
// programs are valid and device references stay consistent.
func TestTCVethMutateRebuild(t *testing.T) {
	target, rs, iters := initTCTest(t)
	r := newRand(target, rs)
	ct := tlTestChoiceTable(t, target)
	for i := 0; i < iters; i++ {
		p := target.Generate(rand.NewSource(r.Int63()), RecommendedCalls, ct)
		for j := 0; j < 10; j++ {
			ctx := &mutator{p: p, r: r, ncalls: RecommendedCalls, ct: ct, opts: DefaultMutateOpts}
			op := tcMutateOps[r.Intn(len(tcMutateOps))]
			if j%3 == 0 {
				op = tcMutateOpByName("dev")
			}
			ctx.mutateTCTreeOps(op, tcMutateAttempts)
			if r.bin() {
				ctx.mutateTCTimeline()
			}
			checkTCProg(t, target, p)
			if len(p.Calls) > RecommendedCalls+1 {
				t.Fatalf("too many calls: %v", len(p.Calls))
			}
			l := LiftTCTree(p)
			if err := l.Tree.Validate(); err != nil {
				t.Fatalf("invalid tree: %v", err)
			}
			if l.Tree.Dev == TCDevVeth && len(l.TreeCalls) != 0 && l.DevRes == nil {
				t.Fatalf("tc_veth0 tree without ifindex resource")
			}
			// Timeline tc messages after the tree must target the tree's device.
			if len(l.TreeCalls) == 0 {
				continue
			}
			for _, idx := range l.Timeline {
				if idx < l.TreeCalls[0] {
					continue
				}
				c := p.Calls[idx]
				m := target.tcDesc().parseTCMsg(c)
				if m == nil || m.ifindex == nil || c.Meta.Name != "sendmsg$nl_route_sched" {
					continue
				}
				if l.Tree.Dev == TCDevVeth && m.ifindex.Res == nil && m.ifindex.Val == 1 {
					t.Fatalf("timeline call targets lo in a tc_veth0 program:\n%s", p.Serialize())
				}
			}
		}
	}
}

func tcMutateOpByName(name string) *tcMutateOp {
	for _, op := range tcMutateOps {
		if op.name == name {
			return op
		}
	}
	panic(name)
}
