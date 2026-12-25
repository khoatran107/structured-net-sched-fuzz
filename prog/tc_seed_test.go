// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package prog

import (
	"math/rand"
	"reflect"
	"testing"
)

// TestTCSeedAssembleRoundTrip lowers random trees, serializes the messages into raw
// netlink bytes, decodes and assembles them again, lowers the assembled tree and checks
// that it sends the same messages.
func TestTCSeedAssembleRoundTrip(t *testing.T) {
	target, rs, iters := initTCTest(t)
	same := 0
	for i := 0; i < iters; i++ {
		tree := target.GenerateTCTree(rs, 0)
		p, err := target.LowerTCTree(rs, tree)
		if err != nil {
			t.Fatal(err)
		}
		msgs := tcTestMessages(target, p)
		asm := target.NewTCAssembler(0)
		for _, data := range msgs {
			m, err := target.DecodeTCMsg(data)
			if err != nil {
				t.Fatalf("decode: %v\n%v", err, tree)
			}
			if m.Stats.Penalty != 0 {
				t.Errorf("lossy decoding of a lowered message: %+v", m.Stats)
			}
			if tree.Dev == TCDevVeth {
				// Resource refs are encoded with the resource's value.
				asm.VethIfindex = m.Ifindex
			}
			if err := asm.Add(m); err != nil {
				t.Fatalf("assemble: %v\n%v", err, tree)
			}
		}
		trees := asm.Trees(false)
		if len(trees) != 1 {
			t.Fatalf("assembled %v trees from:\n%v", len(trees), tree)
		}
		// Trees with qfq are moved to tc_veth0 (see TCAssembler.Trees).
		trees[0].Dev = tree.Dev
		p1, err := target.LowerTCTree(rs, trees[0])
		if err != nil {
			t.Fatal(err)
		}
		msgs1 := tcTestMessages(target, p1)
		if !reflect.DeepEqual(msgs, msgs1) {
			t.Logf("tree mismatch:\n%v\nvs\n%v", tree, trees[0])
			continue
		}
		same++
	}
	t.Logf("%v/%v trees reassembled exactly", same, iters)
	if same*100 < iters*95 {
		t.Fatalf("too many mismatches")
	}
}

// tcTestMessages returns raw netlink messages sent by the tree calls of p.
func tcTestMessages(target *Target, p *Prog) [][]byte {
	d := target.tcDesc()
	var res [][]byte
	for _, c := range p.Calls {
		// Tree calls are sendmsg$nl_route_sched or syz_tc_nl (same arguments).
		if len(c.Args) != 3 {
			continue
		}
		ptr, ok := tcArgField(c.Args[1], "vec", "addr").(*PointerArg)
		if !ok || ptr.Res == nil || ptr.Res.Type() != d.msg {
			continue
		}
		res = append(res, EncodeTCArg(ptr.Res.(*UnionArg).Option))
	}
	return res
}

func TestTCSeedCombine(t *testing.T) {
	target, rs, iters := initTCTest(t)
	r := rand.New(rs)
	for i := 0; i < iters; i++ {
		a, b := target.GenerateTCTree(rs, 0), target.GenerateTCTree(rs, 0)
		c := CombineTCTrees(r, a, b)
		if c == nil {
			continue
		}
		if err := c.Validate(); err != nil {
			t.Fatal(err)
		}
		if _, err := target.LowerTCTree(rs, c); err != nil {
			t.Fatal(err)
		}
	}
}

func TestTCSeedActions(t *testing.T) {
	target, rs, _ := initTCTest(t)
	d := target.tcDesc()
	r := newRand(target, rs)
	s := newState(target, target.DefaultChoiceTable(), nil)
	var acts []*TCAction
	for i := 0; i < 3; i++ {
		arg, _ := r.generateArg(s, d.actions, DirIn)
		tcDetachArg(arg, 1)
		acts = append(acts, &TCAction{Kind: tcKindName(d.actions.Fields[arg.(*UnionArg).Index].Type, 0), Arg: arg})
	}
	tree := target.NewTCTree()
	tree.Ifindex = 1
	target.AddTCActionsFilter(tree, acts)
	tree.Fix()
	if err := tree.Validate(); err != nil {
		t.Fatal(err)
	}
	if tree.Ingress == nil || len(tree.Filters()) != 1 {
		t.Fatalf("bad tree:\n%v", tree)
	}
	if _, err := target.LowerTCTree(rs, tree); err != nil {
		t.Fatal(err)
	}
}
