// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

// TC tree generation/mutation hooks (see tc_tree.go for the model).

package prog

// tcFocusedMaxCalls: in the "auto" mode (Target.TCTreeGenPercent < 0) a choice table
// that enables syz_tc_nl or sendmsg$nl_route_sched and at most this many calls is considered a
// TC-focused configuration, and all generated programs are TC tree programs.
const tcFocusedMaxCalls = 64

// tcTreeGenPercent returns the probability (in percent) that Generate produces
// a TC tree program for the choice table.
func (target *Target) tcTreeGenPercent(ct *ChoiceTable) int {
	pct := target.TCTreeGenPercent
	if pct == 0 || ct == nil {
		return 0
	}
	d := target.tcDesc()
	if d == nil || !d.schedEnabled(ct) || !ct.Generatable(d.socket.ID) {
		return 0
	}
	if pct < 0 {
		if len(ct.calls) <= tcFocusedMaxCalls {
			return 100
		}
		return 0
	}
	return min(pct, 100)
}

// maybeGenerateTCProg returns calls of a lowered random TC tree if the choice table
// enables TC tree generation (see Target.TCTreeGenPercent), nil otherwise.
// The program has at most ncalls calls.
func (r *randGen) maybeGenerateTCProg(s *state, ncalls int) []*Call {
	pct := r.target.tcTreeGenPercent(s.ct)
	if pct == 0 || ncalls < 2 || r.Intn(100) >= pct {
		return nil
	}
	t := r.generateTCTreeDev(0, r.target.tcVethEnabled(s.ct))
	t.Trim(min(ncalls-t.preludeCalls(), TCMaxTreeCalls))
	if t.Empty() {
		return nil
	}
	calls, _ := r.lowerTCTree(s, t, nil, nil)
	return calls
}

// tcVethEnabled returns true if TC trees may be attached to tc_veth0: the descriptions
// have ioctl$sock_SIOCGIFINDEX_tc and the choice table (if any) enables it.
func (target *Target) tcVethEnabled(ct *ChoiceTable) bool {
	d := target.tcDesc()
	return d != nil && d.ifindexCall != nil && (ct == nil || ct.Generatable(d.ifindexCall.ID))
}

// preludeCalls returns the number of calls Lower emits before the tree calls
// (socket$nl_route and, for tc_veth0 trees, ioctl$sock_SIOCGIFINDEX_tc).
func (t *TCTree) preludeCalls() int {
	if t.Dev == TCDevVeth {
		return 2
	}
	return 1
}

// mutateTC does a single structural mutation of the program's TC tree:
// lifts the tree, applies operators from tcMutateOps (chosen by weight, see
// tc_mutate.go) until the tree changes, and rebuilds the program keeping timeline
// calls. If the program has no tree, a new one is generated.
// Timeline mutations are dispatched separately (see mutation.go).
// Returns false if the choice table does not allow the calls the tree is lowered into.
func (ctx *mutator) mutateTC() bool {
	if !ctx.tcCallsEnabled() {
		return false
	}
	return ctx.mutateTCTreeOps(nil, tcMutateAttempts)
}

// tcCallsEnabled returns true if the TC mutators may emit socket$nl_route and
// syz_tc_nl/sendmsg$nl_route_sched calls: the target supports TC trees and the choice
// table (if any) allows generation of these calls.
func (ctx *mutator) tcCallsEnabled() bool {
	d := ctx.p.Target.tcDesc()
	return d != nil && d.schedEnabled(ctx.ct) && (ctx.ct == nil || ctx.ct.Generatable(d.socket.ID))
}

// mutateTCTree regenerates a random subtree of t in place.
func (r *randGen) mutateTCTree(t *TCTree) bool {
	t.Relink()
	nodes := t.Nodes()
	if len(nodes) == 0 {
		t1 := r.generateTCTree(0)
		t.Dev, t.Root, t.Ingress = t1.Dev, t1.Root, t1.Ingress
		t.Relink()
		return true
	}
	depth := make(map[*TCNode]int)
	t.Walk(func(n *TCNode, d int) bool {
		depth[n] = d
		return true
	})
	n := nodes[r.Intn(len(nodes))]
	g := r.newTCGen(t, 1+r.Intn(8))
	var n1 *TCNode
	switch {
	case n.Role == TCQdisc && n == t.Root:
		n1 = g.qdisc(tcRootOnly, 0)
	case n.Role == TCQdisc && n == t.Ingress:
		n1 = g.qdisc(tcIngressOnly, 0)
	case n.Role == TCQdisc:
		n1 = g.qdisc(tcAnywhere, depth[n])
	case n.Implicit:
		if tcQdiscDefOf(n.Kind).Model == tcClsactHook {
			// Hooks have only filters: add a filter.
			n.Filters = append(n.Filters, g.filter(n, len(n.Filters)))
			t.Fix()
			return true
		}
		n.Children = []*TCNode{g.qdisc(tcAnywhere, depth[n]+1)}
		t.Fix()
		return true
	default:
		q := n.OwnerQdisc()
		n1 = g.class(q, tcQdiscDefOf(q.Kind), depth[n], depth[n]-depth[q])
	}
	switch {
	case n == t.Root:
		t.Root = n1
	case n == t.Ingress:
		t.Ingress = n1
	default:
		for i, c := range n.Parent.Children {
			if c == n {
				n.Parent.Children[i] = n1
			}
		}
	}
	t.Relink()
	if r.oneOf(2) {
		g.addFilters()
	}
	t.Fix()
	return true
}
