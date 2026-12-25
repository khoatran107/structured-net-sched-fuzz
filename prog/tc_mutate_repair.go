// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

// Repair of TC tree elements that the kernel rejected (rejection feedback).
//
// Tree calls are syz_tc_nl calls whose errno says whether the kernel accepted the
// request; the fuzzer records the errnos when a program enters the corpus
// (Call.Result), and LiftTCTree maps them to tree elements (TCLift.Rejected).
// The repair operator works on the topmost rejected elements (descendants of a rejected
// node are rejected because their parent does not exist).

package prog

// repair fixes a tree element the kernel rejected: removes it, regenerates its options
// with the sanitizing generators (tc_sane.go) or changes its kind (qdiscs).
// Returns false if no element is known to be rejected.
func (m *tcMut) repair() bool {
	nodes, filters := m.rejectedRoots()
	if len(nodes)+len(filters) == 0 {
		return false
	}
	if v := m.r.Intn(len(nodes) + len(filters)); v < len(nodes) {
		return m.repairNode(nodes[v])
	}
	return m.repairFilter(filters[m.r.Intn(len(filters))])
}

// rejectedRoots returns the rejected nodes whose ancestors are not rejected (rejected
// implicit classes are represented by their qdisc) and the rejected filters of nodes
// that are not rejected.
func (m *tcMut) rejectedRoots() ([]*TCNode, []*TCFilter) {
	var nodes []*TCNode
	var filters []*TCFilter
	for _, top := range m.t.Tops() {
		var walk func(n *TCNode)
		walk = func(n *TCNode) {
			if m.rejected[n] {
				if n.Implicit {
					n = n.Parent
				}
				if n != nil {
					nodes = append(nodes, n)
				}
				return
			}
			for _, f := range n.Filters {
				if m.rejectedFilters[f] {
					filters = append(filters, f)
				}
			}
			for _, c := range n.Children {
				walk(c)
			}
		}
		walk(top)
	}
	return nodes, filters
}

// forget removes n and its subtree (including filters) from the rejected sets: the
// descendants of a rejected node were rejected because n did not exist, after a repair
// of n their state is unknown.
func (m *tcMut) forget(n *TCNode) {
	for _, x := range tcPreorder(n) {
		delete(m.rejected, x)
		for _, f := range x.Filters {
			delete(m.rejectedFilters, f)
		}
	}
}

func (m *tcMut) repairNode(n *TCNode) bool {
	r, t := m.r, m.t
	def := m.d.qdiscDef(n.Kind)
	if def == nil {
		return false
	}
	var ops []func() bool
	// Remove the node (the class slot gets the default qdisc). The root egress qdisc
	// is removed only if there is an ingress qdisc (the tree must not become empty).
	if n.Parent != nil || n == t.Ingress && t.Root != nil || n == t.Root && t.Ingress != nil {
		ops = append(ops, func() bool {
			switch n {
			case t.Root:
				t.Root = nil
			case t.Ingress:
				t.Ingress = nil
			default:
				tcUnlink(n)
			}
			m.forget(n)
			return m.finish()
		})
	}
	// Regenerate the options with the sanitizing generators.
	resanitize := func() bool {
		g := r.newTCGen(t, 0)
		if n.Role == TCQdisc {
			root := n == t.Root
			m.changeKind(n, def) // regenerates options keeping the children
			n.Extra = tcFilterExtra(n.Extra, n.Kind, root)
			g.saneQdisc(n, root)
		} else {
			n.Options = m.newClass(g, def).Options
			n.Extra = nil
			g.saneClass(n)
		}
		m.forget(n)
		return m.finish()
	}
	ops = append(ops, resanitize, resanitize)
	if n.Role == TCQdisc {
		// Change the kind (e.g. a multiqueue kind on a device that does not support it).
		ops = append(ops, func() bool {
			def1 := m.pickSwapKind(n)
			if def1 == nil {
				return false
			}
			m.changeKind(n, def1)
			if g := r.newTCGen(t, 0); g.wantSane() {
				root := n == t.Root
				n.Extra = tcFilterExtra(n.Extra, n.Kind, root)
				g.saneQdisc(n, root)
			}
			m.forget(n)
			return m.finish()
		})
	}
	return tcRunOps(r, ops)
}

func (m *tcMut) repairFilter(f *TCFilter) bool {
	r, t := m.r, m.t
	owner := f.Owner
	if owner == nil {
		return false
	}
	ingress := false
	if q := owner.OwnerQdisc(); q != nil && tcQdiscDefOf(q.Kind).Placement == tcIngressOnly {
		ingress = true
	}
	ops := []func() bool{
		// Remove the filter.
		func() bool {
			tcRemoveFilter(f)
			delete(m.rejectedFilters, f)
			return m.finish()
		},
		// Sanitize the options and actions (actions that can't be sanitized are dropped).
		func() bool {
			g := r.newTCGen(t, 0)
			g.saneFilter(f, ingress)
			var acts []*TCAction
			for _, a := range f.Actions {
				if g.saneAction(a.Arg, a.Kind, ingress) {
					tcAssignSizes(t.Target, a.Arg)
					acts = append(acts, a)
				}
			}
			f.Actions = acts
			f.Extra = nil
			tcAssignSizes(t.Target, f.Options)
			delete(m.rejectedFilters, f)
			return m.finish()
		},
		// Replace with a new filter of a random kind.
		func() bool {
			for i, x := range owner.Filters {
				if x == f {
					owner.Filters[i] = r.newTCGen(t, 0).filter(owner, i)
					delete(m.rejectedFilters, f)
					return m.finish()
				}
			}
			return false
		},
	}
	return tcRunOps(r, ops)
}
