// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

// Structural mutation of TC trees (dimension 1 of the Janus-style 2D fuzzer).
//
// Every operator works on the tree lifted from the program (see tc_lift.go) and
// edits it in place, keeping node identity where possible, so that RebuildTCProg can
// remap handles in timeline calls. Operators return false only if they did not touch
// the tree; after an operator the tree is normalized with Fix/Trim, so it is always
// valid and within the call budget.

package prog

// tcMutateOp is a structural TC tree mutation operator.
type tcMutateOp struct {
	name   string
	weight int
	fn     func(m *tcMut) bool
}

// tcMutateOps is the operator table used by mutateTC.
// Splice/graft (crossover of corpus trees) are the core of the Janus approach and get
// the largest share; parameter mutation is the second most common operator.
var tcMutateOps = []*tcMutateOp{
	// Graft a random piece of a corpus tree (class subtree, qdisc subtree or filter)
	// into a compatible position (add or replace).
	{"splice", 22, (*tcMut).splice},
	// Graft a whole corpus egress tree as an inner qdisc, or wrap the current root
	// under a new classful root (taken from the corpus or generated).
	{"graft", 12, (*tcMut).graft},
	// Mutate typed options of a qdisc/class/filter/action with stock arg mutation.
	{"param", 18, (*tcMut).mutateParams},
	// Regenerate a random subtree in place.
	{"replace", 9, (*tcMut).replace},
	// Remove a subtree/filter/action or collapse a level of the hierarchy.
	{"cut", 8, (*tcMut).cut},
	// Change a qdisc kind keeping children where possible.
	{"kind", 8, (*tcMut).swapKind},
	// Add/move/retarget/duplicate filters, add/remove/reorder actions.
	{"filter", 12, (*tcMut).filterOps},
	// Clone a sibling class subtree or mirror a leaf qdisc into a sibling class.
	{"dup", 5, (*tcMut).duplicate},
	// Add/remove/swap the ingress/clsact qdisc, move filters between egress and ingress.
	{"ingress", 6, (*tcMut).ingressOps},
	// Move the tree between lo and the multiqueue tc_veth0.
	{"dev", 4, (*tcMut).switchDev},
}

// tcRepairOp fixes a tree element that the kernel rejected (see repair). It's chosen with
// weight tcRepairWeight (in addition to tcMutateOps) if the program has recorded call
// results that say that some tree calls were rejected (see TCLift.Rejected).
var tcRepairOp = &tcMutateOp{"repair", tcRepairWeight, (*tcMut).repair}

const tcRepairWeight = 30

// tcAcceptedPercent is the probability (in percent) that a mutation (or timeline op) that
// picks a tree element as a donor or as a target considers only the elements the kernel
// did not reject (if the results are known and there are such elements). Rejected
// material is still used sometimes: error paths matter too.
const tcAcceptedPercent = 80

var tcMutateOpsWeight = func() int {
	total := 0
	for _, op := range tcMutateOps {
		total += op.weight
	}
	return total
}()

// tcMutateAttempts is the number of operators mutateTC tries until the tree changes.
const tcMutateAttempts = 8

// mutateTCTreeOps does a structural mutation of the program's TC tree with operator op
// (or with operators chosen by weight if op is nil), trying up to attempts times until
// the tree changes. Timeline calls are preserved. If the program has no tree,
// a new one is generated.
func (ctx *mutator) mutateTCTreeOps(op *tcMutateOp, attempts int) bool {
	p, r := ctx.p, ctx.r
	d := p.Target.tcDesc()
	if d == nil || ctx.noMutate[d.schedCall(ctx.ct).ID] {
		return false
	}
	l := LiftTCTree(p)
	// Respect the max number of calls in the program.
	maxCalls := ctx.ncalls - len(l.Timeline)
	if l.Sock == nil {
		maxCalls-- // socket$nl_route
	}
	maxCalls = min(maxCalls, TCMaxTreeCalls)
	if maxCalls < 1 {
		return false
	}
	t := l.Tree
	vethOK := p.Target.tcVethEnabled(ctx.ct)
	m := &tcMut{r: r, d: d, t: t, corpus: ctx.corpus, maxCalls: maxCalls, vethOK: vethOK,
		rejected: l.Rejected, rejectedFilters: l.RejectedFilters}
	if t.Empty() {
		t1 := r.generateTCTreeDev(0, vethOK)
		t.Dev, t.Root, t.Ingress = t1.Dev, t1.Root, t1.Ingress
		t.Relink()
		t.Trim(maxCalls)
		if t.Empty() {
			return false
		}
	} else if !m.mutate(op, attempts) {
		return false
	}
	if t.Dev == TCDevVeth && !vethOK {
		// E.g. a splice from a tc_veth0 tree, but the ioctl is not enabled.
		m.setDev(TCDevIfindex)
	}
	if t.Dev == TCDevVeth && l.DevRes == nil {
		// Room for ioctl$sock_SIOCGIFINDEX_tc.
		t.Trim(maxCalls - 1)
		if t.Empty() {
			return false
		}
	}
	rebuildTCProg(r, p, l, t)
	return true
}

// tcMut is the state of a single tree mutation.
type tcMut struct {
	r        *randGen
	d        *tcDesc
	t        *TCTree
	corpus   []*Prog
	maxCalls int
	vethOK   bool // trees may be moved to tc_veth0
	// Nodes/filters of t created by calls the kernel rejected (see TCLift.Rejected),
	// may be nil. Repaired elements are removed from the maps.
	rejected        map[*TCNode]bool
	rejectedFilters map[*TCFilter]bool
}

func (m *tcMut) isRejected(n *TCNode) bool {
	return m.rejected[n]
}

func (m *tcMut) isRejectedFilter(f *TCFilter) bool {
	return m.rejectedFilters[f] || f.Owner != nil && m.rejected[f.Owner]
}

// hasRejected returns true if some element of the tree is known to be rejected.
func (m *tcMut) hasRejected() bool {
	for _, n := range m.t.Nodes() {
		if m.rejected[n] {
			return true
		}
	}
	for _, f := range m.t.Filters() {
		if m.isRejectedFilter(f) {
			return true
		}
	}
	return false
}

// pickNode picks a random node of list (not empty), preferring nodes the kernel accepted.
func (m *tcMut) pickNode(list []*TCNode) *TCNode {
	return tcPickAccepted(m.r, list, m.isRejected, tcAcceptedPercent)
}

// pickFilter picks a random filter of list (not empty), preferring filters the kernel accepted.
func (m *tcMut) pickFilter(list []*TCFilter) *TCFilter {
	return tcPickAccepted(m.r, list, m.isRejectedFilter, tcAcceptedPercent)
}

func (m *tcMut) chooseOp() *tcMutateOp {
	total := tcMutateOpsWeight
	if len(m.rejected)+len(m.rejectedFilters) != 0 && m.hasRejected() {
		total += tcRepairOp.weight
	}
	v := m.r.Intn(total)
	if v >= tcMutateOpsWeight {
		return tcRepairOp
	}
	for _, op := range tcMutateOps {
		if v -= op.weight; v < 0 {
			return op
		}
	}
	return tcMutateOps[0]
}

func (m *tcMut) mutate(op *tcMutateOp, attempts int) bool {
	m.t.Relink()
	before := m.t.String()
	for i := 0; i < attempts; i++ {
		o := op
		if o == nil {
			o = m.chooseOp()
		}
		if !o.fn(m) {
			continue
		}
		m.t.Trim(m.maxCalls)
		if !m.t.Empty() && m.t.String() != before {
			return true
		}
	}
	return false
}

func (m *tcMut) room() int       { return m.maxCalls - m.t.CallCount() }
func (m *tcMut) nodeRoom() int   { return TCMaxNodes - m.t.NodeCount() }
func (m *tcMut) filterRoom() int { return TCMaxFilters - len(m.t.Filters()) }

// finish normalizes the tree after a structural change.
func (m *tcMut) finish() bool {
	m.t.Relink()
	m.t.Fix()
	return true
}

// donor returns a tree for crossover: lifted from a random corpus program,
// or freshly generated if there is no corpus (or no TC programs in it).
// The lift carries the rejected elements of the donor tree (if the corpus program
// has recorded call results).
func (m *tcMut) donor() *TCLift {
	r := m.r
	for i := 0; i < 5 && len(m.corpus) != 0; i++ {
		p := m.corpus[r.Intn(len(m.corpus))]
		if p == nil || p.Target != m.t.Target || !p.hasTCTree() {
			continue
		}
		// Lift from a clone: lifting temporarily touches resource uses of the program,
		// and corpus programs may be shared between goroutines.
		if l := LiftTCTree(p.Clone()); !l.Tree.Empty() {
			return l
		}
	}
	return &TCLift{Tree: r.generateTCTree(0)}
}

// pickDonorNode picks a random node of list (not empty) of donor l, preferring
// nodes the kernel accepted.
func (m *tcMut) pickDonorNode(l *TCLift, list []*TCNode) *TCNode {
	return tcPickAccepted(m.r, list, func(n *TCNode) bool { return l.Rejected[n] }, tcAcceptedPercent)
}

// ---------------------------------------------------------------------------
// Tree helpers.

func tcModelOf(kind string) tcModel {
	if def := tcQdiscDefOf(kind); def != nil {
		return def.Model
	}
	return tcClassless
}

func tcPlacementOf(kind string) tcPlacement {
	if def := tcQdiscDefOf(kind); def != nil {
		return def.Placement
	}
	return tcIngressOnly
}

// tcPreorder returns nodes of the subtree rooted at n in preorder.
func tcPreorder(n *TCNode) []*TCNode {
	var res []*TCNode
	var walk func(n *TCNode)
	walk = func(n *TCNode) {
		res = append(res, n)
		for _, c := range n.Children {
			walk(c)
		}
	}
	walk(n)
	return res
}

// tcSubtreeSize returns the number of calls, nodes and filters of the subtree rooted at n.
func tcSubtreeSize(n *TCNode) (calls, nodes, filters int) {
	for _, x := range tcPreorder(n) {
		nodes++
		if !x.Implicit {
			calls++
		}
		calls += len(x.Filters)
		filters += len(x.Filters)
	}
	return
}

// tcUnlink removes n from the children of its parent.
func tcUnlink(n *TCNode) {
	p := n.Parent
	if p == nil {
		return
	}
	for i, c := range p.Children {
		if c == n {
			p.Children = append(p.Children[:i:i], p.Children[i+1:]...)
			break
		}
	}
	n.Parent = nil
}

// tcReplaceNode replaces old with n (nil means remove) in the tree.
func tcReplaceNode(t *TCTree, old, n *TCNode) {
	switch {
	case old == t.Root:
		t.Root = n
	case old == t.Ingress:
		t.Ingress = n
	case n == nil:
		tcUnlink(old)
	default:
		for i, c := range old.Parent.Children {
			if c == old {
				old.Parent.Children[i] = n
				break
			}
		}
	}
	old.Parent = nil
}

func tcInsertNode(list []*TCNode, i int, n *TCNode) []*TCNode {
	list = append(list, nil)
	copy(list[i+1:], list[i:])
	list[i] = n
	return list
}

func tcInsertFilter(list []*TCFilter, i int, f *TCFilter) []*TCFilter {
	list = append(list, nil)
	copy(list[i+1:], list[i:])
	list[i] = f
	return list
}

func tcRemoveFilter(f *TCFilter) {
	o := f.Owner
	for i, f1 := range o.Filters {
		if f1 == f {
			o.Filters = append(o.Filters[:i:i], o.Filters[i+1:]...)
			return
		}
	}
}

// tcTrimSubtree removes filters and nodes (last in preorder first) from the detached
// subtree rooted at n until it fits into the limits. Parent links in the subtree must
// be valid. Returns false if it's impossible without removing n itself.
func tcTrimSubtree(n *TCNode, maxCalls, maxNodes, maxFilters int) bool {
	for {
		calls, nodes, filters := tcSubtreeSize(n)
		if calls <= maxCalls && nodes <= maxNodes && filters <= maxFilters {
			return true
		}
		all := tcPreorder(n)
		if filters != 0 && (calls > maxCalls || filters > maxFilters) {
			for i := len(all) - 1; i >= 0; i-- {
				if x := all[i]; len(x.Filters) != 0 {
					x.Filters = x.Filters[:len(x.Filters)-1]
					break
				}
			}
			continue
		}
		removed := false
		for i := len(all) - 1; i > 0 && !removed; i-- {
			if x := all[i]; !x.Implicit && x.Parent != nil {
				tcUnlink(x)
				removed = true
			}
		}
		if !removed {
			return false
		}
	}
}

// tcLinkSubtree recomputes Parent/Owner links in the detached subtree rooted at n.
func tcLinkSubtree(n *TCNode) {
	for _, x := range tcPreorder(n) {
		for _, c := range x.Children {
			c.Parent = x
		}
		for _, f := range x.Filters {
			f.Owner = x
		}
	}
}

// fitSubtree trims the detached subtree sub so that it fits into the tree
// in place of replaced (nil if sub is added).
func (m *tcMut) fitSubtree(sub, replaced *TCNode) bool {
	tcLinkSubtree(sub)
	calls, nodes, filters := m.room(), m.nodeRoom(), m.filterRoom()
	if replaced != nil {
		c, n, f := tcSubtreeSize(replaced)
		calls, nodes, filters = calls+c, nodes+n, filters+f
	}
	return tcTrimSubtree(sub, calls, nodes, filters)
}

// tcCloneKeepTargets clones the subtree rooted at n; filter targets inside of the
// subtree are remapped, targets outside of it are kept.
func tcCloneKeepTargets(n *TCNode) *TCNode {
	mp := make(map[*TCNode]*TCNode)
	var filters []*TCFilter
	n1 := cloneTCNode(n, mp, &filters)
	for _, f := range filters {
		if t1, ok := mp[f.Target]; ok && f.Target != nil {
			f.Target = t1
		}
	}
	return n1
}

// tcLeafSlots returns classes in the subtree of n that can hold a leaf qdisc
// (classes without child classes, except clsact hooks).
func tcLeafSlots(n *TCNode, depth int, res []*TCNode) []*TCNode {
	if n.Role == TCClass && tcModelOf(n.Kind) != tcClsactHook && depth < TCMaxDepth-1 &&
		(len(n.Children) == 0 || n.Children[0].Role == TCQdisc) {
		res = append(res, n)
	}
	for _, c := range n.Children {
		res = tcLeafSlots(c, depth+1, res)
	}
	return res
}

func (m *tcMut) leafSlots() []*TCNode {
	var res []*TCNode
	for _, top := range m.t.Tops() {
		res = tcLeafSlots(top, 0, res)
	}
	return res
}

// tcLeafQdiscs returns leaf qdiscs of classes of qdisc q (in preorder).
func tcLeafQdiscs(q *TCNode) []*TCNode {
	var res []*TCNode
	for _, cl := range q.Classes() {
		if len(cl.Children) != 0 && cl.Children[0].Role == TCQdisc {
			res = append(res, cl.Children[0])
		}
	}
	return res
}

func (m *tcMut) filterNodes(top *TCNode) []*TCNode {
	var res []*TCNode
	for _, t := range m.t.Tops() {
		if top != nil && t != top {
			continue
		}
		for _, n := range tcPreorder(t) {
			if n.AcceptsFilters() {
				res = append(res, n)
			}
		}
	}
	return res
}

// retarget sets the classid target of f to a random class of its owner qdisc (or nil).
// f.Owner and parent links must be valid.
func (m *tcMut) retarget(f *TCFilter) {
	f.Target = nil
	if m.d.filterClassid[f.Kind] < 0 || f.Owner == nil {
		return
	}
	q := f.Owner.OwnerQdisc()
	if q == nil || tcModelOf(q.Kind) == tcClsactHook {
		return
	}
	classes := q.Classes()
	if len(classes) == 0 || m.r.oneOf(4) {
		return
	}
	f.Target = m.pickNode(classes)
}

// tcRunOps runs random sub-operations from ops until one of them succeeds
// (sub-operations return false only if they did not change anything).
func tcRunOps(r *randGen, ops []func() bool) bool {
	for i := 0; i < 3 && len(ops) != 0; i++ {
		if ops[r.Intn(len(ops))]() {
			return true
		}
	}
	return false
}

func (m *tcMut) newClass(g *tcGen, def *tcQdiscDef) *TCNode {
	n := &TCNode{Role: TCClass, Kind: def.Kind}
	n.Options = g.options(m.d.classKinds, m.d.classKindIdx[def.Kind], def.ClassRequired, nil)
	if def.Kind == "htb" {
		tcHtbClassFixup(n.Options)
	}
	return n
}

func (m *tcMut) newAction(g *tcGen) *TCAction {
	akind := tcPickWeighted(m.r, tcActionKinds, m.d.actionKindIdx)
	idx := m.d.actionKindIdx[akind]
	arg := MakeUnionArg(m.d.actions, DirIn, g.generate(m.d.actions.Fields[idx]), idx)
	tcAssignSizes(m.t.Target, arg)
	return &TCAction{Kind: akind, Arg: arg}
}

// ---------------------------------------------------------------------------
// Splice / graft.

func (m *tcMut) splice() bool {
	r := m.r
	dl := m.donor()
	donor := dl.Tree
	var classes, qdiscs []*TCNode
	for _, n := range donor.Nodes() {
		switch {
		case n.Role == TCQdisc:
			qdiscs = append(qdiscs, n)
		case !n.Implicit:
			classes = append(classes, n)
		}
	}
	filters := donor.Filters()
	for i := 0; i < 4; i++ {
		switch v := r.Intn(10); {
		case v < 4 && len(classes) != 0:
			if m.graftClass(m.pickDonorNode(dl, classes)) {
				return true
			}
		case v < 8 && len(qdiscs) != 0:
			if m.graftQdisc(m.pickDonorNode(dl, qdiscs), true) {
				return true
			}
		case v >= 8 && len(filters) != 0:
			f := tcPickAccepted(r, filters, dl.rejectedFilter, tcAcceptedPercent)
			if m.graftFilter(f) {
				return true
			}
		}
	}
	return false
}

// graftClass grafts a copy of class subtree c (of another tree) under a qdisc/class of
// the same kind, or in place of a class of the same kind. If there are no compatible
// positions, grafts the class's leaf qdisc subtree instead.
func (m *tcMut) graftClass(c *TCNode) bool {
	r := m.r
	def := m.d.qdiscDef(c.Kind)
	if def == nil || def.Model != tcClassful {
		return false
	}
	var parents, victims []*TCNode
	m.t.Walk(func(n *TCNode, _ int) bool {
		if n.Kind != c.Kind {
			return true
		}
		switch {
		case n.Role == TCQdisc:
			if len(n.Children) < tcMaxChildren {
				parents = append(parents, n)
			}
		case !n.Implicit:
			victims = append(victims, n)
			if def.Hierarchical && len(n.Children) < tcMaxChildren &&
				(len(n.Children) == 0 || n.Children[0].Role == TCClass) {
				parents = append(parents, n)
			}
		}
		return true
	})
	if len(parents)+len(victims) == 0 {
		// Incompatible kinds (e.g. htb class into drr qdisc): graft the leaf qdisc.
		for _, x := range tcPreorder(c) {
			if x.Role == TCQdisc {
				return m.graftQdisc(x, false)
			}
		}
		return false
	}
	sub := c.CloneSubtree()
	if idx := r.Intn(len(parents) + len(victims)); idx < len(parents) {
		p := parents[idx]
		if !m.fitSubtree(sub, nil) {
			return false
		}
		p.Children = tcInsertNode(p.Children, r.Intn(len(p.Children)+1), sub)
	} else {
		v := victims[idx-len(parents)]
		if !m.fitSubtree(sub, v) {
			return false
		}
		tcReplaceNode(m.t, v, sub)
	}
	return m.finish()
}

// graftQdisc grafts a copy of qdisc subtree q (of another tree) into a compatible
// position: the ingress slot, the root slot (if allowTop) or a leaf slot of a class.
func (m *tcMut) graftQdisc(q *TCNode, allowTop bool) bool {
	r := m.r
	def := m.d.qdiscDef(q.Kind)
	if def == nil {
		return false
	}
	sub := q.CloneSubtree()
	switch def.Placement {
	case tcIngressOnly:
		if !m.fitSubtree(sub, m.t.Ingress) {
			return false
		}
		m.t.Ingress = sub
	case tcRootOnly:
		return m.setRoot(sub)
	default:
		slots := m.leafSlots()
		if len(slots) == 0 || m.t.Root == nil || allowTop && r.oneOf(len(slots)+1) {
			if !allowTop && m.t.Root != nil {
				return false
			}
			return m.setRoot(sub)
		}
		slot := slots[r.Intn(len(slots))]
		var old *TCNode
		if len(slot.Children) != 0 {
			old = slot.Children[0]
		}
		if !m.fitSubtree(sub, old) {
			return false
		}
		slot.Children = []*TCNode{sub}
	}
	return m.finish()
}

// setRoot makes sub the egress root; sometimes keeps the old root as an inner qdisc.
func (m *tcMut) setRoot(sub *TCNode) bool {
	if m.r.bin() && m.wrapRoot(sub) {
		return true
	}
	if !m.fitSubtree(sub, m.t.Root) {
		return false
	}
	m.t.Root = sub
	return m.finish()
}

// wrapRoot makes the detached qdisc subtree newRoot the egress root and places the old
// root as the leaf qdisc of one of its classes.
func (m *tcMut) wrapRoot(newRoot *TCNode) bool {
	old := m.t.Root
	if old == nil || tcPlacementOf(old.Kind) != tcAnywhere || tcPlacementOf(newRoot.Kind) == tcIngressOnly ||
		len(tcLeafSlots(newRoot, 0, nil)) == 0 {
		return false
	}
	if !m.fitSubtree(newRoot, nil) {
		return false
	}
	slots := tcLeafSlots(newRoot, 0, nil)
	if len(slots) == 0 {
		return false
	}
	slot := slots[m.r.Intn(len(slots))]
	slot.Children = []*TCNode{old}
	m.t.Root = newRoot
	return m.finish()
}

func (m *tcMut) graftFilter(f *TCFilter) bool {
	r := m.r
	nodes := m.filterNodes(nil)
	if len(nodes) == 0 {
		return false
	}
	n := m.pickNode(nodes)
	f1 := f.Clone()
	f1.Owner = n
	if len(n.Filters) != 0 && r.oneOf(3) {
		n.Filters[r.Intn(len(n.Filters))] = f1
	} else {
		if m.room() < 1 || m.filterRoom() < 1 {
			return false
		}
		n.Filters = tcInsertFilter(n.Filters, r.Intn(len(n.Filters)+1), f1)
	}
	m.retarget(f1)
	return m.finish()
}

// graft places a corpus egress tree as an inner qdisc of this tree,
// or wraps the current root under a new classful root.
func (m *tcMut) graft() bool {
	r := m.r
	dl := m.donor()
	donor := dl.Tree
	// Avoid rejected donor material (most of the time): a rejected root means
	// the whole donor tree did not exist.
	avoid := func(n *TCNode) bool {
		return dl.Rejected[n] && r.Intn(100) < tcAcceptedPercent
	}
	if r.bin() && len(m.leafSlots()) != 0 {
		q := donor.Root
		if q == nil || tcPlacementOf(q.Kind) != tcAnywhere || avoid(q) {
			// E.g. mq root: take the first inner qdisc.
			q = nil
			for _, n := range donor.Nodes() {
				if n.Role == TCQdisc && tcPlacementOf(n.Kind) == tcAnywhere && !dl.Rejected[n] {
					q = n
					break
				}
			}
		}
		if q != nil && m.graftQdisc(q, false) {
			return true
		}
	}
	var newRoot *TCNode
	if donor.Root != nil && len(tcLeafSlots(donor.Root, 0, nil)) != 0 && r.bin() && !avoid(donor.Root) {
		newRoot = donor.Root.CloneSubtree()
	} else {
		newRoot = m.genWrapper()
	}
	if newRoot == nil {
		return false
	}
	if m.t.Root == nil {
		if !m.fitSubtree(newRoot, nil) {
			return false
		}
		m.t.Root = newRoot
		return m.finish()
	}
	return m.wrapRoot(newRoot)
}

// genWrapper generates a small egress root qdisc that has classes.
func (m *tcMut) genWrapper() *TCNode {
	for i := 0; i < 10; i++ {
		g := m.r.newTCGen(m.t, 3+m.r.Intn(6))
		n := g.qdisc(tcRootOnly, 0)
		if len(tcLeafSlots(n, 0, nil)) != 0 {
			tcLinkSubtree(n)
			return n
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// Replace / cut.

func (m *tcMut) replace() bool {
	return m.r.mutateTCTree(m.t)
}

func (m *tcMut) cut() bool {
	r, t := m.r, m.t
	var leafQdiscs, classes []*TCNode
	for _, n := range t.Nodes() {
		switch {
		case n.Role == TCQdisc && n.Parent != nil:
			leafQdiscs = append(leafQdiscs, n)
		case n.Role == TCClass && !n.Implicit:
			classes = append(classes, n)
		}
	}
	filters := t.Filters()
	var actFilters []*TCFilter
	for _, f := range filters {
		if len(f.Actions) != 0 {
			actFilters = append(actFilters, f)
		}
	}
	var ops []func() bool
	if len(leafQdiscs) != 0 {
		// Remove a leaf qdisc (the class gets the default qdisc).
		ops = append(ops, func() bool {
			tcUnlink(leafQdiscs[r.Intn(len(leafQdiscs))])
			return m.finish()
		})
		// Collapse: a leaf qdisc replaces its ancestor qdisc.
		ops = append(ops, func() bool {
			q := leafQdiscs[r.Intn(len(leafQdiscs))]
			anc := q.Parent.OwnerQdisc()
			if anc == nil || anc == t.Ingress {
				return false
			}
			tcUnlink(q)
			tcReplaceNode(t, anc, q)
			return m.finish()
		})
	}
	if len(classes) != 0 {
		ops = append(ops, func() bool {
			tcUnlink(classes[r.Intn(len(classes))])
			return m.finish()
		})
	}
	if len(filters) != 0 {
		ops = append(ops, func() bool {
			tcRemoveFilter(filters[r.Intn(len(filters))])
			return m.finish()
		})
	}
	if len(actFilters) != 0 {
		ops = append(ops, func() bool {
			f := actFilters[r.Intn(len(actFilters))]
			i := r.Intn(len(f.Actions))
			f.Actions = append(f.Actions[:i:i], f.Actions[i+1:]...)
			return m.finish()
		})
	}
	if t.Root != nil && t.Ingress != nil {
		ops = append(ops, func() bool {
			if r.bin() {
				t.Root = nil
			} else {
				t.Ingress = nil
			}
			return m.finish()
		})
	}
	if len(ops) == 0 {
		return false
	}
	return tcRunOps(r, ops)
}

// ---------------------------------------------------------------------------
// Kind swap.

func tcFamily(model tcModel) int {
	switch model {
	case tcClassful:
		return 0
	case tcBands, tcSingle:
		return 1
	case tcIngressHook, tcClsactHook:
		return 2
	}
	return 3
}

func (m *tcMut) swapKind() bool {
	var qdiscs []*TCNode
	for _, n := range m.t.Nodes() {
		if n.Role == TCQdisc {
			qdiscs = append(qdiscs, n)
		}
	}
	if len(qdiscs) == 0 {
		return false
	}
	n := qdiscs[m.r.Intn(len(qdiscs))]
	def := m.pickSwapKind(n)
	if def == nil {
		return false
	}
	m.changeKind(n, def)
	return m.finish()
}

// pickSwapKind picks a new kind for qdisc n compatible with its position,
// preferring kinds of the same family (that keep the children).
func (m *tcMut) pickSwapKind(n *TCNode) *tcQdiscDef {
	r := m.r
	family := tcFamily(tcModelOf(n.Kind))
	var all, same []*tcQdiscDef
	for _, def := range tcQdiscDefs {
		if def.Kind == n.Kind || m.d.qdiscDef(def.Kind) == nil {
			continue
		}
		switch {
		case n == m.t.Ingress:
			if def.Placement != tcIngressOnly {
				continue
			}
		case n == m.t.Root:
			if def.Placement == tcIngressOnly {
				continue
			}
		default:
			if def.Placement != tcAnywhere {
				continue
			}
		}
		if def.MultiQueue && m.t.Dev != TCDevVeth {
			continue
		}
		all = append(all, def)
		if tcFamily(def.Model) == family {
			same = append(same, def)
		}
	}
	cands := all
	if len(same) != 0 && r.nOutOf(2, 3) {
		cands = same
	}
	total := 0
	for _, def := range cands {
		total += def.Weight
	}
	if total == 0 {
		return nil
	}
	v := r.Intn(total)
	for _, def := range cands {
		if v -= def.Weight; v < 0 {
			return def
		}
	}
	return nil
}

// changeKind changes the kind of qdisc n to def regenerating options and keeping
// children (classes or leaf qdiscs) where the new kind supports them.
func (m *tcMut) changeKind(n *TCNode, def *tcQdiscDef) {
	r := m.r
	oldDef := tcQdiscDefOf(n.Kind)
	g := r.newTCGen(m.t, 0)
	leaves := tcLeafQdiscs(n)
	oldClasses := n.Classes()
	var hookFilters []*TCFilter
	if oldDef.Model == tcClsactHook {
		for _, c := range n.Children {
			hookFilters = append(hookFilters, c.Filters...)
		}
	}
	n.Kind = def.Kind
	n.Options = g.options(m.d.qdiscKinds, m.d.qdiscKindIdx[def.Kind], def.Required, def.Forbidden)
	if def.MultiQueue && g.wantSane() {
		// Raw mqprio/taprio options are practically never accepted.
		g.saneQdisc(n, n.Parent == nil)
	}
	switch def.Model {
	case tcClassless, tcIngressHook:
		n.Children = nil
		if def.Model == tcIngressHook {
			n.Filters = append(n.Filters, hookFilters...)
		}
	case tcClassful:
		if oldDef.Model == tcClassful {
			// Keep the classes, regenerate their options.
			for _, cl := range oldClasses {
				cl.Kind = def.Kind
				cl.Options = m.newClass(g, def).Options
			}
			if !def.Hierarchical {
				// Flatten: keep classes without child classes.
				var flat []*TCNode
				for _, cl := range oldClasses {
					if (len(cl.Children) == 0 || cl.Children[0].Role == TCQdisc) && len(flat) < tcMaxChildren {
						flat = append(flat, cl)
					}
				}
				n.Children = flat
			}
			break
		}
		n.Children = nil
		count := min(max(len(leaves), 1+r.Intn(2)), tcMaxChildren)
		for i := 0; i < count; i++ {
			cl := m.newClass(g, def)
			if i < len(leaves) {
				cl.Children = []*TCNode{leaves[i]}
			}
			n.Children = append(n.Children, cl)
		}
	case tcBands, tcSingle, tcClsactHook:
		if len(leaves) != 0 && r.bin() {
			// Make the number of bands match the number of kept leaves.
			if def.Kind == "prio" {
				if _, bands := tcPrioBands(n.Options); bands != nil {
					bands.Val = uint64(min(max(len(leaves), 2), tcMaxPrioBands))
				}
			}
			if def.BandsAttr != "" {
				if bands, ok := tcPolicyAttr(n.Options, def.BandsAttr).(*ConstArg); ok {
					bands.Val = uint64(min(len(leaves), tcMaxPrioBands))
				}
			}
			(&tcChecker{t: m.t, d: m.d, fix: true}).fixPrioOptions(n)
		}
		n.Children = nil
		for i := 0; i < tcImplicitClasses(n); i++ {
			cl := &TCNode{Role: TCClass, Kind: def.Kind, Implicit: true}
			if def.Model == tcClsactHook {
				if i == 0 && oldDef.Model == tcIngressHook {
					cl.Filters, n.Filters = n.Filters, nil
				}
			} else if i < len(leaves) {
				cl.Children = []*TCNode{leaves[i]}
			}
			n.Children = append(n.Children, cl)
		}
	}
	m.t.Relink()
	classes := make(map[*TCNode]bool)
	for _, cl := range n.Classes() {
		classes[cl] = true
	}
	for _, f := range n.Filters {
		if f.Target != nil && !classes[f.Target] {
			m.retarget(f)
		}
	}
	for _, cl := range n.Classes() {
		for _, f := range cl.Filters {
			if f.Target != nil && !classes[f.Target] {
				m.retarget(f)
			}
		}
	}
}

// ---------------------------------------------------------------------------
// Parameter mutation.

func (m *tcMut) mutateParams() bool {
	r, t := m.r, m.t
	type target struct {
		weight int
		fn     func() bool
	}
	var targets []target
	add := func(w int, fn func() bool) {
		targets = append(targets, target{w, fn})
	}
	for _, n := range t.Nodes() {
		if n.Implicit {
			continue
		}
		n := n
		def := tcQdiscDefOf(n.Kind)
		if n.Role == TCQdisc {
			add(6, func() bool {
				if !m.mutateArgTree(n.Options) {
					return false
				}
				m.ensureAttrs(n.Options, def.Required, def.Forbidden)
				return true
			})
		} else {
			add(4, func() bool {
				if n.Options == nil || r.oneOf(10) {
					n.Options = m.newClass(r.newTCGen(t, 0), def).Options
				} else if !m.mutateArgTree(n.Options) {
					return false
				}
				m.ensureAttrs(n.Options, def.ClassRequired, nil)
				if def.Kind == "htb" {
					tcHtbClassFixup(n.Options)
				}
				return true
			})
		}
		for _, e := range n.Extra {
			e := e
			add(1, func() bool { return m.mutateArgTree(e) })
		}
	}
	for _, f := range t.Filters() {
		f := f
		add(4, func() bool { return m.mutateArgTree(f.Options) })
		add(1, func() bool { return m.mutateFilterHeader(f) })
		for _, e := range f.Extra {
			e := e
			add(1, func() bool { return m.mutateArgTree(e) })
		}
		for _, a := range f.Actions {
			a := a
			add(3, func() bool { return m.mutateArgTree(a.Arg) })
		}
	}
	total := 0
	for _, tg := range targets {
		total += tg.weight
	}
	for attempt := 0; attempt < 3 && total != 0; attempt++ {
		v := r.Intn(total)
		for _, tg := range targets {
			if v -= tg.weight; v < 0 {
				if tg.fn() {
					return m.finish()
				}
				break
			}
		}
	}
	return false
}

// mutateArgTree mutates sub-args of a detached arg tree (kind options, action, extra
// attribute) with the stock argument mutation; the root arg itself (union selecting
// the kind/attribute) is not changed.
func (m *tcMut) mutateArgTree(root Arg) bool {
	if root == nil {
		return false
	}
	r := m.r
	target := m.t.Target
	old := r.genDefaultResource
	r.genDefaultResource = true
	defer func() { r.genDefaultResource = old }()
	s := newState(target, nil, nil)
	changed := false
	for iter := 0; iter < 10; iter++ {
		// Sizes are recomputed anyway, don't waste mutations on them.
		ma := &mutationArgs{target: target, ignoreLengths: true}
		ForeachSubArg(root, func(a Arg, actx *ArgCtx) {
			if a != root {
				ma.collectArg(a, actx)
			}
		})
		if len(ma.args) == 0 {
			break
		}
		arg, actx := ma.chooseArg(r.Rand)
		updateSizes := true
		if _, ok := target.mutateArg(r, s, arg, actx, &updateSizes); ok {
			changed = true
			if r.nOutOf(2, 3) {
				break
			}
		}
	}
	tcDetachArg(root, m.t.Ifindex)
	tcAssignSizes(target, root)
	return changed
}

// ensureAttrs makes sure that kind options contain required attributes and don't
// contain forbidden ones (otherwise the kernel rejects the object right away).
func (m *tcMut) ensureAttrs(opts Arg, required, forbidden []string) {
	arr := tcPolicyArray(opts)
	if arr == nil || len(required)+len(forbidden) == 0 {
		return
	}
	policy := arr.Type().(*ArrayType).Elem.(*UnionType)
	for _, name := range forbidden {
		fi := tcUnionFieldIdx(policy, name)
		var keep []Arg
		for _, e := range arr.Inner {
			if e.(*UnionArg).Index != fi {
				keep = append(keep, e)
			}
		}
		arr.Inner = keep
	}
	g := m.r.newTCGen(m.t, 0)
	for _, name := range required {
		fi := tcUnionFieldIdx(policy, name)
		if fi < 0 {
			continue
		}
		found := false
		for _, e := range arr.Inner {
			if e.(*UnionArg).Index == fi {
				found = true
			}
		}
		if !found {
			arr.Inner = append(arr.Inner, MakeUnionArg(policy, DirIn, g.generate(policy.Fields[fi]), fi))
		}
	}
	tcAssignSizes(m.t.Target, opts)
}

func (m *tcMut) mutateFilterHeader(f *TCFilter) bool {
	r := m.r
	if r.bin() {
		protos := []uint16{tcEthPAll, tcEthPIP, tcEthPIPv6, tcEthPARP, tcEthP8021Q, uint16(r.Intn(1 << 16))}
		f.Protocol = protos[r.Intn(len(protos))]
	} else {
		switch r.Intn(3) {
		case 0:
			f.Handle = 0
		case 1:
			f.Handle = uint32(1 + r.Intn(16))
		default:
			f.Handle = uint32(r.Int63())
		}
	}
	return true
}

// ---------------------------------------------------------------------------
// Filter operations.

func (m *tcMut) filterOps() bool {
	r, t := m.r, m.t
	filters := t.Filters()
	nodes := m.filterNodes(nil)
	var ops []func() bool
	if len(nodes) != 0 && m.room() > 0 && m.filterRoom() > 0 {
		// Add a new filter.
		ops = append(ops, func() bool {
			n := m.pickNode(nodes)
			f := r.newTCGen(t, 0).filter(n, len(n.Filters))
			n.Filters = append(n.Filters, f)
			return m.finish()
		})
	}
	if len(filters) != 0 && len(nodes) > 1 {
		// Move a filter to another node.
		ops = append(ops, func() bool {
			f := filters[r.Intn(len(filters))]
			n := m.pickNode(nodes)
			if n == f.Owner {
				return false
			}
			oldQdisc := f.Owner.OwnerQdisc()
			tcRemoveFilter(f)
			f.Owner = n
			n.Filters = tcInsertFilter(n.Filters, r.Intn(len(n.Filters)+1), f)
			if n.OwnerQdisc() != oldQdisc || r.oneOf(3) {
				m.retarget(f)
			}
			return m.finish()
		})
	}
	if len(filters) != 0 {
		// Retarget a filter to another class.
		ops = append(ops, func() bool {
			f := filters[r.Intn(len(filters))]
			old := f.Target
			m.retarget(f)
			return f.Target != old && m.finish()
		})
		// Add an action (new or copied from another filter).
		ops = append(ops, func() bool {
			f := filters[r.Intn(len(filters))]
			if m.d.filterAct[f.Kind] < 0 || len(f.Actions) >= TCMaxActions {
				return false
			}
			var a *TCAction
			if src := m.pickFilter(filters); len(src.Actions) != 0 && r.oneOf(3) {
				a0 := src.Actions[r.Intn(len(src.Actions))]
				a = &TCAction{Kind: a0.Kind, Arg: CloneArg(a0.Arg)}
			} else {
				a = m.newAction(r.newTCGen(t, 0))
			}
			i := r.Intn(len(f.Actions) + 1)
			f.Actions = append(f.Actions, nil)
			copy(f.Actions[i+1:], f.Actions[i:])
			f.Actions[i] = a
			return m.finish()
		})
		// Remove/replace an action.
		ops = append(ops, func() bool {
			f := filters[r.Intn(len(filters))]
			if len(f.Actions) == 0 {
				return false
			}
			i := r.Intn(len(f.Actions))
			if r.bin() {
				f.Actions[i] = m.newAction(r.newTCGen(t, 0))
			} else {
				f.Actions = append(f.Actions[:i:i], f.Actions[i+1:]...)
			}
			return m.finish()
		})
		// Reorder actions.
		ops = append(ops, func() bool {
			f := filters[r.Intn(len(filters))]
			if len(f.Actions) < 2 {
				return false
			}
			i := r.Intn(len(f.Actions))
			j := (i + 1 + r.Intn(len(f.Actions)-1)) % len(f.Actions)
			f.Actions[i], f.Actions[j] = f.Actions[j], f.Actions[i]
			return m.finish()
		})
		// Reorder filters of a node (changes priorities).
		ops = append(ops, func() bool {
			o := filters[r.Intn(len(filters))].Owner
			if len(o.Filters) < 2 {
				return false
			}
			i := r.Intn(len(o.Filters))
			j := (i + 1 + r.Intn(len(o.Filters)-1)) % len(o.Filters)
			o.Filters[i], o.Filters[j] = o.Filters[j], o.Filters[i]
			return m.finish()
		})
		if m.room() > 0 && m.filterRoom() > 0 {
			// Duplicate a filter with a different handle.
			ops = append(ops, func() bool {
				f := filters[r.Intn(len(filters))]
				f1 := f.Clone()
				if f.Handle != 0 || r.bin() {
					f1.Handle = f.Handle + 1 + uint32(r.Intn(4))
				}
				o := f.Owner
				for i, x := range o.Filters {
					if x == f {
						o.Filters = tcInsertFilter(o.Filters, i+1, f1)
						break
					}
				}
				return m.finish()
			})
		}
	}
	if len(ops) == 0 {
		return false
	}
	return tcRunOps(r, ops)
}

// ---------------------------------------------------------------------------
// Duplicate / mirror.

func (m *tcMut) duplicate() bool {
	r, t := m.r, m.t
	var classes, leaves []*TCNode
	for _, n := range t.Nodes() {
		switch {
		case n.Role == TCClass && !n.Implicit && n.Parent != nil && len(n.Parent.Children) < tcMaxChildren:
			classes = append(classes, n)
		case n.Role == TCQdisc && n.Parent != nil && n.Parent.Parent != nil:
			leaves = append(leaves, n)
		}
	}
	var ops []func() bool
	if len(classes) != 0 {
		// Clone a class subtree as a new sibling.
		ops = append(ops, func() bool {
			c := m.pickNode(classes)
			sub := tcCloneKeepTargets(c)
			if !m.fitSubtree(sub, nil) {
				return false
			}
			p := c.Parent
			for i, x := range p.Children {
				if x == c {
					p.Children = tcInsertNode(p.Children, i+1, sub)
					break
				}
			}
			return m.finish()
		})
	}
	if t.Root != nil && tcPlacementOf(t.Root.Kind) == tcAnywhere {
		leaves = append(leaves, t.Root)
	}
	if len(leaves) != 0 {
		// Mirror a qdisc subtree into another leaf slot (preferably a sibling class).
		ops = append(ops, func() bool {
			q := leaves[r.Intn(len(leaves))]
			var siblings, others []*TCNode
			for _, s := range m.leafSlots() {
				switch {
				case s == q.Parent:
				case q.Parent != nil && s.Parent == q.Parent.Parent:
					siblings = append(siblings, s)
				default:
					others = append(others, s)
				}
			}
			slots := others
			if len(siblings) != 0 && (len(others) == 0 || r.nOutOf(2, 3)) {
				slots = siblings
			}
			if len(slots) == 0 {
				return false
			}
			slot := slots[r.Intn(len(slots))]
			var old *TCNode
			if len(slot.Children) != 0 {
				old = slot.Children[0]
			}
			sub := q.CloneSubtree()
			if !m.fitSubtree(sub, old) {
				return false
			}
			slot.Children = []*TCNode{sub}
			return m.finish()
		})
	}
	if len(ops) == 0 {
		return false
	}
	return tcRunOps(r, ops)
}

// ---------------------------------------------------------------------------
// Ingress operations.

func (m *tcMut) ingressOps() bool {
	r, t := m.r, m.t
	var ops []func() bool
	if t.Ingress == nil {
		// Add an ingress/clsact qdisc with filters.
		ops = append(ops, func() bool {
			g := r.newTCGen(t, 3)
			q := g.qdisc(tcIngressOnly, 0)
			if !m.fitSubtree(q, nil) {
				return false
			}
			t.Ingress = q
			t.Relink()
			nodes := m.filterNodes(q)
			for i := r.Intn(3); i >= 0 && len(nodes) != 0 && m.room() > 0 && m.filterRoom() > 0; i-- {
				n := m.pickNode(nodes)
				n.Filters = append(n.Filters, g.filter(n, len(n.Filters)))
			}
			return m.finish()
		})
	} else {
		if t.Root != nil {
			ops = append(ops, func() bool {
				t.Ingress = nil
				return m.finish()
			})
		}
		// ingress <-> clsact.
		ops = append(ops, func() bool {
			def := m.pickSwapKind(t.Ingress)
			if def == nil {
				return false
			}
			m.changeKind(t.Ingress, def)
			return m.finish()
		})
	}
	if t.Root == nil {
		ops = append(ops, func() bool {
			q := r.newTCGen(t, 1+r.Intn(6)).qdisc(tcRootOnly, 0)
			if !m.fitSubtree(q, nil) {
				return false
			}
			t.Root = q
			return m.finish()
		})
	}
	if t.Root != nil && t.Ingress != nil {
		// Move a filter between egress and ingress.
		ops = append(ops, func() bool {
			from, to := t.Root, t.Ingress
			if r.bin() {
				from, to = to, from
			}
			var filters []*TCFilter
			for _, n := range tcPreorder(from) {
				filters = append(filters, n.Filters...)
			}
			nodes := m.filterNodes(to)
			if len(filters) == 0 || len(nodes) == 0 {
				return false
			}
			f := filters[r.Intn(len(filters))]
			n := m.pickNode(nodes)
			tcRemoveFilter(f)
			f.Owner = n
			n.Filters = tcInsertFilter(n.Filters, r.Intn(len(n.Filters)+1), f)
			m.retarget(f)
			return m.finish()
		})
	}
	return tcRunOps(r, ops)
}

// ---------------------------------------------------------------------------
// Device.

// switchDev moves the tree to the other device (see setDev).
func (m *tcMut) switchDev() bool {
	if m.t.Dev == TCDevVeth {
		return m.setDev(TCDevIfindex)
	}
	if !m.vethOK {
		return false
	}
	return m.setDev(TCDevVeth)
}

// setDev moves the tree to device dev. lo -> tc_veth0 keeps the tree (tc_veth0 accepts
// all kinds) and sometimes places the old root under a queue of a new mq/mqprio/taprio
// root; tc_veth0 -> lo replaces multiqueue qdiscs: mq/mqprio/taprio/multiq become prio
// (keeping the queue qdiscs as bands), cake_mq becomes cake.
func (m *tcMut) setDev(dev TCDev) bool {
	t := m.t
	if dev == TCDevVeth {
		t.Dev = TCDevVeth
		if t.Root != nil && m.r.bin() {
			if root := m.genMQRoot(); root != nil && m.wrapRoot(root) {
				return true
			}
		}
		return m.finish()
	}
	t.Relink()
	for i := 0; i < TCMaxNodes; i++ {
		var mq *TCNode
		for _, n := range t.Nodes() {
			if n.Role == TCQdisc && tcQdiscDefOf(n.Kind).MultiQueue {
				mq = n
				break
			}
		}
		if mq == nil {
			break
		}
		kind := "prio"
		if mq.Kind == "cake_mq" {
			kind = "cake"
		}
		if def := m.d.qdiscDef(kind); def != nil {
			m.changeKind(mq, def)
		} else if mq == t.Root {
			t.Root = nil
		} else {
			tcUnlink(mq)
		}
		t.Relink()
	}
	t.Dev, t.Ifindex = TCDevIfindex, 1
	return m.finish()
}

// genMQRoot generates a detached mq/mqprio/taprio qdisc without queue qdiscs.
func (m *tcMut) genMQRoot() *TCNode {
	var defs []*tcQdiscDef
	for _, kind := range []string{"mq", "mqprio", "taprio"} {
		if def := m.d.qdiscDef(kind); def != nil {
			defs = append(defs, def)
		}
	}
	if len(defs) == 0 {
		return nil
	}
	g := m.r.newTCGen(m.t, 1) // no budget for queue qdiscs
	n := g.qdiscOfKind(defs[m.r.Intn(len(defs))], 0)
	tcLinkSubtree(n)
	return n
}
