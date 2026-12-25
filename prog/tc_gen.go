// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

// Random generation of TC trees.

package prog

import (
	"math/rand"
)

// GenerateTCTree generates a random valid TC tree with roughly budget nodes.
func (target *Target) GenerateTCTree(rs rand.Source, budget int) *TCTree {
	if target.tcDesc() == nil {
		return nil
	}
	return newRand(target, rs).generateTCTree(budget)
}

// tcMaxGenAttrs is the max number of top-level attributes in generated options.
const tcMaxGenAttrs = 5

type tcGen struct {
	r       *randGen
	s       *state // scratch state for options generation
	d       *tcDesc
	t       *TCTree
	budget  int // remaining nodes
	filters int // remaining filters
}

func (r *randGen) newTCGen(t *TCTree, budget int) *tcGen {
	return &tcGen{
		r:       r,
		s:       newState(r.target, nil, nil),
		d:       r.target.tcDesc(),
		t:       t,
		budget:  budget,
		filters: TCMaxFilters / 2,
	}
}

const (
	// tcVethPercent is the probability (in percent) that a generated tree is attached
	// to the multiqueue device tc_veth0 (otherwise to lo).
	tcVethPercent = 45
	// tcVethMQRootPercent is the probability (in percent) that the egress root of a
	// generated tc_veth0 tree is a multiqueue qdisc (mq, mqprio, taprio, multiq, cake_mq).
	tcVethMQRootPercent = 30
)

// generateTCTree generates a random valid tree with at most budget nodes
// (budget <= 0 means random size).
func (r *randGen) generateTCTree(budget int) *TCTree {
	return r.generateTCTreeDev(budget, true)
}

// generateTCTreeDev is like generateTCTree; the tree is on lo if allowVeth is not set
// (e.g. the choice table does not enable ioctl$sock_SIOCGIFINDEX_tc).
func (r *randGen) generateTCTreeDev(budget int, allowVeth bool) *TCTree {
	if budget <= 0 {
		budget = 2 + r.biasedRand(TCMaxNodes/2, 3)
	}
	t := r.target.NewTCTree()
	if allowVeth && r.target.tcDesc().ifindexCall != nil && r.Intn(100) < tcVethPercent {
		t.Dev = TCDevVeth
	}
	g := r.newTCGen(t, budget)
	if r.nOutOf(9, 10) {
		t.Root = g.qdisc(tcRootOnly, 0)
	}
	if t.Root == nil || r.nOutOf(1, 3) {
		t.Ingress = g.qdisc(tcIngressOnly, 0)
	}
	t.Relink()
	g.addFilters()
	t.Fix()
	return t
}

// qdisc generates a random qdisc subtree for the placement:
// tcRootOnly - egress root, tcIngressOnly - ingress slot, tcAnywhere - leaf of a class.
func (g *tcGen) qdisc(placement tcPlacement, depth int) *TCNode {
	r := g.r
	// Egress roots of tc_veth0 trees: multiqueue kinds or the rest, with a fixed share.
	mq := 0 // 0 - any, 1 - multiqueue only, -1 - no multiqueue kinds
	if placement == tcRootOnly && g.t.Dev == TCDevVeth {
		mq = -1
		if r.Intn(100) < tcVethMQRootPercent {
			mq = 1
		}
	}
	if def := g.pickQdisc(placement, depth, mq); def != nil {
		return g.qdiscOfKind(def, depth)
	}
	return g.qdiscOfKind(g.pickQdisc(placement, depth, 0), depth)
}

// pickQdisc picks a random qdisc kind for the placement (see qdisc), or nil.
func (g *tcGen) pickQdisc(placement tcPlacement, depth, mq int) *tcQdiscDef {
	r := g.r
	var defs []*tcQdiscDef
	total := 0
	for _, def := range tcQdiscDefs {
		if g.d.qdiscDef(def.Kind) == nil {
			continue
		}
		switch placement {
		case tcIngressOnly:
			if def.Placement != tcIngressOnly {
				continue
			}
		case tcRootOnly:
			if def.Placement == tcIngressOnly {
				continue
			}
		case tcAnywhere:
			if def.Placement != tcAnywhere {
				continue
			}
		}
		if def.Model != tcClassless && def.Model != tcIngressHook && g.budget < 3 && placement != tcIngressOnly {
			continue
		}
		if def.MultiQueue && g.t.Dev != TCDevVeth {
			// lo is not a multiqueue device: these kinds are always rejected.
			continue
		}
		if mq == 1 && !def.MultiQueue || mq == -1 && def.MultiQueue {
			continue
		}
		defs = append(defs, def)
		total += g.weight(def, depth)
	}
	if total == 0 {
		return nil
	}
	v := r.Intn(total)
	for _, d := range defs {
		if v -= g.weight(d, depth); v < 0 {
			return d
		}
	}
	return nil
}

func (g *tcGen) weight(def *tcQdiscDef, depth int) int {
	w := def.Weight * 4
	if depth == 0 && def.Model != tcClassless {
		w *= 2
	}
	return w
}

func (g *tcGen) qdiscOfKind(def *tcQdiscDef, depth int) *TCNode {
	r := g.r
	n := &TCNode{Role: TCQdisc, Kind: def.Kind}
	n.Options = g.options(g.d.qdiscKinds, g.d.qdiscKindIdx[def.Kind], def.Required, def.Forbidden)
	n.Extra = g.extra(g.d.qdiscAttrs, g.d.qdiscKindAttr, def.Placement == tcIngressOnly)
	if g.wantSane() {
		root := depth == 0 && def.Placement != tcIngressOnly
		n.Extra = tcFilterExtra(n.Extra, def.Kind, root)
		g.saneQdisc(n, root)
	}
	g.budget--
	switch def.Model {
	case tcClassful:
		count := 1 + r.Intn(4)
		for i := 0; i < count && g.budget > 0; i++ {
			n.Children = append(n.Children, g.class(n, def, depth+1, 1))
		}
	case tcBands, tcSingle, tcClsactHook:
		maxBands := min(tcMaxPrioBands, max(2, g.budget))
		if def.Kind == "prio" {
			if _, bands := tcPrioBands(n.Options); bands != nil {
				bands.Val = uint64(2 + r.biasedRand(maxBands-1, 5))
			}
		}
		if def.BandsAttr != "" {
			if bands, ok := tcPolicyAttr(n.Options, def.BandsAttr).(*ConstArg); ok {
				bands.Val = uint64(1 + r.biasedRand(maxBands, 5))
			}
		}
		// Fix may adjust priomap only, the number of bands is final now.
		(&tcChecker{t: g.t, d: g.d, fix: true}).fixPrioOptions(n)
		for i := 0; i < tcImplicitClasses(n); i++ {
			cl := &TCNode{Role: TCClass, Kind: def.Kind, Implicit: true}
			g.budget--
			if def.Model != tcClsactHook && g.budget > 0 && r.nOutOf(2, 3) {
				cl.Children = append(cl.Children, g.qdisc(tcAnywhere, depth+2))
			}
			n.Children = append(n.Children, cl)
		}
	}
	return n
}

func (g *tcGen) class(q *TCNode, def *tcQdiscDef, depth, classDepth int) *TCNode {
	r := g.r
	n := &TCNode{Role: TCClass, Kind: def.Kind}
	n.Options = g.options(g.d.classKinds, g.d.classKindIdx[def.Kind], def.ClassRequired, nil)
	if def.Kind == "htb" {
		tcHtbClassFixup(n.Options)
	}
	if r.oneOf(10) {
		n.Extra = g.extra(g.d.classAttrs, g.d.classKindAttr, false)
	}
	if g.wantSane() {
		g.saneClass(n)
	}
	g.budget--
	switch {
	case def.Hierarchical && classDepth < def.MaxDepth && depth < TCMaxDepth-2 && g.budget > 1 && r.oneOf(3):
		count := 1 + r.Intn(3)
		for i := 0; i < count && g.budget > 0; i++ {
			n.Children = append(n.Children, g.class(q, def, depth+1, classDepth+1))
		}
	case g.budget > 0 && depth < TCMaxDepth-1 && r.nOutOf(2, 3):
		n.Children = append(n.Children, g.qdisc(tcAnywhere, depth+1))
	}
	return n
}

// tcHtbClassFixup makes rate/ceil of htb class parameters non-zero (otherwise the kernel
// rejects the class).
func tcHtbClassFixup(opts Arg) {
	arr := tcPolicyArray(opts)
	if arr == nil {
		return
	}
	for _, e := range arr.Inner {
		parms := tcArgField(e, "payload")
		for _, path := range [][]string{{"rate", "rate"}, {"ceil", "rate"}} {
			if v, ok := tcArgField(parms, path...).(*ConstArg); ok && v.Val == 0 {
				v.Val = 1 << 20
			}
		}
	}
}

// options generates a kind options arg (UnionArg of u with index idx).
func (g *tcGen) options(u *UnionType, idx int, required, forbidden []string) Arg {
	arg := MakeUnionArg(u, DirIn, g.generate(u.Fields[idx]), idx)
	if arr := tcPolicyArray(arg); arr != nil {
		policy := arr.Type().(*ArrayType).Elem.(*UnionType)
		// Keep programs reasonably small: at most a few top-level attributes.
		if max := 1 + g.r.biasedRand(tcMaxGenAttrs, 3); len(arr.Inner) > max {
			g.r.Shuffle(len(arr.Inner), func(i, j int) { arr.Inner[i], arr.Inner[j] = arr.Inner[j], arr.Inner[i] })
			arr.Inner = arr.Inner[:max]
		}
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
	}
	tcDetachArg(arg, g.t.Ifindex)
	tcAssignSizes(g.r.target, arg)
	return arg
}

func tcUnionFieldIdx(u *UnionType, name string) int {
	for i, f := range u.Fields {
		if f.Name == name {
			return i
		}
	}
	return -1
}

func (g *tcGen) generate(f Field) Arg {
	r := g.r
	old := r.genDefaultResource
	r.genDefaultResource = true
	arg, _ := r.generateArg(g.s, f.Type, f.Dir(DirIn))
	r.genDefaultResource = old
	tcDetachArg(arg, g.t.Ifindex)
	return arg
}

// extra generates rarely an additional top-level attribute (TCA_RATE, TCA_STAB, ...).
func (g *tcGen) extra(u *UnionType, kindIdx int, blocks bool) []Arg {
	r := g.r
	if !r.oneOf(8) {
		return nil
	}
	var cands []int
	for i, f := range u.Fields {
		if i == kindIdx {
			continue
		}
		if !blocks && (f.Name == "TCA_INGRESS_BLOCK" || f.Name == "TCA_EGRESS_BLOCK") {
			continue
		}
		cands = append(cands, i)
	}
	if len(cands) == 0 {
		return nil
	}
	idx := cands[r.Intn(len(cands))]
	arg := MakeUnionArg(u, DirIn, g.generate(u.Fields[idx]), idx)
	tcAssignSizes(r.target, arg)
	return []Arg{arg}
}

// addFilters attaches random filters to nodes that accept them.
func (g *tcGen) addFilters() {
	r := g.r
	for _, n := range g.t.Nodes() {
		if !n.AcceptsFilters() || g.filters <= 0 || !r.nOutOf(2, 3) {
			continue
		}
		count := 1 + r.biasedRand(3, 3)
		for i := 0; i < count && g.filters > 0; i++ {
			n.Filters = append(n.Filters, g.filter(n, i))
			g.filters--
		}
	}
}

func (g *tcGen) filter(owner *TCNode, index int) *TCFilter {
	r := g.r
	kind := tcPickWeighted(r, tcFilterKinds, g.d.filterKindIdx)
	f := &TCFilter{Kind: kind, Owner: owner}
	f.Options = g.options(g.d.filterKinds, g.d.filterKindIdx[kind], nil, nil)
	acts, _ := tcStripFilterOptions(g.d, kind, f.Options, true)
	tcAssignSizes(r.target, f.Options)
	_ = acts // actions are generated separately below
	if r.oneOf(16) {
		f.Extra = g.extra(g.d.filterAttrs, g.d.filterKindAttr, false)
	}
	ingress := false
	if q := owner.OwnerQdisc(); q != nil && tcQdiscDefOf(q.Kind).Placement == tcIngressOnly {
		ingress = true
	}
	sane := g.wantSane()
	if sane {
		g.saneFilter(f, ingress)
	}
	switch {
	case r.nOutOf(2, 5):
		f.Protocol = tcEthPAll
	case r.nOutOf(2, 3):
		f.Protocol = tcEthPIP
	default:
		protos := []uint16{tcEthPIPv6, tcEthPARP, tcEthP8021Q, uint16(r.Intn(1 << 16))}
		f.Protocol = protos[r.Intn(len(protos))]
	}
	switch kind {
	case "route", "u32", "bpf", "flower":
		// The kernel allocates the handle (route computes it from options).
		if kind != "route" && r.oneOf(4) {
			f.Handle = uint32(index + 1)
		}
	default:
		f.Handle = uint32(index + 1)
	}
	if g.d.filterAct[kind] >= 0 {
		count := r.biasedRand(4, 4)
		for i := 0; i < count; i++ {
			akind, arg := g.action(ingress, sane)
			tcSetConst(tcArgField(arg, "nla_type"), uint64(i+1))
			tcAssignSizes(r.target, arg)
			f.Actions = append(f.Actions, &TCAction{Kind: akind, Arg: arg})
		}
	}
	if q := owner.OwnerQdisc(); q != nil && tcQdiscDefOf(q.Kind).Model != tcClsactHook &&
		g.d.filterClassid[kind] >= 0 && r.nOutOf(3, 4) {
		if classes := q.Classes(); len(classes) != 0 {
			f.Target = classes[r.Intn(len(classes))]
		}
	}
	return f
}

// action generates a random action (tca_actions union arg).
// Actions of sane filters are always sane (a filter is rejected if any of its
// actions is rejected), actions of raw filters are sanitized sometimes.
func (g *tcGen) action(ingress, saneFilter bool) (string, Arg) {
	sane := saneFilter || g.wantSane()
	for {
		kind := tcPickWeighted(g.r, tcActionKinds, g.d.actionKindIdx)
		idx := g.d.actionKindIdx[kind]
		arg := MakeUnionArg(g.d.actions, DirIn, g.generate(g.d.actions.Fields[idx]), idx)
		if !sane || g.saneAction(arg, kind, ingress) {
			tcAssignSizes(g.r.target, arg)
			return kind, arg
		}
	}
}

// tcFilterExtra removes top-level attributes the kernel does not accept for the qdisc.
func tcFilterExtra(extra []Arg, kind string, root bool) []Arg {
	var res []Arg
	for _, e := range extra {
		ua := e.(*UnionArg)
		if tcExtraAllowed(ua.Type().(*UnionType).Fields[ua.Index].Name, kind, root) {
			res = append(res, e)
		}
	}
	return res
}

// tcPickWeighted picks a random key of m (weights) that is present in avail.
func tcPickWeighted(r *randGen, m, avail map[string]int) string {
	var keys []string
	for _, k := range tcSortedKeys(m) {
		if _, ok := avail[k]; ok {
			keys = append(keys, k)
		}
	}
	total := 0
	for _, k := range keys {
		total += m[k]
	}
	v := r.Intn(total)
	for _, k := range keys {
		if v -= m[k]; v < 0 {
			return k
		}
	}
	return keys[0]
}
