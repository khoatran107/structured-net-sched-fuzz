// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

// TC tree lifter: recovers a TCTree from syz_tc_nl/sendmsg$nl_route_sched calls of a program.

package prog

import (
	"math"
	"math/rand"
	"sort"
)

// TCLift is the result of lifting a TC tree from a program.
type TCLift struct {
	// Tree recovered from the program (never nil, may be empty).
	Tree *TCTree
	// TreeCalls are indexes of calls that were lifted into the tree.
	TreeCalls []int
	// Timeline are indexes of all other calls (in program order).
	Timeline []int
	// Sock is the netlink socket resource used by the first tree call (nil if none).
	Sock *ResultArg
	// Dev and Ifindex are the device of the tree calls in the program (Tree.Dev and
	// Tree.Ifindex may be changed by mutations).
	Dev     TCDev
	Ifindex uint64
	// DevRes is the ifindex resource of tc_veth0 used by the first tree call for
	// TCDevVeth trees (produced by ioctl$sock_SIOCGIFINDEX_tc), nil otherwise.
	DevRes *ResultArg
	// OldHandles maps handles used in the program to nodes of Tree
	// (qdiscs: maj:0, classes: maj:min). Used to remap handles in timeline calls.
	OldHandles map[uint32]*TCNode
	// OldFilterHandles maps explicit (non-zero) filter handles used in the program to
	// filters of Tree. Used to remap SO_MARK values (fw filters match skb->mark against
	// the filter handle) in timeline calls.
	OldFilterHandles map[uint32]*TCFilter
	// Rejected are the nodes (with their implicit classes) and filters created by tree
	// calls that the kernel rejected according to the recorded call results (see
	// Call.Result and Target.TCCallRejected). Empty if the results are unknown.
	// Actions of rejected filters are considered rejected as well.
	Rejected        map[*TCNode]bool
	RejectedFilters map[*TCFilter]bool
}

// rejectedFilter returns true if f (or the node it is attached to) is rejected.
func (l *TCLift) rejectedFilter(f *TCFilter) bool {
	return l.RejectedFilters[f] || f.Owner != nil && l.Rejected[f.Owner]
}

// HasRejected returns true if some tree element is known to be rejected.
func (l *TCLift) HasRejected() bool {
	return len(l.Rejected)+len(l.RejectedFilters) != 0
}

// tcMsg is a parsed sendmsg$nl_route_sched/syz_tc_nl call.
type tcMsg struct {
	op      string
	flags   uint64
	fd      *ResultArg
	ifindex *ResultArg
	handle  Arg // tcm_handle structs
	parent  Arg
	info    Arg
	attrs   *GroupArg
}

// parseTCMsg parses a sendmsg$nl_route_sched/syz_tc_nl call, returns nil for other calls
// or calls with special pointers.
func (d *tcDesc) parseTCMsg(c *Call) *tcMsg {
	if !d.isSched(c.Meta) {
		return nil
	}
	msg, ok := tcArgField(c.Args[1], "vec", "addr").(*PointerArg)
	if !ok || msg.Res == nil {
		return nil
	}
	if ptr, ok := c.Args[1].(*PointerArg); !ok || ptr.Res == nil {
		return nil
	}
	if vec, ok := tcArgField(c.Args[1], "vec").(*PointerArg); !ok || vec.Res == nil {
		return nil
	}
	u, ok := msg.Res.(*UnionArg)
	if !ok {
		return nil
	}
	m := &tcMsg{op: d.msg.Fields[u.Index].Name}
	m.fd, _ = c.Args[0].(*ResultArg)
	m.flags = tcConstVal(tcArgField(u, "flags"))
	m.ifindex, _ = tcArgField(u, "payload", "ifindex").(*ResultArg)
	m.handle = tcArgField(u, "payload", "tcm_handle")
	m.parent = tcArgField(u, "payload", "tcm_parent")
	m.info = tcArgField(u, "payload", "tcm_info")
	m.attrs, _ = tcArgField(u, "attrs").(*GroupArg)
	if m.handle == nil || m.parent == nil || m.attrs == nil {
		// Not a tcmsg-based message (e.g. RTM_NEWACTION).
		m.handle, m.parent, m.info = nil, nil, nil
	}
	return m
}

type tcLifter struct {
	d      *tcDesc
	t      *TCTree
	l      *TCLift
	qdiscs map[uint32]*TCNode // old maj:0 -> qdisc
	gotDev bool
	// devNames maps ifindex resources produced by ioctl$sock_SIOCGIFINDEX_tc
	// to the device names.
	devNames map[*ResultArg]string
	// The node or filter created by the last lifted call.
	lastNode   *TCNode
	lastFilter *TCFilter
}

// LiftTCTree recovers the TC tree from p. Calls that create qdiscs/classes/filters
// consistent with the tree built so far become tree calls; everything else
// (other syscalls, deletions, garbage handles, ...) is timeline.
// The returned tree is normalized with Fix.
func LiftTCTree(p *Prog) *TCLift {
	l := &TCLift{
		Tree:             p.Target.NewTCTree(),
		OldHandles:       make(map[uint32]*TCNode),
		OldFilterHandles: make(map[uint32]*TCFilter),
		Rejected:         make(map[*TCNode]bool),
		RejectedFilters:  make(map[*TCFilter]bool),
	}
	d := p.Target.tcDesc()
	lf := &tcLifter{d: d, t: l.Tree, l: l, qdiscs: make(map[uint32]*TCNode),
		devNames: make(map[*ResultArg]string)}
	for i, c := range p.Calls {
		if name, res := tcIfindexCallInfo(c); res != nil {
			lf.devNames[res] = name
		}
		if d != nil && lf.lift(c) {
			l.TreeCalls = append(l.TreeCalls, i)
			if p.Target.TCCallRejected(c) {
				lf.markRejected()
			}
		} else {
			l.Timeline = append(l.Timeline, i)
		}
	}
	// The device as used by the program (Fix may move the tree to tc_veth0).
	l.Dev, l.Ifindex = l.Tree.Dev, l.Tree.Ifindex
	if d != nil {
		l.Tree.Fix()
	}
	return l
}

// markRejected marks the element created by the last lifted call as rejected.
func (lf *tcLifter) markRejected() {
	if f := lf.lastFilter; f != nil {
		lf.l.RejectedFilters[f] = true
	}
	if n := lf.lastNode; n != nil {
		lf.l.Rejected[n] = true
		if n.Role == TCQdisc {
			for _, c := range n.Children {
				if c.Implicit {
					lf.l.Rejected[c] = true
				}
			}
		}
	}
}

func (lf *tcLifter) lift(c *Call) bool {
	lf.lastNode, lf.lastFilter = nil, nil
	m := lf.d.parseTCMsg(c)
	if m == nil || m.handle == nil || m.fd == nil || m.fd.Res == nil || m.ifindex == nil {
		return false
	}
	if m.flags&(tcNlmFRequest|tcNlmFCreate) != tcNlmFRequest|tcNlmFCreate {
		return false
	}
	// The device: a plain ifindex value or the ifindex resource of tc_veth0.
	dev := TCDevIfindex
	if m.ifindex.Res != nil {
		if lf.devNames[m.ifindex.Res] != tcVethName || m.ifindex.OpDiv != 0 || m.ifindex.OpAdd != 0 {
			return false
		}
		dev = TCDevVeth
	}
	if lf.gotDev && (dev != lf.t.Dev || dev == TCDevIfindex && m.ifindex.Val != lf.t.Ifindex) {
		return false
	}
	handle, parent := tcHandleVal(m.handle), tcHandleVal(m.parent)
	var ok bool
	switch m.op {
	case "newqdisc":
		ok = lf.liftQdisc(m, handle, parent)
	case "newtclass":
		ok = lf.liftClass(m, handle, parent)
	case "newtfilter":
		ok = lf.liftFilter(m, handle, parent)
	}
	if ok {
		if !lf.gotDev {
			lf.gotDev = true
			lf.t.Dev = dev
			if dev == TCDevVeth {
				lf.l.DevRes = m.ifindex.Res
			} else {
				lf.t.Ifindex = m.ifindex.Val
			}
			lf.l.Sock = m.fd.Res
		}
	}
	return ok
}

// kindAttr finds the kind options attribute among top-level attrs.
// Returns the kind options arg (inner union) and other attributes.
func (lf *tcLifter) kindAttr(m *tcMsg, attrs *UnionType, kindIdx int) (*UnionArg, []Arg) {
	var kind *UnionArg
	var extra []Arg
	for _, e := range m.attrs.Inner {
		ua, ok := e.(*UnionArg)
		if !ok || ua.Type() != attrs {
			continue
		}
		if ua.Index == kindIdx {
			if kind == nil {
				kind = ua.Option.(*UnionArg)
			}
			continue
		}
		extra = append(extra, tcCloneArg(ua, lf.t.Ifindex))
	}
	return kind, extra
}

func (lf *tcLifter) ifindex(m *tcMsg) uint64 {
	if lf.gotDev || m.ifindex.Res != nil {
		return lf.t.Ifindex
	}
	return m.ifindex.Val
}

func (lf *tcLifter) liftQdisc(m *tcMsg, handle, parent uint32) bool {
	d := lf.d
	kindArg, extra := lf.kindAttr(m, d.qdiscAttrs, d.qdiscKindAttr)
	if kindArg == nil {
		return false
	}
	kind := tcKindName(d.qdiscKinds.Fields[kindArg.Index].Type, 0)
	def := d.qdiscDef(kind)
	if def == nil || d.qdiscKindIdx[kind] != kindArg.Index {
		return false
	}
	n := &TCNode{Role: TCQdisc, Kind: kind, Options: tcCloneArg(kindArg, lf.ifindex(m)), Extra: extra}
	switch parent {
	case tcHRoot:
		if lf.t.Root != nil || def.Placement == tcIngressOnly || handle&0xffff != 0 ||
			handle == 0 || handle == tcHIngressMaj || lf.qdiscs[handle] != nil {
			return false
		}
		lf.t.Root = n
	case tcHIngress:
		if lf.t.Ingress != nil || def.Placement != tcIngressOnly || handle != 0 && handle != tcHIngressMaj {
			return false
		}
		handle = tcHIngressMaj
		lf.t.Ingress = n
	default:
		if def.Placement != tcAnywhere || handle&0xffff != 0 || handle == 0 ||
			handle == tcHIngressMaj || lf.qdiscs[handle] != nil {
			return false
		}
		cl := lf.l.OldHandles[parent]
		if cl == nil || cl.Role != TCClass || len(cl.Children) != 0 {
			return false
		}
		if clDef := tcQdiscDefOf(cl.Kind); clDef.Model == tcClsactHook {
			return false
		}
		n.Parent = cl
		cl.Children = append(cl.Children, n)
	}
	lf.qdiscs[handle] = n
	lf.l.OldHandles[handle] = n
	lf.lastNode = n
	// Create implicit classes.
	for i := 0; i < tcImplicitClasses(n); i++ {
		cl := &TCNode{Role: TCClass, Kind: kind, Implicit: true, Parent: n}
		n.Children = append(n.Children, cl)
		minor := uint32(i + 1)
		if def.Model == tcClsactHook {
			minor = tcHMinIngress + uint32(i)
		}
		lf.l.OldHandles[handle|minor] = cl
	}
	return true
}

func (lf *tcLifter) liftClass(m *tcMsg, handle, parent uint32) bool {
	d := lf.d
	var parentNode, q *TCNode
	if parent&0xffff == 0 {
		q = lf.qdiscs[parent]
		parentNode = q
	} else if cl := lf.l.OldHandles[parent]; cl != nil && cl.Role == TCClass {
		parentNode, q = cl, cl.OwnerQdisc()
		def := tcQdiscDefOf(q.Kind)
		if cl.Implicit || !def.Hierarchical || len(cl.Children) != 0 && cl.Children[0].Role == TCQdisc {
			return false
		}
	}
	if q == nil {
		return false
	}
	def := tcQdiscDefOf(q.Kind)
	qmaj := lf.qmajor(q)
	if def.Model != tcClassful || handle&0xffff == 0 ||
		handle>>16 != 0 && handle&0xffff0000 != qmaj {
		return false
	}
	handle = qmaj | handle&0xffff
	if lf.l.OldHandles[handle] != nil {
		return false
	}
	kindArg, extra := lf.kindAttr(m, d.classAttrs, d.classKindAttr)
	n := &TCNode{Role: TCClass, Kind: q.Kind, Extra: extra, Parent: parentNode}
	if kindArg != nil {
		if kindArg.Index != d.classKindIdx[q.Kind] {
			return false
		}
		n.Options = tcCloneArg(kindArg, lf.ifindex(m))
	}
	parentNode.Children = append(parentNode.Children, n)
	lf.l.OldHandles[handle] = n
	lf.lastNode = n
	return true
}

func (lf *tcLifter) qmajor(q *TCNode) uint32 {
	for h, n := range lf.qdiscs {
		if n == q {
			return h
		}
	}
	return 0
}

func (lf *tcLifter) liftFilter(m *tcMsg, handle, parent uint32) bool {
	d := lf.d
	owner := lf.l.OldHandles[parent]
	if owner == nil || !owner.AcceptsFilters() {
		return false
	}
	kindArg, extra := lf.kindAttr(m, d.filterAttrs, d.filterKindAttr)
	if kindArg == nil {
		return false
	}
	kind := tcKindName(d.filterKinds.Fields[kindArg.Index].Type, 0)
	if d.filterKindIdx[kind] != kindArg.Index {
		return false
	}
	info := tcHandleVal(m.info)
	f := &TCFilter{
		Kind:     kind,
		Protocol: tcHtons(uint16(info & 0xffff)),
		Handle:   handle,
		Options:  tcCloneArg(kindArg, lf.ifindex(m)),
		Extra:    extra,
		Owner:    owner,
	}
	if handle != 0 && lf.l.OldFilterHandles[handle] == nil {
		lf.l.OldFilterHandles[handle] = f
	}
	acts, classids := tcStripFilterOptions(d, kind, f.Options, true)
	tcAssignSizes(lf.t.Target, f.Options)
	for _, a := range acts {
		f.Actions = append(f.Actions, &TCAction{
			Kind: tcKindName(d.actions.Fields[a.(*UnionArg).Index].Type, 0),
			Arg:  a,
		})
	}
	if len(classids) != 0 {
		if cl := lf.l.OldHandles[classids[len(classids)-1]]; cl != nil && cl.Role == TCClass &&
			cl.OwnerQdisc() == owner.OwnerQdisc() {
			f.Target = cl
		}
	}
	owner.Filters = append(owner.Filters, f)
	lf.lastFilter = f
	return true
}

// RebuildTCProg replaces the tree calls of p (as found by LiftTCTree) with the lowered
// tree t, keeping all timeline calls. The new tree is inserted at the position of the
// first old tree call, reusing the old netlink socket. Values in timeline calls that
// refer to nodes/filters still present in t are remapped to their new handles (see
// tcRemapTimeline). t is normalized with Fix.
func RebuildTCProg(rs rand.Source, p *Prog, l *TCLift, t *TCTree) {
	rebuildTCProg(newRand(p.Target, rs), p, l, t)
}

func rebuildTCProg(r *randGen, p *Prog, l *TCLift, t *TCTree) {
	t.Fix()
	pos := 0
	if len(l.TreeCalls) != 0 {
		pos = l.TreeCalls[0]
	}
	sock := l.Sock
	if sock != nil {
		// The socket must be produced by a call that stays before pos.
		found := false
		for _, c := range p.Calls[:pos] {
			ForeachArg(c, func(arg Arg, _ *ArgCtx) {
				if arg == sock {
					found = true
				}
			})
			if c.Ret == sock {
				found = true
			}
		}
		if !found {
			sock = nil
		}
	}
	dev := l.DevRes
	if dev != nil && !tcProducedBefore(p.Calls[:pos], dev) {
		dev = nil
	}
	treeCalls := append([]int{}, l.TreeCalls...)
	sort.Sort(sort.Reverse(sort.IntSlice(treeCalls)))
	for _, idx := range treeCalls {
		p.RemoveCall(idx)
	}
	s := analyze(nil, nil, p, nil)
	calls, newDev := r.lowerTCTree(s, t, sock, dev)
	timeline := append([]*Call{}, p.Calls...)
	newCalls := append([]*Call{}, p.Calls[:pos]...)
	newCalls = append(newCalls, calls...)
	newCalls = append(newCalls, p.Calls[pos:]...)
	p.Calls = newCalls
	tcRemapTimeline(p, timeline, l, t)
	tcRemapTimelineDev(p, timeline, l, t, newDev)
}

// tcProducedBefore returns true if res is produced by one of calls.
func tcProducedBefore(calls []*Call, res *ResultArg) bool {
	found := false
	for _, c := range calls {
		if c.Ret == res {
			return true
		}
		ForeachArg(c, func(arg Arg, _ *ArgCtx) {
			if arg == res {
				found = true
			}
		})
		if found {
			return true
		}
	}
	return false
}

// tcRemapTimelineDev points device references of timeline calls (tcm_ifindex of tc
// messages, ifi_index of link events, sll_ifindex of raw packets) that refer to the old
// device of the program (l.Dev/l.Ifindex/l.DevRes) to the device of the rebuilt tree t
// (dev is its ifindex resource for tc_veth0 trees). Calls after the tree only.
func tcRemapTimelineDev(p *Prog, calls []*Call, l *TCLift, t *TCTree, dev *ResultArg) {
	if l.Dev == t.Dev && (t.Dev == TCDevVeth || l.Ifindex == t.Ifindex) {
		return
	}
	if len(l.TreeCalls) == 0 {
		return
	}
	d := p.Target.tcDesc()
	after := false
	inTimeline := make(map[*Call]bool)
	for _, c := range calls {
		inTimeline[c] = true
	}
	for _, c := range p.Calls {
		if !inTimeline[c] {
			after = true // the rebuilt tree calls
			continue
		}
		if !after {
			continue
		}
		for _, arg := range tcDevArgs(d, c) {
			if l.Dev == TCDevVeth && arg.Res != nil && arg.Res == l.DevRes ||
				l.Dev == TCDevIfindex && arg.Res == nil && arg.Val == l.Ifindex {
				tcSetIfindex(arg, t, dev)
			}
		}
	}
}

// tcDevArgs returns the args of a timeline call that refer to the device of the tree.
func tcDevArgs(d *tcDesc, c *Call) []*ResultArg {
	var res []*ResultArg
	add := func(arg Arg) {
		if a, ok := arg.(*ResultArg); ok && a.Dir() != DirOut {
			res = append(res, a)
		}
	}
	switch c.Meta.Name {
	case "sendmsg$nl_route_sched", tcAckCall:
		if m := d.parseTCMsg(c); m != nil && m.ifindex != nil {
			res = append(res, m.ifindex)
		}
	case tlLinkCall:
		add(tcArgField(c.Args[1], "vec", "addr", "payload", "ifi_index"))
	case "sendto$packet_tc":
		add(tcArgField(c.Args[4], "sll_ifindex"))
	}
	return res
}

// tcRemapTimeline remaps values in timeline calls that refer to tree objects of the old
// program (as recorded in l) to the handles the objects have in the rebuilt tree t:
//   - tcm_handle/tcm_parent of sendmsg$nl_route_sched/syz_tc_nl calls (qdisc/class handles);
//   - SO_PRIORITY values (skb->priority selects a class/qdisc by handle in
//     htb/prio/drr/hfsc/qfq/ets/...);
//   - SO_MARK values (fw filters match skb->mark against the filter handle).
//
// Handles that don't refer to nodes still present in t are moved out of the way of the
// new handles; other values that don't refer to objects in t are left unchanged.
func tcRemapTimeline(p *Prog, calls []*Call, l *TCLift, t *TCTree) {
	d := p.Target.tcDesc()
	if d == nil {
		return
	}
	old, newH := l.OldHandles, t.AssignHandles()
	// Values that don't refer to a node of t must not start referring to one because
	// t is numbered differently (e.g. a delete of a removed 3: must not delete the new 3:,
	// a class 1:1 of a non-existing 1: must not attach to the new root 1:).
	// Such majors are moved to unused majors.
	usedMaj, newMaj := make(map[uint32]bool), make(map[uint32]bool)
	for v := range old {
		usedMaj[v>>16] = true
	}
	for _, h := range newH {
		usedMaj[h>>16], newMaj[h>>16] = true, true
	}
	freshMaj := make(map[uint32]uint32)
	nextMaj := uint32(1)
	dangling := func(v uint32) uint32 {
		maj := v >> 16
		if maj == 0 || maj == 0xffff || !newMaj[maj] {
			return v
		}
		if freshMaj[maj] == 0 {
			for nextMaj < 0xffff && usedMaj[nextMaj] {
				nextMaj++
			}
			if nextMaj == 0xffff {
				return v
			}
			freshMaj[maj] = nextMaj
			usedMaj[nextMaj] = true
		}
		return freshMaj[maj]<<16 | v&0xffff
	}
	remap := func(v uint32) uint32 {
		if n := old[v]; n != nil {
			if h, ok := newH[n]; ok {
				return h
			}
			return dangling(v)
		}
		if v&0xffff != 0 {
			if q := old[v&0xffff0000]; q != nil {
				if h, ok := newH[q]; ok {
					return h | v&0xffff
				}
			}
		}
		return dangling(v)
	}
	filters := make(map[*TCFilter]bool)
	for _, f := range t.Filters() {
		filters[f] = true
	}
	remapMark := func(v uint32) uint32 {
		if f := l.OldFilterHandles[v]; f != nil && filters[f] && f.Handle != 0 {
			return f.Handle
		}
		return v
	}
	soPriority, soMark := tcConst(p.Target, "SO_PRIORITY", 12), tcConst(p.Target, "SO_MARK", 36)
	for _, c := range calls {
		if c.Meta.Name == "setsockopt$sock_int" {
			optval := tlOptval(c)
			if optval == nil || optval.Val > math.MaxUint32 {
				continue
			}
			switch tcConstVal(c.Args[2]) {
			case soPriority:
				optval.Val = uint64(remap(uint32(optval.Val)))
			case soMark:
				optval.Val = uint64(remapMark(uint32(optval.Val)))
			}
			continue
		}
		m := d.parseTCMsg(c)
		if m == nil || m.handle == nil {
			continue
		}
		if m.op != "newtfilter" && m.op != "deltfilter" && m.op != "gettfilter" {
			tcSetHandle(m.handle, remap(tcHandleVal(m.handle)))
		}
		tcSetHandle(m.parent, remap(tcHandleVal(m.parent)))
	}
}

func tcConst(target *Target, name string, def uint64) uint64 {
	if v, ok := target.ConstMap[name]; ok {
		return v
	}
	return def
}
