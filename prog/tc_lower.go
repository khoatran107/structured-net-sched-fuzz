// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

// TC tree interpreter: lowers a TCTree into real syz_tc_nl (or sendmsg$nl_route_sched) calls.

package prog

import (
	"bytes"
	"fmt"
	"math/rand"
)

// LowerTCTree lowers the tree into a new program: socket$nl_route (followed by
// ioctl$sock_SIOCGIFINDEX_tc for tc_veth0 trees, its result is used as tcm_ifindex)
// followed by RTM_NEWQDISC/RTM_NEWTCLASS/RTM_NEWTFILTER messages in topological order.
// The messages are sent with syz_tc_nl (whose errno says whether the kernel accepted
// the message) if the target describes it, with sendmsg$nl_route_sched otherwise.
// The tree is normalized with Fix first.
func (target *Target) LowerTCTree(rs rand.Source, t *TCTree) (*Prog, error) {
	p, _, err := target.LowerTCTreeInfo(rs, t)
	return p, err
}

// TCCallOrigin describes which tree element a lowered call creates.
// Exactly one of Node/Filter is set for tree calls; both are nil for the socket call.
type TCCallOrigin struct {
	Node   *TCNode
	Filter *TCFilter
}

// LowerTCTreeInfo is like LowerTCTree, but also returns the origin of every call
// (origins[i] corresponds to p.Calls[i]). Used by tools that analyze kernel acceptance.
func (target *Target) LowerTCTreeInfo(rs rand.Source, t *TCTree) (*Prog, []TCCallOrigin, error) {
	if target.tcDesc() == nil {
		return nil, nil, fmt.Errorf("target %v/%v does not support TC trees", target.OS, target.Arch)
	}
	r := newRand(target, rs)
	s := newState(target, nil, nil)
	p := &Prog{Target: target}
	t.Fix()
	calls, origins, _ := r.lowerTCTreeInfo(s, t, nil, nil)
	for _, c := range calls {
		s.analyze(c)
		p.Calls = append(p.Calls, c)
	}
	if err := p.validate(); err != nil {
		return nil, nil, err
	}
	return p, origins, nil
}

// tcAckCall is the pseudo-syscall that sends a TC message like sendmsg$nl_route_sched
// (same arguments), but waits for the kernel's ack and fails with the kernel's errno
// if the request is rejected (executor/common_linux.h).
const tcAckCall = "syz_tc_nl"

// tcAckTimeout is the errno of syz_tc_nl if no ack arrived (ETIMEDOUT): the outcome
// of the request is unknown.
const tcAckTimeout = 110

// isSched returns true for calls that send netlink_msg_route_sched messages
// (sendmsg$nl_route_sched and syz_tc_nl).
func (d *tcDesc) isSched(meta *Syscall) bool {
	return meta != nil && (meta == d.sendmsg || meta == d.ackCall)
}

// schedCall returns the call TC messages are emitted with: syz_tc_nl if it's described
// and enabled in ct (nil means all calls are enabled), sendmsg$nl_route_sched otherwise.
func (d *tcDesc) schedCall(ct *ChoiceTable) *Syscall {
	if d.ackCall != nil && (ct == nil || ct.Generatable(d.ackCall.ID)) {
		return d.ackCall
	}
	return d.sendmsg
}

// schedEnabled returns true if ct (nil means all calls) enables a call TC messages
// can be sent with.
func (d *tcDesc) schedEnabled(ct *ChoiceTable) bool {
	return ct == nil || ct.Generatable(d.sendmsg.ID) || d.ackCall != nil && ct.Generatable(d.ackCall.ID)
}

// TCCallRejected returns true if c is a TC message call whose execution result is known
// and says that the kernel rejected the request (see Call.Result). Results of
// sendmsg$nl_route_sched calls say nothing: sendmsg succeeds even if the kernel
// rejects the request.
func (target *Target) TCCallRejected(c *Call) bool {
	d := target.tcDesc()
	return d != nil && d.ackCall != nil && c.Meta == d.ackCall && c.Result != nil &&
		c.Result.Errno != 0 && c.Result.Errno != tcAckTimeout
}

type tcLowerer struct {
	r       *randGen
	s       *state
	d       *tcDesc
	t       *TCTree
	h       map[*TCNode]uint32
	sock    *ResultArg
	dev     *ResultArg // ifindex resource of tc_veth0 (TCDevVeth trees)
	meta    *Syscall   // the call messages are sent with (see tcDesc.schedCall)
	calls   []*Call
	origins []TCCallOrigin
}

// lowerTCTree emits calls for the tree. If sock is nil, a socket$nl_route call is
// emitted first, otherwise all messages are sent to sock. For tc_veth0 trees dev is
// the ifindex resource of tc_veth0; if it's nil, an ioctl$sock_SIOCGIFINDEX_tc call is
// emitted (after the socket). Returns the calls and the ifindex resource used (nil for
// TCDevIfindex trees). The tree must be valid (see Fix).
func (r *randGen) lowerTCTree(s *state, t *TCTree, sock, dev *ResultArg) ([]*Call, *ResultArg) {
	calls, _, dev := r.lowerTCTreeInfo(s, t, sock, dev)
	return calls, dev
}

func (r *randGen) lowerTCTreeInfo(s *state, t *TCTree, sock, dev *ResultArg) ([]*Call, []TCCallOrigin, *ResultArg) {
	d := r.target.tcDesc()
	t.Relink()
	l := &tcLowerer{r: r, s: s, d: d, t: t, h: t.AssignHandles(), sock: sock, meta: d.schedCall(s.ct)}
	if l.sock == nil {
		args := make([]Arg, len(d.socket.Args))
		for i, f := range d.socket.Args {
			args[i] = f.DefaultArg(f.Dir(DirIn))
		}
		c := MakeCall(d.socket, args)
		l.calls = append(l.calls, c)
		l.origins = append(l.origins, TCCallOrigin{})
		l.sock = c.Ret
	}
	if t.Dev == TCDevVeth {
		l.dev = dev
		if l.dev == nil {
			c, res := r.tcIfindexCall(s, l.sock, tcVethName)
			l.calls = append(l.calls, c)
			l.origins = append(l.origins, TCCallOrigin{})
			l.dev = res
		}
	}
	if t.Root != nil {
		l.qdisc(t.Root, tcHRoot)
	}
	if t.Ingress != nil {
		l.qdisc(t.Ingress, tcHIngress)
	}
	return l.calls, l.origins, l.dev
}

// tcIfindexCall returns ioctl$sock_SIOCGIFINDEX_tc(sock, SIOCGIFINDEX, &{name, <ifindex>})
// and the ifindex resource it produces.
func (r *randGen) tcIfindexCall(s *state, sock *ResultArg, name string) (*Call, *ResultArg) {
	meta := r.target.SyscallMap[tcIfindexCall]
	l := &tcLowerer{r: r, s: s}
	ptr := meta.Args[2].Type.(*PtrType)
	req := l.defaultArg(ptr.Elem, ptr.ElemDir)
	var res *ResultArg
	ForeachSubArg(req, func(a Arg, _ *ArgCtx) {
		switch a := a.(type) {
		case *DataArg:
			if a.Dir() != DirOut {
				buf := make([]byte, len(a.Data()))
				copy(buf, name)
				a.SetData(buf)
			}
		case *ResultArg:
			if a.Dir() != DirIn && tcIsIfindex(a.Type()) {
				res = a
			}
		}
	})
	c := MakeCall(meta, []Arg{
		MakeResultArg(meta.Args[0].Type, DirIn, sock, 0),
		meta.Args[1].DefaultArg(DirIn),
		l.alloc(ptr, req),
	})
	r.target.assignSizesCall(c)
	return c, res
}

// tcIfindexCallInfo returns the device name and the produced ifindex resource of an
// ioctl$sock_SIOCGIFINDEX_tc call, or "" if c is not such a call.
func tcIfindexCallInfo(c *Call) (string, *ResultArg) {
	if c.Meta.Name != tcIfindexCall || len(c.Args) != 3 {
		return "", nil
	}
	ptr, ok := c.Args[2].(*PointerArg)
	if !ok || ptr.Res == nil {
		return "", nil
	}
	var name string
	var res *ResultArg
	ForeachSubArg(ptr.Res, func(a Arg, _ *ArgCtx) {
		switch a := a.(type) {
		case *DataArg:
			if a.Dir() != DirOut && name == "" {
				name = string(bytes.TrimRight(a.Data(), "\x00"))
			}
		case *ResultArg:
			if a.Dir() != DirIn && tcIsIfindex(a.Type()) {
				res = a
			}
		}
	})
	if res == nil {
		return "", nil
	}
	return name, res
}

func (l *tcLowerer) qdisc(n *TCNode, parent uint32) {
	attrs := []Arg{MakeUnionArg(l.d.qdiscAttrs, DirIn, tcCloneArg(n.Options, l.t.Ifindex), l.d.qdiscKindAttr)}
	attrs = append(attrs, l.extra(n.Extra)...)
	l.emit("newqdisc", l.h[n], parent, 0, attrs)
	l.origins = append(l.origins, TCCallOrigin{Node: n})
	for _, c := range n.Children {
		l.class(c)
	}
	// Filters are emitted after all classes of the qdisc exist,
	// since they may refer to any class of the qdisc.
	l.filters(n)
	for _, c := range n.Classes() {
		l.filters(c)
	}
}

func (l *tcLowerer) class(n *TCNode) {
	if !n.Implicit {
		var attrs []Arg
		if n.Options != nil {
			attrs = append(attrs, MakeUnionArg(l.d.classAttrs, DirIn,
				tcCloneArg(n.Options, l.t.Ifindex), l.d.classKindAttr))
		}
		attrs = append(attrs, l.extra(n.Extra)...)
		l.emit("newtclass", l.h[n], l.h[n.Parent], 0, attrs)
		l.origins = append(l.origins, TCCallOrigin{Node: n})
	}
	for _, c := range n.Children {
		if c.Role == TCQdisc {
			l.qdisc(c, l.h[n])
		} else {
			l.class(c)
		}
	}
}

func (l *tcLowerer) filters(n *TCNode) {
	for i, f := range n.Filters {
		opts := tcCloneArg(f.Options, l.t.Ifindex)
		tcStripFilterOptions(l.d, f.Kind, opts, true)
		if arr := tcPolicyArray(opts); arr != nil {
			policy := arr.Type().(*ArrayType).Elem.(*UnionType)
			if idx := l.d.filterClassid[f.Kind]; f.Target != nil && idx >= 0 {
				fld := policy.Fields[idx]
				attr := fld.DefaultArg(fld.Dir(DirIn))
				tcSetHandle(tcArgField(attr, "payload"), l.h[f.Target])
				arr.Inner = append(arr.Inner, MakeUnionArg(policy, DirIn, attr, idx))
			}
			if idx := l.d.filterAct[f.Kind]; len(f.Actions) != 0 && idx >= 0 {
				fld := policy.Fields[idx]
				attr := fld.DefaultArg(fld.Dir(DirIn))
				list := tcArgField(attr, "payload").(*GroupArg)
				for j, a := range f.Actions {
					act := tcCloneArg(a.Arg, l.t.Ifindex)
					tcSetConst(tcArgField(act, "nla_type"), uint64(j+1))
					list.Inner = append(list.Inner, act)
				}
				arr.Inner = append(arr.Inner, MakeUnionArg(policy, DirIn, attr, idx))
			}
		}
		attrs := []Arg{MakeUnionArg(l.d.filterAttrs, DirIn, opts, l.d.filterKindAttr)}
		attrs = append(attrs, l.extra(f.Extra)...)
		info := uint32(i+1)<<16 | uint32(tcHtons(f.Protocol))
		l.emit("newtfilter", f.Handle, l.h[n], info, attrs)
		l.origins = append(l.origins, TCCallOrigin{Filter: f})
	}
}

func (l *tcLowerer) extra(extra []Arg) []Arg {
	var res []Arg
	for _, e := range extra {
		res = append(res, tcCloneArg(e, l.t.Ifindex))
	}
	return res
}

func tcHtons(v uint16) uint16 {
	return v<<8 | v>>8
}

// emit appends syz_tc_nl/sendmsg$nl_route_sched(sock, {..., op{flags, tcmsg{handle, parent, info}, attrs}}, 0).
func (l *tcLowerer) emit(op string, handle, parent, info uint32, attrs []Arg) {
	d := l.d
	meta := l.meta
	if meta == nil {
		meta = d.schedCall(l.s.ct)
	}
	idx := d.opIdx[op]
	msgType := d.msg.Fields[idx].Type.(*StructType)
	nl := l.defaultArg(msgType, DirIn).(*GroupArg)
	tcSetConst(tcArgField(nl, "flags"), tcNlmFRequest|tcNlmFCreate|tcNlmFExcl)
	tcSetHandle(tcArgField(nl, "payload", "tcm_handle"), handle)
	tcSetHandle(tcArgField(nl, "payload", "tcm_parent"), parent)
	tcSetHandle(tcArgField(nl, "payload", "tcm_info"), info)
	payload := tcArgField(nl, "payload").(*GroupArg)
	for i, f := range payload.Type().(*StructType).Fields {
		if f.Name == "ifindex" {
			payload.Inner[i] = tcIfindexArg(payload.Inner[i].Type(), l.t, l.dev)
		}
	}
	tcArgField(nl, "attrs").(*GroupArg).Inner = attrs
	msg := MakeUnionArg(d.msg, DirIn, nl, idx)

	iovec := l.makeStruct(d.iovec, DirIn, map[string]Arg{
		"addr": l.alloc(tcStructFieldType(d.iovec, "addr").(*PtrType), msg),
	})
	msghdr := l.makeStruct(d.msghdr, DirIn, map[string]Arg{
		"vec": l.alloc(tcStructFieldType(d.msghdr, "vec").(*PtrType), iovec),
	})
	c := MakeCall(meta, []Arg{
		MakeResultArg(meta.Args[0].Type, DirIn, l.sock, 0),
		l.alloc(meta.Args[1].Type.(*PtrType), msghdr),
		meta.Args[2].DefaultArg(DirIn),
	})
	l.r.target.assignSizesCall(c)
	l.calls = append(l.calls, c)
}

func (l *tcLowerer) alloc(typ *PtrType, inner Arg) Arg {
	return l.r.allocAddr(l.s, typ, DirIn, inner.Size(), inner)
}

func (l *tcLowerer) makeStruct(st *StructType, dir Dir, override map[string]Arg) Arg {
	inner := make([]Arg, len(st.Fields))
	for i, f := range st.Fields {
		if arg, ok := override[f.Name]; ok {
			inner[i] = arg
		} else {
			inner[i] = l.defaultArg(f.Type, f.Dir(dir))
		}
	}
	return MakeGroupArg(st, dir, inner)
}

// defaultArg is like Type.DefaultArg, but allocates pointers and respects int ranges.
func (l *tcLowerer) defaultArg(typ Type, dir Dir) Arg {
	switch t := typ.(type) {
	case *PtrType:
		if t.Optional() {
			return MakeSpecialPointerArg(t, dir, 0)
		}
		return l.alloc(t, l.defaultArg(t.Elem, t.ElemDir))
	case *StructType:
		return l.makeStruct(t, dir, nil)
	case *IntType:
		if t.Kind == IntRange && t.RangeBegin > 0 {
			return MakeConstArg(t, dir, t.RangeBegin)
		}
	}
	return typ.DefaultArg(dir)
}

// tcIfindexArg returns an ifindex arg for the device of t: a reference to dev
// (the ifindex resource of tc_veth0) for TCDevVeth trees, t.Ifindex otherwise.
func tcIfindexArg(typ Type, t *TCTree, dev *ResultArg) *ResultArg {
	if t.Dev == TCDevVeth && dev != nil {
		return MakeResultArg(typ, DirIn, dev, 0)
	}
	return MakeResultArg(typ, DirIn, nil, t.Ifindex)
}

// tcSetIfindex points an existing ifindex arg to the device of t (see tcIfindexArg).
func tcSetIfindex(arg *ResultArg, t *TCTree, dev *ResultArg) {
	if arg == nil {
		return
	}
	if arg.Res != nil {
		delete(arg.Res.uses, arg)
		arg.Res = nil
	}
	arg.OpDiv, arg.OpAdd = 0, 0
	if t.Dev == TCDevVeth && dev != nil {
		arg.Res = dev
		if dev.uses == nil {
			dev.uses = make(map[*ResultArg]bool)
		}
		dev.uses[arg] = true
		arg.Val = 0
		return
	}
	arg.Val = t.Ifindex
}
