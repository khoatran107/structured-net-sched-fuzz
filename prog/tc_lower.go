// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

// TC tree interpreter: lowers a TCTree into real sendmsg$nl_route_sched calls.

package prog

import (
	"fmt"
	"math/rand"
)

// LowerTCTree lowers the tree into a new program: socket$nl_route followed by
// RTM_NEWQDISC/RTM_NEWTCLASS/RTM_NEWTFILTER messages in topological order.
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
	calls, origins := r.lowerTCTreeInfo(s, t, nil)
	for _, c := range calls {
		s.analyze(c)
		p.Calls = append(p.Calls, c)
	}
	if err := p.validate(); err != nil {
		return nil, nil, err
	}
	return p, origins, nil
}

type tcLowerer struct {
	r       *randGen
	s       *state
	d       *tcDesc
	t       *TCTree
	h       map[*TCNode]uint32
	sock    *ResultArg
	calls   []*Call
	origins []TCCallOrigin
}

// lowerTCTree emits calls for the tree. If sock is nil, a socket$nl_route call is
// emitted first, otherwise all messages are sent to sock.
// The tree must be valid (see Fix).
func (r *randGen) lowerTCTree(s *state, t *TCTree, sock *ResultArg) []*Call {
	calls, _ := r.lowerTCTreeInfo(s, t, sock)
	return calls
}

func (r *randGen) lowerTCTreeInfo(s *state, t *TCTree, sock *ResultArg) ([]*Call, []TCCallOrigin) {
	d := r.target.tcDesc()
	t.Relink()
	l := &tcLowerer{r: r, s: s, d: d, t: t, h: t.AssignHandles(), sock: sock}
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
	if t.Root != nil {
		l.qdisc(t.Root, tcHRoot)
	}
	if t.Ingress != nil {
		l.qdisc(t.Ingress, tcHIngress)
	}
	return l.calls, l.origins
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

// emit appends sendmsg$nl_route_sched(sock, {..., op{flags, tcmsg{handle, parent, info}, attrs}}, 0).
func (l *tcLowerer) emit(op string, handle, parent, info uint32, attrs []Arg) {
	d := l.d
	idx := d.opIdx[op]
	msgType := d.msg.Fields[idx].Type.(*StructType)
	nl := l.defaultArg(msgType, DirIn).(*GroupArg)
	tcSetConst(tcArgField(nl, "flags"), tcNlmFRequest|tcNlmFCreate|tcNlmFExcl)
	tcSetHandle(tcArgField(nl, "payload", "tcm_handle"), handle)
	tcSetHandle(tcArgField(nl, "payload", "tcm_parent"), parent)
	tcSetHandle(tcArgField(nl, "payload", "tcm_info"), info)
	ifindex := tcArgField(nl, "payload", "ifindex").(*ResultArg)
	ifindex.Val = l.t.Ifindex
	tcArgField(nl, "attrs").(*GroupArg).Inner = attrs
	msg := MakeUnionArg(d.msg, DirIn, nl, idx)

	iovec := l.makeStruct(d.iovec, DirIn, map[string]Arg{
		"addr": l.alloc(tcStructFieldType(d.iovec, "addr").(*PtrType), msg),
	})
	msghdr := l.makeStruct(d.msghdr, DirIn, map[string]Arg{
		"vec": l.alloc(tcStructFieldType(d.msghdr, "vec").(*PtrType), iovec),
	})
	meta := d.sendmsg
	c := MakeCall(meta, []Arg{
		MakeResultArg(meta.Args[0].Type, DirIn, l.sock, 0),
		l.alloc(d.ptrMsg, msghdr),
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
