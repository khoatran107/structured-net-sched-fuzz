// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

// TC tree model ("genome") for Janus-style 2D fuzzing of Linux net/sched.
//
// A TCTree is a structured description of a traffic control configuration on one
// network device: an egress qdisc hierarchy (qdiscs, classes, filters, actions) and
// an optional ingress/clsact qdisc. It is lowered into real sendmsg$nl_route_sched
// calls (tc_lower.go) and recovered from programs again (tc_lift.go), so the corpus
// program itself is the serialization of the tree.
//
// All kind-specific parameters are stored as typed syzkaller Arg subtrees taken from
// the sendmsg$nl_route_sched descriptions (e.g. an arg of qdisc_kind_options), so
// they are always type-correct, stock argument mutation applies to them once lowered,
// and moving a node between trees just moves Arg subtrees.
//
// Structural invariants (enforced by Validate, repaired by Fix):
//   - a qdisc's children are always classes; a class's children are either classes
//     (hierarchical kinds only: htb, hfsc) or at most one (leaf) qdisc;
//   - classes of fixed-band (prio, ...), single-child (tbf, netem, ...) and clsact
//     qdiscs are "implicit": they exist as soon as the qdisc exists, cannot be created
//     with RTM_NEWTCLASS and their number is a function of the qdisc (kind + options);
//   - handles are not stored: they are allocated deterministically by AssignHandles;
//   - multiqueue qdiscs (mq, mqprio, taprio, multiq, cake_mq) exist only on trees of the
//     multiqueue device tc_veth0 (TCDevVeth): Fix moves a tree with such a qdisc there.

package prog

import (
	"bytes"
	"fmt"
	"sort"
	"strings"
	"sync"
)

const (
	// TCMaxNodes is the max number of nodes (qdiscs + explicit + implicit classes) in a tree.
	TCMaxNodes = 48
	// TCMaxTreeCalls is the max number of calls a lowered tree may consist of
	// (explicit nodes + filters, not counting the netlink socket call).
	// Leaves room for timeline calls within MaxCalls.
	TCMaxTreeCalls = 32
	// TCMaxFilters is the max number of filters in a tree.
	TCMaxFilters = 16
	// TCMaxActions is the max number of actions per filter (kernel max is TCA_ACT_MAX_PRIO=32).
	TCMaxActions = 8
	// TCMaxDepth is the max depth of the tree (root qdisc has depth 0).
	TCMaxDepth = 16
	// tcMaxPrioBands is TCQ_PRIO_BANDS.
	tcMaxPrioBands = 16
	// tcMaxChildren limits the number of explicit child classes of one node.
	tcMaxChildren = 8
)

// Special handle values (include/uapi/linux/pkt_sched.h).
const (
	tcHRoot       = 0xFFFFFFFF
	tcHIngress    = 0xFFFFFFF1 // TC_H_INGRESS == TC_H_CLSACT
	tcHIngressMaj = 0xFFFF0000
	tcHMinIngress = 0xFFF2
	tcHMinEgress  = 0xFFF3
)

// Netlink message flags (include/uapi/linux/netlink.h).
const (
	tcNlmFRequest = 0x1
	tcNlmFExcl    = 0x200
	tcNlmFCreate  = 0x400
)

// Ethernet protocols used for filters (host byte order).
const (
	tcEthPAll   = 0x0003
	tcEthPIP    = 0x0800
	tcEthPARP   = 0x0806
	tcEthP8021Q = 0x8100
	tcEthPIPv6  = 0x86DD
)

type TCRole int

const (
	TCQdisc TCRole = iota
	TCClass
)

func (r TCRole) String() string {
	if r == TCQdisc {
		return "qdisc"
	}
	return "class"
}

// TCDev is the device a TC tree is attached to.
type TCDev int

const (
	// TCDevIfindex: the device with ifindex TCTree.Ifindex (1 == lo, a single TX queue).
	TCDevIfindex TCDev = iota
	// TCDevVeth: tc_veth0, a veth with tcVethQueues TX queues created by the executor
	// (initialize_tc_netdevices in executor/common_linux.h). Its ifindex is resolved at
	// runtime with ioctl$sock_SIOCGIFINDEX_tc, so programs carry an ifindex resource.
	TCDevVeth
)

const (
	tcVethName     = "tc_veth0"
	tcVethPeerName = "tc_veth1"
	// tcVethQueues is the number of TX (and RX) queues of tc_veth0/tc_veth1.
	tcVethQueues = 8
	// tcIfindexCall resolves the ifindex of tc_veth0/tc_veth1.
	tcIfindexCall = "ioctl$sock_SIOCGIFINDEX_tc"
)

func (d TCDev) String() string {
	if d == TCDevVeth {
		return tcVethName
	}
	return "ifindex"
}

// TCTree is the genome: TC configuration of one device.
type TCTree struct {
	Target *Target
	// Dev is the device of the tree.
	Dev TCDev
	// Ifindex of the device for TCDevIfindex (1 == lo). For TCDevVeth it's only used as
	// the value of ifindex resources inside of options (e.g. mirred targets).
	Ifindex uint64
	// Root is the egress root qdisc (parent TC_H_ROOT), or nil.
	Root *TCNode
	// Ingress is the ingress or clsact qdisc (parent TC_H_INGRESS), or nil.
	Ingress *TCNode
}

// TCNode is a qdisc or a class.
type TCNode struct {
	Role TCRole
	// Kind is the TCA_KIND of the node; for classes it equals the owning qdisc kind.
	Kind string
	// Implicit classes exist implicitly (prio bands, tbf/netem child slot, clsact hooks)
	// and are not created with RTM_NEWTCLASS. Always false for qdiscs.
	Implicit bool
	// Options is the kind attribute with TCA_KIND+TCA_OPTIONS:
	// for qdiscs a UnionArg of type qdisc_kind_options (never nil),
	// for explicit classes a UnionArg of type tclass_kind_options or nil (no attributes),
	// nil for implicit classes.
	Options Arg
	// Extra are additional top-level attributes (TCA_RATE, TCA_STAB, ...):
	// elements of rtm_tca_policy (qdiscs) or rtm_tca_policy$tclass (classes).
	Extra []Arg
	// Children: classes for qdiscs; classes or a single qdisc for classes.
	Children []*TCNode
	// Filters attached to this node (parent == handle of this node).
	Filters []*TCFilter
	// Parent node, maintained by Relink (nil for Root/Ingress).
	Parent *TCNode
}

// TCFilter is a classifier attached to a qdisc or class.
type TCFilter struct {
	Kind string
	// Protocol in host byte order (ETH_P_*).
	Protocol uint16
	// Handle is passed as tcm_handle (0 lets the kernel choose for most kinds).
	Handle uint32
	// Options is a UnionArg of type filter_kind_options. It never contains *_ACT or
	// *_CLASSID attributes: those are produced from Actions and Target during lowering.
	Options Arg
	// Extra are additional attributes: elements of filter_policy (TCA_RATE, TCA_CHAIN).
	Extra []Arg
	// Actions are emitted as the filter's *_ACT attribute, in order (priority i+1).
	Actions []*TCAction
	// Target is the class this filter classifies into (*_CLASSID), or nil.
	// Must be a class of the qdisc owning the filter.
	Target *TCNode
	// Owner is the node the filter is attached to, maintained by Relink.
	Owner *TCNode
}

// TCAction is a tc action inside a filter.
type TCAction struct {
	Kind string
	// Arg is a UnionArg of type tca_actions.
	Arg Arg
}

// ---------------------------------------------------------------------------
// Kind table.

type tcModel int

const (
	tcClassless   tcModel = iota // no classes
	tcClassful                   // explicit classes created with RTM_NEWTCLASS
	tcBands                      // implicit classes maj:1..N (no RTM_NEWTCLASS), each may hold a qdisc
	tcSingle                     // one implicit class maj:1 that holds the inner qdisc
	tcIngressHook                // ingress qdisc: no classes, filters on the qdisc itself
	tcClsactHook                 // clsact: implicit classes ffff:fff2 (ingress) and ffff:fff3 (egress)
)

type tcPlacement int

const (
	tcAnywhere    tcPlacement = iota
	tcRootOnly                // only as the egress root qdisc (multiqueue schedulers)
	tcIngressOnly             // only as TCTree.Ingress
)

type tcQdiscDef struct {
	Kind      string
	Model     tcModel
	Placement tcPlacement
	// Hierarchical: explicit classes may have child classes.
	Hierarchical bool
	// MaxDepth limits class nesting depth for hierarchical kinds (TC_HTB_MAXDEPTH).
	MaxDepth int
	// Bands is the number of implicit classes for tcBands kinds that don't take
	// the number from options (prio uses tc_prio_qopt.bands, see also BandsAttr).
	Bands int
	// BandsAttr is the name of the TCA_OPTIONS attribute holding the number of bands.
	BandsAttr string
	// QdiscFilters: the qdisc has a filter block (cops->tcf_block with cl == 0).
	QdiscFilters bool
	// ClassFilters: classes have own filter blocks (htb, hfsc, clsact hooks).
	ClassFilters bool
	// Required/Forbidden are names of attributes in the TCA_OPTIONS policy array that
	// the kernel requires/rejects on creation. Required attributes are added by the
	// generator, forbidden ones are removed.
	Required      []string
	Forbidden     []string
	ClassRequired []string
	// MultiQueue kinds need a multiqueue device (fail with EOPNOTSUPP on lo).
	MultiQueue bool
	// Weight for random generation.
	Weight int
}

// tcQdiscDefs describes qdisc kinds supported by the tree model.
// Not included: cbq/atm/dsmark (retired in 6.3), rr (doesn't exist anymore).
// teql0 is included only for its error paths: the teql master device (teql0, the
// qdisc kind is named after it) exists only in init_net and teql_qdisc_init rejects
// slaves of other network namespaces with EOPNOTSUPP after its other checks
// (hard_header_len, ELOOP, root-only). The fuzzer always runs in its own netns, so
// the qdisc never gets created, and the teql master xmit path is unreachable.
// Kinds that are not present in the descriptions are ignored.
var tcQdiscDefs = []*tcQdiscDef{
	{Kind: "pfifo", Weight: 3},
	{Kind: "bfifo", Weight: 2},
	{Kind: "pfifo_head_drop", Weight: 2},
	{Kind: "pfifo_fast", Weight: 2},
	{Kind: "blackhole", Weight: 1},
	{Kind: "sfq", QdiscFilters: true, Weight: 4},
	{Kind: "fq_codel", QdiscFilters: true, Weight: 4},
	{Kind: "cake", QdiscFilters: true, Weight: 3},
	{Kind: "fq", Weight: 3},
	{Kind: "fq_pie", Weight: 2},
	{Kind: "codel", Weight: 3},
	{Kind: "pie", Weight: 2},
	{Kind: "hhf", Weight: 2},
	{Kind: "choke", Required: []string{"TCA_CHOKE_PARMS", "TCA_CHOKE_STAB"}, Weight: 2},
	{Kind: "gred", Required: []string{"TCA_GRED_DPS"},
		Forbidden: []string{"TCA_GRED_PARMS", "TCA_GRED_STAB"}, Weight: 2},
	{Kind: "skbprio", Weight: 2},
	{Kind: "plug", Weight: 2},
	{Kind: "etf", Weight: 3},
	{Kind: "dualpi2", QdiscFilters: true, Weight: 2},
	{Kind: "noqueue", Placement: tcRootOnly, Weight: 1},
	{Kind: "teql0", Placement: tcRootOnly, Weight: 1},
	{Kind: "red", Model: tcSingle, Required: []string{"TCA_RED_PARMS", "TCA_RED_STAB"}, Weight: 3},
	{Kind: "sfb", Model: tcSingle, QdiscFilters: true, Weight: 3},
	{Kind: "cbs", Model: tcSingle, Weight: 2},
	{Kind: "tbf", Model: tcSingle, Required: []string{"TCA_TBF_PARMS"}, Weight: 5},
	{Kind: "netem", Model: tcSingle, Weight: 6},
	{Kind: "prio", Model: tcBands, QdiscFilters: true, Weight: 6},
	{Kind: "ets", Model: tcBands, BandsAttr: "TCA_ETS_NBANDS", QdiscFilters: true,
		Required: []string{"TCA_ETS_NBANDS"}, Weight: 5},
	// Multiqueue kinds exist only on TCDevVeth trees. multiq has one band per real TX queue
	// (it ignores the requested number of bands); mq/mqprio/taprio have one class per TX
	// queue (maj:1..N) that holds the queue's qdisc; cake_mq has per-queue classes too,
	// but they can't be grafted (EOPNOTSUPP), so they are not modelled.
	{Kind: "multiq", Model: tcBands, Bands: tcVethQueues, QdiscFilters: true, MultiQueue: true, Weight: 2},
	{Kind: "mq", Model: tcBands, Bands: tcVethQueues, Placement: tcRootOnly, MultiQueue: true, Weight: 3},
	{Kind: "mqprio", Model: tcBands, Bands: tcVethQueues, Placement: tcRootOnly, MultiQueue: true, Weight: 3},
	{Kind: "taprio", Model: tcBands, Bands: tcVethQueues, Placement: tcRootOnly, MultiQueue: true, Weight: 3},
	{Kind: "cake_mq", Placement: tcRootOnly, MultiQueue: true, Weight: 5},
	{Kind: "htb", Model: tcClassful, Hierarchical: true, MaxDepth: 8, QdiscFilters: true, ClassFilters: true,
		Required: []string{"TCA_HTB_INIT"}, ClassRequired: []string{"TCA_HTB_PARMS"}, Weight: 8},
	{Kind: "hfsc", Model: tcClassful, Hierarchical: true, MaxDepth: 8, QdiscFilters: true, ClassFilters: true,
		ClassRequired: []string{"TCA_HFSC_FSC"}, Weight: 6},
	{Kind: "drr", Model: tcClassful, QdiscFilters: true, Weight: 5},
	{Kind: "qfq", Model: tcClassful, QdiscFilters: true, Weight: 5},
	{Kind: "ingress", Model: tcIngressHook, Placement: tcIngressOnly, QdiscFilters: true, Weight: 1},
	{Kind: "clsact", Model: tcClsactHook, Placement: tcIngressOnly, ClassFilters: true, Weight: 1},
}

var tcQdiscDefMap = func() map[string]*tcQdiscDef {
	m := make(map[string]*tcQdiscDef)
	for _, def := range tcQdiscDefs {
		m[def.Kind] = def
	}
	return m
}()

func tcQdiscDefOf(kind string) *tcQdiscDef {
	return tcQdiscDefMap[kind]
}

// tcFilterKinds are filter kinds used by the generator (kind -> weight).
// bpf filters need a BPF program fd and are thus mostly useless without resources.
var tcFilterKinds = map[string]int{
	"u32": 5, "flower": 5, "matchall": 5, "basic": 4, "fw": 3,
	"route": 2, "flow": 2, "cgroup": 2, "bpf": 1,
}

// tcActionKinds are action kinds used by the generator (kind -> weight).
// xt/ipt was retired in 6.3; bpf needs a BPF program fd.
var tcActionKinds = map[string]int{
	"gact": 6, "mirred": 5, "police": 5, "skbedit": 4, "pedit": 4, "csum": 3,
	"vlan": 3, "tunnel_key": 3, "ct": 3, "nat": 3, "sample": 2, "connmark": 2,
	"ctinfo": 2, "mpls": 2, "simple": 2, "skbmod": 2, "ife": 2, "gate": 2, "bpf": 1,
}

// ---------------------------------------------------------------------------
// Description types.

// tcDesc caches description types used by the TC tree model.
type tcDesc struct {
	sendmsg *Syscall // sendmsg$nl_route_sched
	// ackCall is syz_tc_nl (nil if not described): the same message as sendmsg, but the
	// call fails with the kernel's errno if the request is rejected (see tc_lower.go).
	ackCall *Syscall
	socket  *Syscall // socket$nl_route
	// ifindexCall is ioctl$sock_SIOCGIFINDEX_tc (nil if not described: no tc_veth0 trees).
	ifindexCall *Syscall
	ptrMsg      *PtrType // msghdr pointer
	msghdr      *StructType
	iovec       *StructType
	msg         *UnionType     // netlink_msg_route_sched
	opIdx       map[string]int // "newqdisc" -> index in msg
	// Top-level attribute unions and the index of the kind-options field in them.
	qdiscAttrs, classAttrs, filterAttrs *UnionType
	qdiscKindAttr, classKindAttr        int
	filterKindAttr                      int
	// Kind option unions.
	qdiscKinds, classKinds, filterKinds, actions *UnionType
	qdiscKindIdx, classKindIdx                   map[string]int
	filterKindIdx, actionKindIdx                 map[string]int
	// Per filter kind: index of *_ACT and *_CLASSID fields in the policy union (-1 if none).
	filterAct, filterClassid map[string]int
}

var tcDescCache sync.Map // *Target -> *tcDesc (nil if not supported)

// tcDesc returns description info for target, or nil if target does not have
// the necessary descriptions.
func (target *Target) tcDesc() *tcDesc {
	if v, ok := tcDescCache.Load(target); ok {
		return v.(*tcDesc)
	}
	d := buildTCDesc(target)
	v, _ := tcDescCache.LoadOrStore(target, d)
	return v.(*tcDesc)
}

// TCSupported returns true if target has descriptions required for TC tree programs.
func (target *Target) TCSupported() bool {
	return target.tcDesc() != nil
}

func buildTCDesc(target *Target) (ret *tcDesc) {
	defer func() {
		// The descriptions don't have the expected shape.
		if err := recover(); err != nil {
			ret = nil
		}
	}()
	d := &tcDesc{
		sendmsg: target.SyscallMap["sendmsg$nl_route_sched"],
		socket:  target.SyscallMap["socket$nl_route"],
	}
	if d.sendmsg == nil || d.socket == nil || len(d.sendmsg.Args) != 3 {
		return nil
	}
	if c := target.SyscallMap[tcIfindexCall]; c != nil && len(c.Args) == 3 {
		d.ifindexCall = c
	}
	d.ptrMsg = d.sendmsg.Args[1].Type.(*PtrType)
	d.msghdr = d.ptrMsg.Elem.(*StructType)
	if c := target.SyscallMap[tcAckCall]; c != nil && len(c.Args) == 3 {
		if ptr, ok := c.Args[1].Type.(*PtrType); ok && ptr.Elem == d.msghdr {
			d.ackCall = c
		}
	}
	d.iovec = tcStructFieldType(d.msghdr, "vec").(*PtrType).Elem.(*StructType)
	d.msg = tcStructFieldType(d.iovec, "addr").(*PtrType).Elem.(*UnionType)
	d.opIdx = make(map[string]int)
	for i, f := range d.msg.Fields {
		d.opIdx[f.Name] = i
	}
	attrsOf := func(op string) (*UnionType, int, *UnionType) {
		st := d.msg.Fields[d.opIdx[op]].Type.(*StructType)
		attrs := tcStructFieldType(st, "attrs").(*ArrayType).Elem.(*UnionType)
		for i, f := range attrs.Fields {
			if strings.HasSuffix(f.Name, "kind_options") {
				return attrs, i, f.Type.(*UnionType)
			}
		}
		panic("no kind options")
	}
	d.qdiscAttrs, d.qdiscKindAttr, d.qdiscKinds = attrsOf("newqdisc")
	d.classAttrs, d.classKindAttr, d.classKinds = attrsOf("newtclass")
	d.filterAttrs, d.filterKindAttr, d.filterKinds = attrsOf("newtfilter")
	d.qdiscKindIdx = tcKindIndex(d.qdiscKinds)
	d.classKindIdx = tcKindIndex(d.classKinds)
	d.filterKindIdx = tcKindIndex(d.filterKinds)
	d.filterAct = make(map[string]int)
	d.filterClassid = make(map[string]int)
	for kind, idx := range d.filterKindIdx {
		d.filterAct[kind], d.filterClassid[kind] = -1, -1
		policy := tcPolicyUnion(d.filterKinds.Fields[idx].Type)
		if policy == nil {
			continue
		}
		for i, f := range policy.Fields {
			switch {
			case strings.HasSuffix(f.Name, "_ACT"):
				arr, ok := tcStructFieldType(f.Type.(*StructType), "payload").(*ArrayType)
				if !ok {
					continue
				}
				if u, ok := arr.Elem.(*UnionType); ok {
					d.actions = u
					d.filterAct[kind] = i
				}
			case strings.HasSuffix(f.Name, "_CLASSID"):
				d.filterClassid[kind] = i
			}
		}
	}
	if d.actions == nil {
		return nil
	}
	d.actionKindIdx = tcKindIndex(d.actions)
	return d
}

// qdiscDef returns the definition of a qdisc kind if it's supported by both the kind
// table and the descriptions, or nil.
func (d *tcDesc) qdiscDef(kind string) *tcQdiscDef {
	def := tcQdiscDefMap[kind]
	if def == nil {
		return nil
	}
	if _, ok := d.qdiscKindIdx[kind]; !ok {
		return nil
	}
	if _, ok := d.classKindIdx[kind]; !ok && def.Model == tcClassful {
		return nil
	}
	return def
}

func tcStructFieldIdx(st *StructType, name string) int {
	for i, f := range st.Fields {
		if f.Name == name {
			return i
		}
	}
	panic(fmt.Sprintf("no field %v in %v", name, st.Name()))
}

func tcStructFieldType(st *StructType, name string) Type {
	return st.Fields[tcStructFieldIdx(st, name)].Type
}

// tcKindIndex maps kind names (TCA_KIND/TCA_ACT_KIND strings) to union field indexes.
func tcKindIndex(u *UnionType) map[string]int {
	m := make(map[string]int)
	for i, f := range u.Fields {
		if name := tcKindName(f.Type, 0); name != "" {
			if _, ok := m[name]; !ok {
				m[name] = i
			}
		}
	}
	return m
}

// tcKindName finds the first constant string (TCA_KIND value) in typ.
func tcKindName(typ Type, depth int) string {
	if depth > 4 {
		return ""
	}
	switch t := typ.(type) {
	case *BufferType:
		if t.Kind == BufferString && len(t.Values) == 1 {
			return strings.TrimRight(t.Values[0], "\x00")
		}
	case *StructType:
		for _, f := range t.Fields {
			if name := tcKindName(f.Type, depth+1); name != "" {
				return name
			}
		}
	}
	return ""
}

// tcPolicyUnion returns the element union of the TCA_OPTIONS payload array of a
// kind-options field type (tca_kind_options_t[NAME, array[POLICY]]), or nil.
func tcPolicyUnion(typ Type) *UnionType {
	st, ok := typ.(*StructType)
	if !ok || len(st.Fields) != 2 || st.Fields[1].Name != "TCA_OPTIONS" {
		return nil
	}
	nla, ok := st.Fields[1].Type.(*StructType)
	if !ok {
		return nil
	}
	for _, f := range nla.Fields {
		if f.Name != "payload" {
			continue
		}
		if arr, ok := f.Type.(*ArrayType); ok {
			if u, ok := arr.Elem.(*UnionType); ok {
				return u
			}
		}
	}
	return nil
}

// tcArgField navigates struct fields by name, transparently looking through unions
// and pointers. Returns nil if the path does not exist.
func tcArgField(arg Arg, names ...string) Arg {
	for _, name := range names {
		for {
			if u, ok := arg.(*UnionArg); ok {
				arg = u.Option
				continue
			}
			if p, ok := arg.(*PointerArg); ok && p.Res != nil {
				arg = p.Res
				continue
			}
			break
		}
		g, ok := arg.(*GroupArg)
		if !ok {
			return nil
		}
		st, ok := g.Type().(*StructType)
		if !ok {
			return nil
		}
		found := false
		for i, f := range st.Fields {
			if f.Name == name {
				arg, found = g.Inner[i], true
				break
			}
		}
		if !found {
			return nil
		}
	}
	return arg
}

// tcPolicyArray returns the TCA_OPTIONS policy array arg of a kind options arg, or nil.
func tcPolicyArray(opts Arg) *GroupArg {
	arr, ok := tcArgField(opts, "TCA_OPTIONS", "payload").(*GroupArg)
	if !ok {
		return nil
	}
	if at, ok := arr.Type().(*ArrayType); !ok || at.Kind == ArrayRangeLen && at.RangeBegin == at.RangeEnd {
		return nil
	} else if _, ok := at.Elem.(*UnionType); !ok {
		return nil
	}
	return arr
}

// tcPolicyAttr returns the payload of the last attribute name in the TCA_OPTIONS policy array.
func tcPolicyAttr(opts Arg, name string) Arg {
	arr := tcPolicyArray(opts)
	if arr == nil {
		return nil
	}
	policy := arr.Type().(*ArrayType).Elem.(*UnionType)
	var res Arg
	for _, e := range arr.Inner {
		ua := e.(*UnionArg)
		if policy.Fields[ua.Index].Name == name {
			res = tcArgField(ua, "payload")
		}
	}
	return res
}

func tcSetConst(arg Arg, v uint64) {
	if c, ok := arg.(*ConstArg); ok {
		c.Val = v
	}
}

func tcConstVal(arg Arg) uint64 {
	if c, ok := arg.(*ConstArg); ok {
		return c.Val
	}
	return 0
}

// tcHandleVal decodes a tcm_handle {minor, major} struct.
func tcHandleVal(arg Arg) uint32 {
	minor := tcConstVal(tcArgField(arg, "minor"))
	major := tcConstVal(tcArgField(arg, "major"))
	return uint32(major&0xffff)<<16 | uint32(minor&0xffff)
}

func tcSetHandle(arg Arg, v uint32) {
	tcSetConst(tcArgField(arg, "minor"), uint64(v&0xffff))
	tcSetConst(tcArgField(arg, "major"), uint64(v>>16))
}

func tcAssignSizes(target *Target, arg Arg) {
	if arg != nil {
		target.assignSizesArray([]Arg{arg}, []Field{{Name: "", Type: arg.Type()}}, nil)
	}
}

// tcCloneArg clones an Arg subtree and detaches it from the program: resource
// references are replaced with plain values (ifindex resources get ifindex).
func tcCloneArg(arg Arg, ifindex uint64) Arg {
	if arg == nil {
		return nil
	}
	return tcCloneDetached(arg, ifindex)
}

// tcCloneDetached deep-copies arg without linking the copy to resources of the
// source program: unlike CloneArg it never touches the source's ResultArg.uses
// bookkeeping, so it is safe to call concurrently on shared (corpus) programs.
// Resource references are replaced with default values (ifindex for ifindex resources).
func tcCloneDetached(arg Arg, ifindex uint64) Arg {
	switch a := arg.(type) {
	case *ConstArg:
		a1 := *a
		return &a1
	case *DataArg:
		a1 := *a
		a1.data = append([]byte{}, a.data...)
		return &a1
	case *PointerArg:
		a1 := *a
		if a.Res != nil {
			a1.Res = tcCloneDetached(a.Res, ifindex)
		}
		return &a1
	case *GroupArg:
		a1 := *a
		a1.Inner = make([]Arg, len(a.Inner))
		for i, inner := range a.Inner {
			a1.Inner[i] = tcCloneDetached(inner, ifindex)
		}
		return &a1
	case *UnionArg:
		a1 := *a
		a1.Option = tcCloneDetached(a.Option, ifindex)
		return &a1
	case *ResultArg:
		a1 := *a
		a1.uses = nil
		if a.Res != nil {
			a1.Res = nil
			a1.OpDiv, a1.OpAdd = 0, 0
			a1.Val = a.Type().(*ResourceType).Default()
			if tcIsIfindex(a.Type()) {
				a1.Val = ifindex
			}
		}
		return &a1
	}
	panic(fmt.Sprintf("unknown arg %#v", arg))
}

func tcDetachArg(arg Arg, ifindex uint64) {
	ForeachSubArg(arg, func(a Arg, _ *ArgCtx) {
		res, ok := a.(*ResultArg)
		if !ok {
			return
		}
		if res.Res != nil {
			delete(res.Res.uses, res)
			res.Res = nil
			res.OpDiv, res.OpAdd = 0, 0
			res.Val = res.Type().(*ResourceType).Default()
			if tcIsIfindex(res.Type()) {
				res.Val = ifindex
			}
		}
		for u := range res.uses {
			// Something in the detached subtree was used as a resource: drop the links.
			if u.Res == res {
				u.Res = nil
				u.Val = u.Type().(*ResourceType).Default()
			}
		}
		res.uses = nil
	})
}

func tcIsIfindex(typ Type) bool {
	res, ok := typ.(*ResourceType)
	if !ok {
		return false
	}
	for _, k := range res.Desc.Kind {
		if k == "ifindex" {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// Tree utilities.

// NewTCTree returns an empty tree for device lo.
func (target *Target) NewTCTree() *TCTree {
	return &TCTree{Target: target, Ifindex: 1}
}

// Empty returns true if the tree has no nodes.
func (t *TCTree) Empty() bool {
	return t == nil || t.Root == nil && t.Ingress == nil
}

// Tops returns the top-level qdiscs (Root, Ingress) that are present.
func (t *TCTree) Tops() []*TCNode {
	var res []*TCNode
	if t.Root != nil {
		res = append(res, t.Root)
	}
	if t.Ingress != nil {
		res = append(res, t.Ingress)
	}
	return res
}

// Walk calls fn for every node in preorder (Root subtree, then Ingress subtree).
// If fn returns false, the node's children are skipped.
func (t *TCTree) Walk(fn func(n *TCNode, depth int) bool) {
	var walk func(n *TCNode, depth int)
	walk = func(n *TCNode, depth int) {
		if !fn(n, depth) {
			return
		}
		for _, c := range n.Children {
			walk(c, depth+1)
		}
	}
	for _, n := range t.Tops() {
		walk(n, 0)
	}
}

// Nodes returns all nodes in preorder.
func (t *TCTree) Nodes() []*TCNode {
	var res []*TCNode
	t.Walk(func(n *TCNode, _ int) bool {
		res = append(res, n)
		return true
	})
	return res
}

// Filters returns all filters in preorder of their owners.
func (t *TCTree) Filters() []*TCFilter {
	var res []*TCFilter
	for _, n := range t.Nodes() {
		res = append(res, n.Filters...)
	}
	return res
}

// NodeCount returns the number of nodes (including implicit classes).
func (t *TCTree) NodeCount() int {
	return len(t.Nodes())
}

// CallCount returns the number of tree calls Lower emits (excluding the socket call).
func (t *TCTree) CallCount() int {
	n := 0
	for _, node := range t.Nodes() {
		if !node.Implicit {
			n++
		}
		n += len(node.Filters)
	}
	return n
}

// Relink recomputes Parent and Owner pointers.
func (t *TCTree) Relink() {
	for _, top := range t.Tops() {
		top.Parent = nil
	}
	t.Walk(func(n *TCNode, _ int) bool {
		for _, c := range n.Children {
			c.Parent = n
		}
		for _, f := range n.Filters {
			f.Owner = n
		}
		return true
	})
}

// OwnerQdisc returns the qdisc that owns the node (the node itself for qdiscs).
func (n *TCNode) OwnerQdisc() *TCNode {
	for n != nil && n.Role != TCQdisc {
		n = n.Parent
	}
	return n
}

// Classes returns all classes (explicit and implicit) that belong to qdisc q.
func (q *TCNode) Classes() []*TCNode {
	var res []*TCNode
	var walk func(n *TCNode)
	walk = func(n *TCNode) {
		for _, c := range n.Children {
			if c.Role == TCClass {
				res = append(res, c)
				walk(c)
			}
		}
	}
	walk(q)
	return res
}

// AcceptsFilters returns true if filters can be attached to the node.
func (n *TCNode) AcceptsFilters() bool {
	if n.Role == TCQdisc {
		def := tcQdiscDefOf(n.Kind)
		return def != nil && def.QdiscFilters
	}
	def := tcQdiscDefOf(n.Kind)
	if def == nil || !def.ClassFilters {
		return false
	}
	return def.Model == tcClsactHook || !n.Implicit
}

// Clone returns a deep copy of the tree (filter targets are remapped).
func (t *TCTree) Clone() *TCTree {
	t1 := &TCTree{Target: t.Target, Dev: t.Dev, Ifindex: t.Ifindex}
	m := make(map[*TCNode]*TCNode)
	var filters []*TCFilter
	t1.Root = cloneTCNode(t.Root, m, &filters)
	t1.Ingress = cloneTCNode(t.Ingress, m, &filters)
	for _, f := range filters {
		if f.Target != nil {
			f.Target = m[f.Target]
		}
	}
	t1.Relink()
	return t1
}

// CloneSubtree returns a deep copy of the subtree rooted at n.
// Filter targets outside of the subtree are reset to nil.
func (n *TCNode) CloneSubtree() *TCNode {
	m := make(map[*TCNode]*TCNode)
	var filters []*TCFilter
	n1 := cloneTCNode(n, m, &filters)
	for _, f := range filters {
		if f.Target != nil {
			f.Target = m[f.Target]
		}
	}
	return n1
}

func cloneTCNode(n *TCNode, m map[*TCNode]*TCNode, filters *[]*TCFilter) *TCNode {
	if n == nil {
		return nil
	}
	n1 := &TCNode{
		Role:     n.Role,
		Kind:     n.Kind,
		Implicit: n.Implicit,
		Options:  cloneArgOrNil(n.Options),
		Extra:    cloneArgs(n.Extra),
	}
	m[n] = n1
	for _, c := range n.Children {
		c1 := cloneTCNode(c, m, filters)
		c1.Parent = n1
		n1.Children = append(n1.Children, c1)
	}
	for _, f := range n.Filters {
		f1 := f.Clone()
		f1.Owner = n1
		n1.Filters = append(n1.Filters, f1)
		*filters = append(*filters, f1)
	}
	return n1
}

// Clone returns a copy of the filter (Target and Owner pointers are shared).
func (f *TCFilter) Clone() *TCFilter {
	f1 := &TCFilter{
		Kind:     f.Kind,
		Protocol: f.Protocol,
		Handle:   f.Handle,
		Options:  cloneArgOrNil(f.Options),
		Extra:    cloneArgs(f.Extra),
		Target:   f.Target,
		Owner:    f.Owner,
	}
	for _, a := range f.Actions {
		f1.Actions = append(f1.Actions, &TCAction{Kind: a.Kind, Arg: cloneArgOrNil(a.Arg)})
	}
	return f1
}

func cloneArgOrNil(arg Arg) Arg {
	if arg == nil {
		return nil
	}
	return CloneArg(arg)
}

func cloneArgs(args []Arg) []Arg {
	var res []Arg
	for _, arg := range args {
		res = append(res, CloneArg(arg))
	}
	return res
}

// AssignHandles allocates handles deterministically:
// egress qdiscs get majors 1:, 2:, ... in preorder, the ingress/clsact qdisc ffff:;
// explicit classes get maj:1, maj:2, ... in preorder within their qdisc;
// implicit classes get maj:(index+1), clsact hooks ffff:fff2 and ffff:fff3.
func (t *TCTree) AssignHandles() map[*TCNode]uint32 {
	h := make(map[*TCNode]uint32)
	major := uint32(0)
	var assign func(n *TCNode, owner *TCNode, minor *uint32)
	assign = func(n *TCNode, owner *TCNode, minor *uint32) {
		if n.Role == TCQdisc {
			if n == t.Ingress {
				h[n] = tcHIngressMaj
			} else {
				major++
				h[n] = major << 16
			}
			var m uint32
			def := tcQdiscDefOf(n.Kind)
			for i, c := range n.Children {
				if c.Implicit {
					switch {
					case def != nil && def.Model == tcClsactHook && i == 0:
						h[c] = h[n] | tcHMinIngress
					case def != nil && def.Model == tcClsactHook:
						h[c] = h[n] | tcHMinEgress
					default:
						h[c] = h[n] | uint32(i+1)
					}
					for _, cc := range c.Children {
						assign(cc, n, &m)
					}
				} else {
					assign(c, n, &m)
				}
			}
			return
		}
		*minor++
		h[n] = h[owner] | *minor
		for _, c := range n.Children {
			assign(c, owner, minor)
		}
	}
	for _, top := range t.Tops() {
		assign(top, nil, nil)
	}
	return h
}

// FormatTCHandle formats a handle as tc does (maj:min, hex).
func FormatTCHandle(h uint32) string {
	switch h {
	case tcHRoot:
		return "root"
	case tcHIngress:
		return "ingress"
	}
	return fmt.Sprintf("%x:%x", h>>16, h&0xffff)
}

// String returns a canonical human-readable representation of the tree
// (used for debugging and for comparing trees).
func (t *TCTree) String() string {
	if t == nil {
		return "<nil>"
	}
	buf := new(bytes.Buffer)
	h := t.AssignHandles()
	if t.Dev == TCDevVeth {
		fmt.Fprintf(buf, "dev %v\n", tcVethName)
	} else {
		fmt.Fprintf(buf, "dev %v\n", t.Ifindex)
	}
	var dump func(n *TCNode, depth int)
	dump = func(n *TCNode, depth int) {
		indent := strings.Repeat("  ", depth)
		impl := ""
		if n.Implicit {
			impl = " implicit"
		}
		fmt.Fprintf(buf, "%v%v %v %v%v", indent, n.Role, n.Kind, FormatTCHandle(h[n]), impl)
		if n.Options != nil {
			fmt.Fprintf(buf, " %v", tcArgString(t.Target, n.Options))
		}
		for _, e := range n.Extra {
			fmt.Fprintf(buf, " +%v", tcArgString(t.Target, e))
		}
		buf.WriteString("\n")
		for _, c := range n.Children {
			dump(c, depth+1)
		}
		for i, f := range n.Filters {
			target := "-"
			if f.Target != nil {
				if th, ok := h[f.Target]; ok {
					target = FormatTCHandle(th)
				} else {
					target = "<dangling>"
				}
			}
			fmt.Fprintf(buf, "%v  filter %v prio %v proto 0x%x handle 0x%x target %v %v",
				indent, f.Kind, i+1, f.Protocol, f.Handle, target, tcArgString(t.Target, f.Options))
			for _, e := range f.Extra {
				fmt.Fprintf(buf, " +%v", tcArgString(t.Target, e))
			}
			buf.WriteString("\n")
			for _, a := range f.Actions {
				fmt.Fprintf(buf, "%v    action %v %v\n", indent, a.Kind, tcArgString(t.Target, a.Arg))
			}
		}
	}
	for _, top := range t.Tops() {
		dump(top, 0)
	}
	return buf.String()
}

func tcArgString(target *Target, arg Arg) string {
	if arg == nil {
		return "nil"
	}
	buf := new(bytes.Buffer)
	ctx := &serializer{target: target, buf: buf, vars: make(map[*ResultArg]int)}
	ctx.arg(arg)
	return buf.String()
}

// ---------------------------------------------------------------------------
// Validation and repair.

// Validate checks the structural invariants of the tree.
func (t *TCTree) Validate() error {
	return t.check(false)
}

// Fix repairs violations of structural invariants (deterministically) and brings the
// tree into the canonical form: implicit class sets match their qdiscs, prio options
// are consistent with the bands, filter options don't contain *_ACT/*_CLASSID
// attributes, action priorities are 1..N, sizes are recomputed, caps are enforced
// (excess nodes/filters are dropped), Parent/Owner pointers are relinked.
func (t *TCTree) Fix() {
	if err := t.check(true); err != nil {
		panic(fmt.Sprintf("TCTree.Fix failed: %v\n%v", err, t))
	}
}

type tcChecker struct {
	t       *TCTree
	d       *tcDesc
	fix     bool
	err     error
	nodes   int
	calls   int
	filters int
	inTree  map[*TCNode]bool
}

func (c *tcChecker) fail(format string, args ...any) bool {
	if c.err == nil {
		c.err = fmt.Errorf(format, args...)
	}
	return c.fix
}

func (t *TCTree) check(fix bool) error {
	d := t.Target.tcDesc()
	if d == nil {
		return fmt.Errorf("target %v/%v does not support TC trees", t.Target.OS, t.Target.Arch)
	}
	c := &tcChecker{t: t, d: d, fix: fix, inTree: make(map[*TCNode]bool)}
	if (t.Dev != TCDevIfindex && t.Dev != TCDevVeth || t.Dev == TCDevVeth && d.ifindexCall == nil) &&
		c.fail("bad device %v", int(t.Dev)) {
		t.Dev = TCDevIfindex
	}
	if t.Ifindex == 0 && c.fail("zero ifindex") {
		t.Ifindex = 1
	}
	if t.Root != nil {
		def := d.qdiscDef(t.Root.Kind)
		if (t.Root.Role != TCQdisc || def == nil || def.Placement == tcIngressOnly) &&
			c.fail("bad root qdisc %v %v", t.Root.Role, t.Root.Kind) {
			t.Root = nil
		}
	}
	if t.Ingress != nil {
		def := d.qdiscDef(t.Ingress.Kind)
		if (t.Ingress.Role != TCQdisc || def == nil || def.Placement != tcIngressOnly) &&
			c.fail("bad ingress qdisc %v %v", t.Ingress.Role, t.Ingress.Kind) {
			t.Ingress = nil
		}
	}
	if t.Root != nil && !c.checkQdisc(t.Root, 0) && fix {
		t.Root = nil
	}
	if t.Ingress != nil && !c.checkQdisc(t.Ingress, 0) && fix {
		t.Ingress = nil
	}
	if fix {
		t.Relink()
	} else {
		if c.err != nil {
			// Don't walk a potentially cyclic tree.
			return c.err
		}
		c.checkLinks()
	}
	// Filters are checked after all nodes are known (targets).
	t.Walk(func(n *TCNode, _ int) bool {
		c.checkFilters(n)
		return true
	})
	if c.err != nil && !fix {
		return c.err
	}
	return nil
}

func (c *tcChecker) checkLinks() {
	for _, top := range c.t.Tops() {
		if top.Parent != nil {
			c.fail("top-level node %v has parent", top.Kind)
		}
	}
	c.t.Walk(func(n *TCNode, _ int) bool {
		for _, ch := range n.Children {
			if ch.Parent != n {
				c.fail("broken parent link %v -> %v", ch.Kind, n.Kind)
			}
		}
		for _, f := range n.Filters {
			if f.Owner != n {
				c.fail("broken filter owner link %v -> %v", f.Kind, n.Kind)
			}
		}
		return true
	})
}

// takeNode accounts for a new node; returns false if caps are exceeded.
func (c *tcChecker) takeNode(n *TCNode, depth int) bool {
	if c.inTree[n] {
		return !c.fail("node %v %v is referenced several times", n.Role, n.Kind)
	}
	calls := 1
	if n.Implicit {
		calls = 0
	}
	if c.nodes+1 > TCMaxNodes || c.calls+calls > TCMaxTreeCalls || depth > TCMaxDepth {
		c.fail("tree is too large (nodes %v, calls %v, depth %v)", c.nodes+1, c.calls+calls, depth)
		return false
	}
	c.nodes++
	c.calls += calls
	c.inTree[n] = true
	return true
}

// checkOptions checks that arg is a UnionArg of type u with index idx (and that it is
// detached); if fix, replaces it with a default arg of the right kind.
func (c *tcChecker) checkOptions(arg *Arg, u *UnionType, idx int, what string) {
	ok := false
	if ua, isUnion := (*arg).(*UnionArg); isUnion && ua.Type() == u && ua.Index == idx && ua.Dir() == DirIn {
		ok = true
	}
	if !ok {
		if c.fail("%v: bad options %v", what, tcArgString(c.t.Target, *arg)) {
			f := u.Fields[idx]
			*arg = MakeUnionArg(u, DirIn, f.DefaultArg(f.Dir(DirIn)), idx)
		}
		return
	}
	c.checkDetached(*arg, what)
}

func (c *tcChecker) checkDetached(arg Arg, what string) {
	attached := false
	ForeachSubArg(arg, func(a Arg, _ *ArgCtx) {
		if res, ok := a.(*ResultArg); ok && (res.Res != nil || len(res.uses) != 0) {
			attached = true
		}
		if _, ok := a.(*PointerArg); ok {
			// Pointers inside of netlink attributes are not expected (and would
			// need address allocation when moved).
			attached = true
		}
	})
	if attached && c.fail("%v: options reference resources/pointers", what) {
		tcDetachArg(arg, c.t.Ifindex)
	}
	if c.fix {
		tcAssignSizes(c.t.Target, arg)
	}
}

// checkExtra checks that extra attributes are of type u and are not kind attributes.
func (c *tcChecker) checkExtra(extra *[]Arg, u *UnionType, kindIdx int, what string) {
	var res []Arg
	for _, e := range *extra {
		ua, ok := e.(*UnionArg)
		if !ok || ua.Type() != u || ua.Index == kindIdx || ua.Dir() != DirIn {
			c.fail("%v: bad extra attribute %v", what, tcArgString(c.t.Target, e))
			continue
		}
		c.checkDetached(e, what)
		res = append(res, e)
	}
	if c.fix {
		*extra = res
	}
}

// tcImplicitClasses returns the number of implicit classes of a qdisc.
func tcImplicitClasses(n *TCNode) int {
	def := tcQdiscDefOf(n.Kind)
	switch def.Model {
	case tcBands:
		if def.Kind == "prio" {
			bands, _ := tcPrioBands(n.Options)
			return bands
		}
		if def.BandsAttr != "" {
			if v, ok := tcPolicyAttr(n.Options, def.BandsAttr).(*ConstArg); ok && v.Val >= 1 && v.Val <= tcMaxPrioBands {
				return int(v.Val)
			}
			return 1
		}
		return def.Bands
	case tcSingle:
		return 1
	case tcClsactHook:
		return 2
	}
	return 0
}

// tcPrioBands returns the clamped number of bands of a prio qdisc and the bands arg.
func tcPrioBands(opts Arg) (int, *ConstArg) {
	arg, _ := tcArgField(opts, "TCA_OPTIONS", "payload", "bands").(*ConstArg)
	if arg == nil {
		return 3, nil
	}
	bands := int(arg.Val & 0xffffffff)
	if bands < 2 || bands > tcMaxPrioBands {
		bands = 3
	}
	return bands, arg
}

// fixPrioOptions makes prio options consistent: bands in [2, 16], priomap < bands.
func (c *tcChecker) fixPrioOptions(n *TCNode) {
	bands, arg := tcPrioBands(n.Options)
	if arg == nil {
		return
	}
	if arg.Val != uint64(bands) && c.fail("prio: bad bands %v", arg.Val) {
		arg.Val = uint64(bands)
	}
	switch priomap := tcArgField(n.Options, "TCA_OPTIONS", "payload", "priomap").(type) {
	case *GroupArg:
		for _, e := range priomap.Inner {
			if v, ok := e.(*ConstArg); ok && v.Val >= uint64(bands) && c.fail("prio: bad priomap %v", v.Val) {
				v.Val %= uint64(bands)
			}
		}
	case *DataArg:
		if priomap.Dir() == DirOut {
			return
		}
		data := priomap.Data()
		for i, v := range data {
			if int(v) >= bands && c.fail("prio: bad priomap %v", v) {
				if c.fix {
					data = append([]byte{}, data...)
					data[i] = v % byte(bands)
					priomap.SetData(data)
				}
			}
		}
	}
}

// fixEtsOptions makes ets options consistent with the number of bands:
// nstrict <= nbands, priomap bands < nbands, at most nbands-nstrict quanta.
func (c *tcChecker) fixEtsOptions(n *TCNode) {
	opts := tcPolicyArray(n.Options)
	if opts == nil {
		return
	}
	bands := uint64(tcImplicitClasses(n))
	nstrict := uint64(0)
	if v, ok := tcAttrGet(opts, "TCA_ETS_NSTRICT").(*ConstArg); ok {
		if v.Val > bands && c.fail("ets: nstrict %v > nbands %v", v.Val, bands) {
			v.Val %= bands + 1
		}
		nstrict = v.Val
	}
	if pm, ok := tcAttrGet(opts, "TCA_ETS_PRIOMAP").(*GroupArg); ok {
		for _, e := range pm.Inner {
			if v, ok := tcArgField(e, "payload").(*ConstArg); ok && v.Val >= bands &&
				c.fail("ets: priomap band %v >= %v", v.Val, bands) {
				v.Val %= bands
			}
		}
		if len(pm.Inner) > tcMaxPrioBands && c.fail("ets: priomap too long") {
			pm.Inner = pm.Inner[:tcMaxPrioBands]
		}
	}
	if q, ok := tcAttrGet(opts, "TCA_ETS_QUANTA").(*GroupArg); ok {
		if max := int(bands - nstrict); len(q.Inner) > max && c.fail("ets: %v quanta > %v", len(q.Inner), max) {
			q.Inner = q.Inner[:max]
		}
	}
}

// tcRouteHandle computes the handle of a route filter from its options
// (as route4_set_parms does; the kernel rejects other handles).
func tcRouteHandle(opts Arg) uint32 {
	arr := tcPolicyArray(opts)
	h := uint32(0x8000)
	if v, ok := tcAttrGet(arr, "TCA_ROUTE4_TO").(*ConstArg); ok {
		h = uint32(v.Val)
	}
	switch {
	case tcAttrGet(arr, "TCA_ROUTE4_FROM") != nil:
		h |= uint32(tcGet(tcAttrGet(arr, "TCA_ROUTE4_FROM"))) << 16
	case tcAttrGet(arr, "TCA_ROUTE4_IIF") != nil:
		h |= (uint32(tcGet(tcAttrGet(arr, "TCA_ROUTE4_IIF"))) | 0x8000) << 16
	default:
		h |= 0xFFFF << 16
	}
	return h
}

// checkQdisc checks qdisc n; returns false if n must be removed from the tree.
func (c *tcChecker) checkQdisc(n *TCNode, depth int) bool {
	def := c.d.qdiscDef(n.Kind)
	if n.Role != TCQdisc || def == nil {
		return !c.fail("bad qdisc %v %v", n.Role, n.Kind)
	}
	if n.Implicit && c.fail("implicit qdisc %v", n.Kind) {
		n.Implicit = false
	}
	if def.MultiQueue && c.t.Dev != TCDevVeth && c.fail("multiqueue qdisc %v on device %v", n.Kind, c.t.Dev) {
		// Device rule: a multiqueue qdisc (e.g. spliced from a tc_veth0 tree) moves the
		// whole tree to tc_veth0, which supports all kinds; the tree itself is kept.
		c.t.Dev = TCDevVeth
	}
	if !c.takeNode(n, depth) {
		return false
	}
	what := "qdisc " + n.Kind
	c.checkOptions(&n.Options, c.d.qdiscKinds, c.d.qdiscKindIdx[n.Kind], what)
	c.checkExtra(&n.Extra, c.d.qdiscAttrs, c.d.qdiscKindAttr, what)
	if def.Kind == "prio" {
		c.fixPrioOptions(n)
	}
	if def.Kind == "ets" {
		c.fixEtsOptions(n)
		if c.fix {
			tcAssignSizes(c.t.Target, n.Options)
		}
	}
	if !def.QdiscFilters && len(n.Filters) != 0 && c.fail("%v: does not accept filters", what) {
		n.Filters = nil
	}
	var children []*TCNode
	switch def.Model {
	case tcClassless, tcIngressHook:
		if len(n.Children) != 0 {
			c.fail("%v: classless qdisc has children", what)
		}
	case tcClassful:
		for _, ch := range n.Children {
			if ch.Role != TCClass || ch.Implicit || len(children) >= tcMaxChildren {
				c.fail("%v: bad child %v %v", what, ch.Role, ch.Kind)
				continue
			}
			if c.checkClass(ch, n, def, depth+1, 1, false) {
				children = append(children, ch)
			}
		}
	case tcBands, tcSingle, tcClsactHook:
		want := tcImplicitClasses(n)
		for _, ch := range n.Children {
			if ch.Role != TCClass || !ch.Implicit || len(children) >= want {
				c.fail("%v: bad child %v %v implicit=%v", what, ch.Role, ch.Kind, ch.Implicit)
				continue
			}
			children = append(children, ch)
		}
		for len(children) < want {
			if !c.fail("%v: has %v implicit classes, want %v", what, len(children), want) {
				break
			}
			children = append(children, &TCNode{Role: TCClass, Kind: n.Kind, Implicit: true, Parent: n})
		}
		// Implicit classes are mandatory: account for them before their subtrees.
		for _, ch := range children {
			if ch.Kind != n.Kind && c.fail("class kind %v != qdisc kind %v", ch.Kind, n.Kind) {
				ch.Kind = n.Kind
			}
			if !c.takeNode(ch, depth+1) {
				return false
			}
		}
		for _, ch := range children {
			c.checkClass(ch, n, def, depth+1, 1, true)
		}
	}
	if c.fix {
		n.Children = children
	}
	return true
}

// checkClass checks class n of qdisc owner; returns false if n must be removed.
func (c *tcChecker) checkClass(n, owner *TCNode, def *tcQdiscDef, depth, classDepth int, taken bool) bool {
	if n.Kind != owner.Kind && c.fail("class kind %v != qdisc kind %v", n.Kind, owner.Kind) {
		n.Kind = owner.Kind
	}
	if !taken && !c.takeNode(n, depth) {
		return false
	}
	what := "class " + n.Kind
	if n.Implicit {
		if (n.Options != nil || len(n.Extra) != 0) && c.fail("%v: implicit class has options", what) {
			n.Options, n.Extra = nil, nil
		}
	} else {
		if n.Options != nil {
			c.checkOptions(&n.Options, c.d.classKinds, c.d.classKindIdx[n.Kind], what)
		}
		c.checkExtra(&n.Extra, c.d.classAttrs, c.d.classKindAttr, what)
	}
	acceptFilters := def.ClassFilters && (def.Model == tcClsactHook || !n.Implicit)
	if !acceptFilters && len(n.Filters) != 0 && c.fail("%v: does not accept filters", what) {
		n.Filters = nil
	}
	var children []*TCNode
	leaf := len(n.Children) != 0 && n.Children[0].Role == TCQdisc
	for _, ch := range n.Children {
		switch {
		case def.Model == tcClsactHook:
			c.fail("%v: clsact hook has children", what)
		case leaf:
			chDef := c.d.qdiscDef(ch.Kind)
			if ch.Role != TCQdisc || len(children) != 0 || chDef == nil || chDef.Placement != tcAnywhere {
				c.fail("%v: bad leaf %v %v", what, ch.Role, ch.Kind)
				continue
			}
			if c.checkQdisc(ch, depth+1) {
				children = append(children, ch)
			}
		default:
			if ch.Role != TCClass || ch.Implicit || n.Implicit || !def.Hierarchical ||
				classDepth >= def.MaxDepth || len(children) >= tcMaxChildren {
				c.fail("%v: bad child class %v %v", what, ch.Role, ch.Kind)
				continue
			}
			if c.checkClass(ch, owner, def, depth+1, classDepth+1, false) {
				children = append(children, ch)
			}
		}
	}
	if c.fix {
		n.Children = children
	}
	return true
}

func (c *tcChecker) checkFilters(n *TCNode) {
	if len(n.Filters) == 0 {
		return
	}
	owner := n.OwnerQdisc()
	classes := make(map[*TCNode]bool)
	if owner != nil {
		ownerDef := tcQdiscDefOf(owner.Kind)
		if ownerDef != nil && ownerDef.Model != tcClsactHook {
			for _, cl := range owner.Classes() {
				classes[cl] = true
			}
		}
	}
	var res []*TCFilter
	for _, f := range n.Filters {
		if c.checkFilter(f, n, classes) {
			res = append(res, f)
		}
	}
	if c.fix {
		n.Filters = res
	}
}

func (c *tcChecker) checkFilter(f *TCFilter, owner *TCNode, classes map[*TCNode]bool) bool {
	d := c.d
	idx, ok := d.filterKindIdx[f.Kind]
	if !ok {
		return !c.fail("bad filter kind %q", f.Kind)
	}
	if c.filters+1 > TCMaxFilters || c.calls+1 > TCMaxTreeCalls {
		c.fail("too many filters (%v) or calls (%v)", c.filters+1, c.calls+1)
		return false
	}
	c.filters++
	c.calls++
	what := "filter " + f.Kind
	if f.Owner != owner && c.fail("%v: bad owner", what) {
		f.Owner = owner
	}
	c.checkOptions(&f.Options, d.filterKinds, idx, what)
	c.checkExtra(&f.Extra, d.filterAttrs, d.filterKindAttr, what)
	// Move *_ACT and *_CLASSID attributes out of the options.
	if acts, classids := tcStripFilterOptions(d, f.Kind, f.Options, false); len(acts)+len(classids) != 0 &&
		c.fail("%v: options contain actions/classid", what) {
		acts, _ = tcStripFilterOptions(d, f.Kind, f.Options, true)
		for _, a := range acts {
			f.Actions = append(f.Actions, &TCAction{Arg: a})
		}
		tcAssignSizes(c.t.Target, f.Options)
	}
	switch f.Kind {
	case "route":
		if h := tcRouteHandle(f.Options); f.Handle != h && c.fail("%v: handle %x != %x", what, f.Handle, h) {
			f.Handle = h
		}
	case "fw", "cgroup", "flow":
		// These kinds can't be created with handle 0.
		if f.Handle == 0 && c.fail("%v: zero handle", what) {
			f.Handle = uint32(c.filters)
		}
	}
	if f.Target != nil && !classes[f.Target] && c.fail("%v: target is not a class of the owner qdisc", what) {
		f.Target = nil
	}
	var actions []*TCAction
	for i, a := range f.Actions {
		ua, ok := a.Arg.(*UnionArg)
		if !ok || ua.Type() != d.actions || ua.Dir() != DirIn || len(actions) >= TCMaxActions {
			c.fail("%v: bad action %v", what, i)
			continue
		}
		kind := tcKindName(d.actions.Fields[ua.Index].Type, 0)
		if a.Kind != kind && c.fail("%v: action kind %q != %q", what, a.Kind, kind) {
			a.Kind = kind
		}
		prio := tcArgField(ua, "nla_type")
		if tcConstVal(prio) != uint64(len(actions)+1) && c.fail("%v: action %v has prio %v", what, i, tcConstVal(prio)) {
			tcSetConst(prio, uint64(len(actions)+1))
		}
		c.checkDetached(ua, what)
		actions = append(actions, a)
	}
	// Avoid the action index livelock (see tcLivelockActionIndexes).
	args := make([]Arg, len(actions))
	for i, a := range actions {
		args[i] = a.Arg
	}
	for _, v := range tcLivelockActionIndexes(d, args) {
		if v.Val != 0 && c.fail("%v: possibly conflicting action index %v", what, v.Val) {
			v.Val = 0
		}
	}
	if c.fix {
		f.Actions = actions
	}
	return true
}

// tcLivelockActionIndexes returns the index fields of actions in the action list acts
// (tca_actions args, e.g. a filter's *_ACT attribute) that must be 0 to avoid a livelock:
// two actions of the same kind in one list that end up with the same index (explicitly,
// or one explicit index equal to the index auto-allocated for an earlier action with
// index 0) make tc_new_tfilter replay forever: tcf_idr_check_alloc returns -EAGAIN for
// the index reserved by the first one, the whole request is replayed with RTNL held,
// and the machine hangs in an unkillable state. So the indexes of all actions of a kind
// that occurs several times in the list are returned.
func tcLivelockActionIndexes(d *tcDesc, acts []Arg) []*ConstArg {
	kinds := make(map[string]int)
	kindOf := func(a Arg) string {
		ua, ok := a.(*UnionArg)
		if !ok || ua.Type() != d.actions {
			return ""
		}
		return tcKindName(d.actions.Fields[ua.Index].Type, 0)
	}
	for _, a := range acts {
		if kind := kindOf(a); kind != "" {
			kinds[kind]++
		}
	}
	var res []*ConstArg
	for _, a := range acts {
		if kind := kindOf(a); kind != "" && kinds[kind] > 1 {
			res = append(res, tcActionIndexes(a)...)
		}
	}
	return res
}

// NeutralizeTCActionIndexes sets to 0 the indexes of actions that could livelock the
// kernel (see tcLivelockActionIndexes) in every action list of a sendmsg$nl_route_sched
// (or syz_tc_nl) call, except RTM_NEWACTION messages (tcf_action_add bounds its -EAGAIN replays).
// It is meant to be used by the target's Neutralize callback. Returns true if c was changed.
// Squashed (ANY) messages are not handled.
func (target *Target) NeutralizeTCActionIndexes(c *Call) bool {
	d := target.tcDesc()
	if d == nil || !d.isSched(c.Meta) {
		return false
	}
	if u, ok := tcArgField(c.Args[1], "vec", "addr").(*PointerArg); ok && u.Res != nil {
		idx, ok := d.opIdx["newtaction"]
		if msg, isMsg := u.Res.(*UnionArg); ok && isMsg && msg.Type() == d.msg && msg.Index == idx {
			return false
		}
	}
	changed := false
	ForeachArg(c, func(arg Arg, _ *ArgCtx) {
		g, ok := arg.(*GroupArg)
		if !ok {
			return
		}
		if at, ok := g.Type().(*ArrayType); !ok || at.Elem != d.actions {
			return
		}
		for _, v := range tcLivelockActionIndexes(d, g.Inner) {
			if v.Val != 0 {
				v.Val = 0
				changed = true
			}
		}
	})
	return changed
}

// tcActionIndexes returns the index fields (tc_gen.index or tc_police.index) of the
// parameter attributes of an action (tca_actions arg).
func tcActionIndexes(act Arg) []*ConstArg {
	opts, ok := tcArgField(act, "payload", "TCA_ACT_OPTIONS", "payload").(*GroupArg)
	if !ok {
		return nil
	}
	attrs := opts.Inner
	if tcAttrArray(opts) == nil {
		// police: array[array[police_policy]].
		attrs = nil
		for _, inner := range opts.Inner {
			if arr := tcAttrArray(inner); arr != nil {
				attrs = append(attrs, arr.Inner...)
			}
		}
	}
	var res []*ConstArg
	for _, e := range attrs {
		if _, ok := e.(*UnionArg); !ok {
			continue
		}
		p := tcAttrPayload(e)
		for _, path := range [][]string{{"index"}, {"tc_gen", "index"}, {"sel", "tc_gen", "index"}} {
			if v, ok := tcArgField(p, path...).(*ConstArg); ok {
				res = append(res, v)
				break
			}
		}
	}
	return res
}

// tcStripFilterOptions finds (and if remove, removes) *_ACT and *_CLASSID attributes
// in filter options. Returns the actions (tca_actions args) and classid values.
func tcStripFilterOptions(d *tcDesc, kind string, opts Arg, remove bool) ([]Arg, []uint32) {
	arr := tcPolicyArray(opts)
	if arr == nil {
		return nil, nil
	}
	actIdx, clsIdx := d.filterAct[kind], d.filterClassid[kind]
	var acts []Arg
	var classids []uint32
	var keep []Arg
	for _, e := range arr.Inner {
		ua := e.(*UnionArg)
		switch {
		case ua.Index == actIdx && actIdx >= 0:
			if list, ok := tcArgField(ua, "payload").(*GroupArg); ok {
				acts = append(acts, list.Inner...)
				if remove {
					list.Inner = nil
				}
			}
		case ua.Index == clsIdx && clsIdx >= 0:
			classids = append(classids, tcHandleVal(tcArgField(ua, "payload")))
		default:
			keep = append(keep, e)
		}
	}
	if remove {
		arr.Inner = keep
	}
	return acts, classids
}

// tcSortedKeys returns map keys in sorted order (for determinism).
func tcSortedKeys(m map[string]int) []string {
	var keys []string
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// Trim removes filters and nodes (last in preorder first) until the tree is lowered
// into at most maxCalls calls (see CallCount). The tree is normalized with Fix.
func (t *TCTree) Trim(maxCalls int) {
	t.Fix()
	for t.CallCount() > maxCalls {
		if filters := t.Filters(); len(filters) != 0 {
			f := filters[len(filters)-1]
			f.Owner.Filters = f.Owner.Filters[:len(f.Owner.Filters)-1]
			continue
		}
		nodes := t.Nodes()
		var victim *TCNode
		for i := len(nodes) - 1; i >= 0 && victim == nil; i-- {
			if n := nodes[i]; !n.Implicit && n.Parent != nil {
				victim = n
			}
		}
		switch {
		case victim != nil:
			p := victim.Parent
			for i, c := range p.Children {
				if c == victim {
					p.Children = append(p.Children[:i:i], p.Children[i+1:]...)
					break
				}
			}
		case t.Ingress != nil:
			t.Ingress = nil
		default:
			t.Root = nil
		}
		t.Fix()
	}
}
