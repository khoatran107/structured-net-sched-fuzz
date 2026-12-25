// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

// TC timeline: the second dimension of TC 2D fuzzing.
//
// A TC program consists of the lowered tree (see tc_lower.go) followed by the
// timeline: activities on the live qdisc tree, such as traffic through lo,
// runtime changes/replacements/grafts/deletions of tree objects, dumps and device
// events. Timeline ops are emitted as ordinary syzkaller calls that target the
// objects of the lifted tree with exact handles. This file contains the timeline op
// generators, the timeline mutator (mutateTCTimeline) and the generation hook that
// appends timeline ops to freshly generated tree programs.

package prog

import (
	"sort"
)

// Netlink flags used by timeline ops (include/uapi/linux/netlink.h).
const (
	tlNlmFReplace = 0x100
	tlNlmFDump    = 0x300
)

const (
	// tlGenMaxOps is the max number of timeline ops appended to a generated TC program.
	tlGenMaxOps = 6
	// tlMaxBurst is the max number of messages in a sendmmsg burst.
	tlMaxBurst = 32
	// tlOpAttempts is the number of op generation attempts before giving up.
	tlOpAttempts = 8
)

// tlOp is a timeline op generator. gen appends calls to g.calls and returns false if
// the op is not applicable to the tree (or does not fit into g.max calls).
type tlOp struct {
	name    string
	weight  int
	traffic bool
	gen     func(g *tlGen) bool
}

// tlOps are the timeline op generators with their weights.
var tlOps = []*tlOp{
	// Traffic through lo: egress tree + ingress/clsact.
	{name: "udp", weight: 9, traffic: true, gen: (*tlGen).opUDP},
	{name: "udp_burst", weight: 8, traffic: true, gen: (*tlGen).opUDPBurst},
	{name: "tcp", weight: 4, traffic: true, gen: (*tlGen).opTCP},
	{name: "tcp_flow", weight: 3, traffic: true, gen: (*tlGen).opTCPFlow},
	{name: "icmp", weight: 4, traffic: true, gen: (*tlGen).opICMP},
	{name: "packet", weight: 10, traffic: true, gen: (*tlGen).opPacket},
	// Runtime changes of the live tree.
	{name: "qdisc_change", weight: 6, gen: (*tlGen).opQdiscChange},
	{name: "qdisc_graft", weight: 5, gen: (*tlGen).opQdiscGraft},
	{name: "class_change", weight: 5, gen: (*tlGen).opClassChange},
	{name: "filter_change", weight: 4, gen: (*tlGen).opFilterChange},
	{name: "qdisc_del", weight: 3, gen: (*tlGen).opQdiscDel},
	{name: "class_del", weight: 3, gen: (*tlGen).opClassDel},
	{name: "filter_del", weight: 3, gen: (*tlGen).opFilterDel},
	{name: "chain_del", weight: 1, gen: (*tlGen).opChainDel},
	{name: "action", weight: 2, gen: (*tlGen).opAction},
	{name: "dump", weight: 4, gen: (*tlGen).opDump},
	{name: "link", weight: 3, gen: (*tlGen).opLink},
}

var tlOpMap = func() map[string]*tlOp {
	m := make(map[string]*tlOp)
	for _, op := range tlOps {
		m[op.name] = op
	}
	return m
}()

// tlGen generates timeline ops for a lifted tree.
type tlGen struct {
	r      *randGen
	s      *state
	target *Target
	d      *tcDesc
	t      *TCTree
	h      map[*TCNode]uint32 // handles of tree nodes as used by the program
	sock   *ResultArg         // netlink route socket of the tree (may be nil)
	dev    *ResultArg         // ifindex resource of tc_veth0 (TCDevVeth trees, may be nil)
	peer   *ResultArg         // ifindex resource of tc_veth1 (created on demand)
	max    int                // max number of calls an op may emit
	calls  []*Call
	tg     *tcGen
	// rejected nodes/filters of the tree (see TCLift.Rejected): ops prefer other targets.
	rejected        map[*TCNode]bool
	rejectedFilters map[*TCFilter]bool
}

func (r *randGen) newTLGen(s *state, l *TCLift, maxCalls int) *tlGen {
	t := l.Tree
	t.Relink()
	h := t.AssignHandles()
	// Prefer the handles that the program actually uses (they differ from the
	// canonical ones if the program has not been rebuilt yet).
	for old, n := range l.OldHandles {
		if _, ok := h[n]; ok {
			h[n] = old
		}
	}
	return &tlGen{
		r:      r,
		s:      s,
		target: r.target,
		d:      r.target.tcDesc(),
		t:      t,
		h:      h,
		sock:   l.Sock,
		dev:    l.DevRes,
		max:    maxCalls,
		tg:     r.newTCGen(t, 1),

		rejected:        l.Rejected,
		rejectedFilters: l.RejectedFilters,
	}
}

// pickNode picks a random node of list preferring the nodes the kernel did not reject
// (ops on nodes that don't exist are mostly wasted, but they exercise error paths).
func (g *tlGen) pickNode(list []*TCNode) *TCNode {
	return tcPickAccepted(g.r, list, func(n *TCNode) bool { return g.rejected[n] }, tcAcceptedPercent)
}

// pickFilter picks a random filter of list preferring the filters the kernel did not reject.
func (g *tlGen) pickFilter(list []*TCFilter) *TCFilter {
	return tcPickAccepted(g.r, list, func(f *TCFilter) bool {
		return g.rejectedFilters[f] || f.Owner != nil && g.rejected[f.Owner]
	}, tcAcceptedPercent)
}

// tcPickAccepted picks a random element of list (which must not be empty); with
// probability pct (in percent) only among elements that are not rejected (if any).
// Consumes no extra randomness if no element is rejected.
func tcPickAccepted[T any](r *randGen, list []T, rejected func(T) bool, pct int) T {
	var ok []T
	for _, e := range list {
		if !rejected(e) {
			ok = append(ok, e)
		}
	}
	if len(ok) != 0 && len(ok) != len(list) && r.Intn(100) < pct {
		return ok[r.Intn(len(ok))]
	}
	return list[r.Intn(len(list))]
}

// gen runs op and returns the emitted calls, or nil if the op failed.
func (g *tlGen) gen(op *tlOp) []*Call {
	g.calls = nil
	dev, peer := g.dev, g.peer
	if g.max <= 0 || !op.gen(g) || len(g.calls) == 0 || len(g.calls) > g.max {
		tlDiscard(g.calls)
		g.calls = nil
		g.dev, g.peer = dev, peer
		return nil
	}
	calls := g.calls
	g.calls = nil
	return calls
}

// randomOp generates a random op (a traffic op if traffic is set).
func (g *tlGen) randomOp(traffic bool) []*Call {
	for i := 0; i < tlOpAttempts; i++ {
		if calls := g.gen(g.chooseOp(traffic)); calls != nil {
			return calls
		}
	}
	return nil
}

func (g *tlGen) chooseOp(traffic bool) *tlOp {
	total := 0
	for _, op := range tlOps {
		if !traffic || op.traffic {
			total += op.weight
		}
	}
	v := g.r.Intn(total)
	for _, op := range tlOps {
		if traffic && !op.traffic {
			continue
		}
		if v -= op.weight; v < 0 {
			return op
		}
	}
	return tlOps[0]
}

// tlDiscard unlinks resource references of calls that are thrown away.
func tlDiscard(calls []*Call) {
	for _, c := range calls {
		for _, arg := range c.Args {
			removeArg(arg)
		}
		if c.Ret != nil {
			removeArg(c.Ret)
		}
	}
}

func (g *tlGen) room() int {
	return g.max - len(g.calls)
}

// enabled returns true if all calls exist and are enabled in the choice table.
func (g *tlGen) enabled(names ...string) bool {
	for _, name := range names {
		meta := g.target.SyscallMap[name]
		if meta == nil || meta.Attrs.Disabled || g.s.ct != nil && !g.s.ct.Generatable(meta.ID) {
			return false
		}
	}
	return true
}

func (g *tlGen) constVal(name string, def uint64) uint64 {
	if v, ok := g.target.ConstMap[name]; ok {
		return v
	}
	return def
}

// ---------------------------------------------------------------------------
// Call builder.

// tlSpec describes how to build the arguments of a call. Entries are keyed by paths
// of field names separated by '.', starting with the syscall argument name. Pointers
// and unions are transparent (the pointee/option has the same path as the pointer/union),
// array elements have path "<array>[]". Args that are not mentioned are generated
// randomly (random specs) or set to default values.
type tlSpec struct {
	fn     map[string]tlSetter
	union  map[string]string
	count  map[string]int
	rnd    map[string]bool
	random bool
}

// tlSetter builds the arg at a path. Value setters (val/res) look through pointers.
type tlSetter struct {
	fn    func(typ Type, dir Dir) Arg
	value bool
}

func tlNewSpec(random bool) *tlSpec {
	return &tlSpec{
		fn:     make(map[string]tlSetter),
		union:  make(map[string]string),
		count:  make(map[string]int),
		rnd:    make(map[string]bool),
		random: random,
	}
}

func (sp *tlSpec) set(path string, fn func(typ Type, dir Dir) Arg) *tlSpec {
	sp.fn[path] = tlSetter{fn: fn}
	return sp
}

// val sets an int/flags/const/resource value.
func (sp *tlSpec) val(path string, v uint64) *tlSpec {
	sp.fn[path] = tlSetter{value: true, fn: func(typ Type, dir Dir) Arg {
		if _, ok := typ.(*ResourceType); ok {
			return MakeResultArg(typ, dir, nil, v)
		}
		return MakeConstArg(typ, dir, v)
	}}
	return sp
}

// res makes the resource arg refer to res.
func (sp *tlSpec) res(path string, res *ResultArg) *tlSpec {
	sp.fn[path] = tlSetter{value: true, fn: func(typ Type, dir Dir) Arg {
		return MakeResultArg(typ, dir, res, 0)
	}}
	return sp
}

func (sp *tlSpec) nilPtr(path string) *tlSpec {
	return sp.set(path, func(typ Type, dir Dir) Arg {
		return MakeSpecialPointerArg(typ, dir, 0)
	})
}

// opt selects the union option name.
func (sp *tlSpec) opt(path, name string) *tlSpec {
	sp.union[path] = name
	return sp
}

// n sets the number of array elements.
func (sp *tlSpec) n(path string, n int) *tlSpec {
	sp.count[path] = n
	return sp
}

// rand makes the arg random (in non-random specs).
func (sp *tlSpec) rand(path string) *tlSpec {
	sp.rnd[path] = true
	return sp
}

type tlBuilder struct {
	g     *tlGen
	sp    *tlSpec
	pre   map[string]bool
	extra []*Call
}

func (sp *tlSpec) prefixes() map[string]bool {
	pre := make(map[string]bool)
	add := func(k string) {
		pre[k] = true
		for i := 0; i < len(k); i++ {
			if k[i] == '.' || k[i] == '[' {
				pre[k[:i]] = true
			}
		}
	}
	for k := range sp.fn {
		add(k)
	}
	for k := range sp.union {
		add(k)
	}
	for k := range sp.count {
		add(k)
	}
	for k := range sp.rnd {
		add(k)
	}
	return pre
}

// call builds a call according to the spec and appends it (and any calls created
// for its arguments) to g.calls.
func (g *tlGen) call(name string, sp *tlSpec) *Call {
	meta := g.target.SyscallMap[name]
	b := &tlBuilder{g: g, sp: sp, pre: sp.prefixes()}
	args := make([]Arg, len(meta.Args))
	for i, f := range meta.Args {
		args[i] = b.build(f.Type, f.Dir(DirIn), f.Name)
	}
	c := MakeCall(meta, args)
	more, _ := g.r.patchConditionalFields(c, g.s)
	g.target.assignSizesCall(c)
	g.calls = append(g.calls, b.extra...)
	g.calls = append(g.calls, more...)
	g.calls = append(g.calls, c)
	return c
}

func (b *tlBuilder) build(typ Type, dir Dir, path string) Arg {
	if e, ok := b.sp.fn[path]; ok {
		if _, isPtr := typ.(*PtrType); !isPtr || !e.value {
			return e.fn(typ, dir)
		}
	}
	if b.sp.rnd[path] {
		return b.leaf(typ, dir, true)
	}
	if !b.pre[path] {
		return b.leaf(typ, dir, b.sp.random)
	}
	switch t := typ.(type) {
	case *PtrType:
		inner := b.build(t.Elem, t.ElemDir, path)
		return b.g.r.allocAddr(b.g.s, t, dir, inner.Size(), inner)
	case *StructType:
		inner := make([]Arg, len(t.Fields))
		for i, f := range t.Fields {
			inner[i] = b.build(f.Type, f.Dir(dir), path+"."+f.Name)
		}
		return MakeGroupArg(t, dir, inner)
	case *UnionType:
		idx := 0
		if name, ok := b.sp.union[path]; ok {
			if idx = tcUnionFieldIdx(t, name); idx < 0 {
				panic("no union option " + name + " in " + t.Name())
			}
		}
		f := t.Fields[idx]
		return MakeUnionArg(t, dir, b.build(f.Type, f.Dir(dir), path), idx)
	case *ArrayType:
		n, ok := b.sp.count[path]
		if !ok {
			n = 1
		}
		var inner []Arg
		for i := 0; i < n; i++ {
			inner = append(inner, b.build(t.Elem, dir, path+"[]"))
		}
		return MakeGroupArg(t, dir, inner)
	}
	return b.leaf(typ, dir, b.sp.random)
}

func (b *tlBuilder) leaf(typ Type, dir Dir, random bool) Arg {
	r := b.g.r
	if !random {
		return (&tcLowerer{r: r, s: b.g.s}).defaultArg(typ, dir)
	}
	old := r.genDefaultResource
	r.genDefaultResource = true
	arg, calls := r.generateArg(b.g.s, typ, dir)
	r.genDefaultResource = old
	b.extra = append(b.extra, calls...)
	return arg
}

// ---------------------------------------------------------------------------
// Tree helpers.

func (g *tlGen) qdiscs() []*TCNode {
	var res []*TCNode
	for _, n := range g.t.Nodes() {
		if n.Role == TCQdisc {
			res = append(res, n)
		}
	}
	return res
}

// classes returns classes of the tree; explicit only if explicit is set.
// clsact hooks are never returned.
func (g *tlGen) classes(explicit bool) []*TCNode {
	var res []*TCNode
	for _, n := range g.t.Nodes() {
		if n.Role != TCClass || explicit && n.Implicit {
			continue
		}
		if q := n.OwnerQdisc(); q != nil && tcQdiscDefOf(q.Kind).Model == tcClsactHook {
			continue
		}
		res = append(res, n)
	}
	return res
}

func (g *tlGen) filterNodes() []*TCNode {
	var res []*TCNode
	for _, n := range g.t.Nodes() {
		if n.AcceptsFilters() {
			res = append(res, n)
		}
	}
	return res
}

func (g *tlGen) parentHandle(n *TCNode) uint32 {
	switch {
	case n == g.t.Root:
		return tcHRoot
	case n == g.t.Ingress:
		return tcHIngress
	case n.Parent != nil:
		return g.h[n.Parent]
	}
	return 0
}

func tlPick[T any](r *randGen, list []T) T {
	return list[r.Intn(len(list))]
}

// tlFilterPrio returns the priority the filter was created with (see tcLowerer.filters).
func tlFilterPrio(f *TCFilter) uint32 {
	if f.Owner != nil {
		for i, f1 := range f.Owner.Filters {
			if f1 == f {
				return uint32(i + 1)
			}
		}
	}
	return 1
}

// tlFilterHandle returns the (likely) handle of an existing filter: the explicit one
// or the one the kernel allocates for the first filter of the kind.
func tlFilterHandle(f *TCFilter) uint32 {
	if f.Handle != 0 {
		return f.Handle
	}
	switch f.Kind {
	case "u32":
		return 0x80000800
	case "route":
		return 0
	}
	return 1
}

func tlFilterInfo(f *TCFilter) uint32 {
	return tlFilterPrio(f)<<16 | uint32(tcHtons(f.Protocol))
}

// veth returns true if the tree is on tc_veth0.
func (g *tlGen) veth() bool {
	return g.t.Dev == TCDevVeth
}

// vethIfindex returns the ifindex resource of tc_veth0 (or of tc_veth1 if peer is set),
// emitting an ioctl$sock_SIOCGIFINDEX_tc call if necessary. Returns nil on failure.
func (g *tlGen) vethIfindex(peer bool) *ResultArg {
	res, name := &g.dev, tcVethName
	if peer {
		res, name = &g.peer, tcVethPeerName
	}
	if *res != nil {
		return *res
	}
	if g.room() < 2 || !g.enabled(tcIfindexCall) || g.sock == nil && !g.enabled("socket$nl_route") {
		return nil
	}
	c := g.call(tcIfindexCall, tlNewSpec(false).res("fd", g.nlSock(false)).
		set("arg.ifr_ifrn", func(typ Type, dir Dir) Arg {
			buf := make([]byte, typ.Size())
			copy(buf, name)
			return MakeDataArg(typ, dir, buf)
		}))
	_, *res = tcIfindexCallInfo(c)
	return *res
}

// ifindex makes the ifindex arg at path refer to the tree's device.
func (g *tlGen) ifindex(sp *tlSpec, path string) *tlSpec {
	if g.veth() {
		if dev := g.vethIfindex(false); dev != nil {
			return sp.res(path, dev)
		}
	}
	return sp.val(path, g.t.Ifindex)
}

// retargetIfindex points an existing ifindex arg to the tree's device. If keepOther is
// set, references to other devices (e.g. tc_veth1) are kept.
func (g *tlGen) retargetIfindex(arg *ResultArg, keepOther bool) {
	if arg == nil || keepOther && arg.Res != nil && arg.Res != g.dev {
		return
	}
	if g.veth() {
		if g.dev != nil {
			tcSetIfindex(arg, g.t, g.dev)
		}
		return
	}
	tcSetIfindex(arg, g.t, nil)
}

// mqPrioRoot returns true if the root qdisc maps skb->priority to traffic classes.
func (g *tlGen) mqPrioRoot() bool {
	return g.t.Root != nil && (g.t.Root.Kind == "mqprio" || g.t.Root.Kind == "taprio")
}

// hasKind returns true if the tree has a qdisc of one of the kinds.
func (g *tlGen) hasKind(kinds ...string) bool {
	for _, n := range g.qdiscs() {
		for _, k := range kinds {
			if n.Kind == k {
				return true
			}
		}
	}
	return false
}

// priority returns a value for SO_PRIORITY: classids of the tree make htb/prio/drr/
// hfsc/qfq/ets classify by skb->priority; mqprio/taprio map priorities 0..15 to
// traffic classes (and thus to TX queues).
func (g *tlGen) priority() uint64 {
	r := g.r
	if g.mqPrioRoot() && r.bin() {
		return uint64(r.Intn(16))
	}
	if classes := g.classes(false); len(classes) != 0 && r.nOutOf(3, 5) {
		return uint64(g.h[g.pickNode(classes)])
	}
	if g.t.Root != nil && r.oneOf(3) {
		qdiscs := g.qdiscs()
		if q := g.pickNode(qdiscs); q != g.t.Ingress {
			return uint64(g.h[q])
		}
	}
	return uint64(r.Intn(16))
}

// mark returns a value for SO_MARK: handles of fw filters match skb->mark.
func (g *tlGen) mark() uint64 {
	r := g.r
	var fw, any []uint32
	for _, f := range g.t.Filters() {
		if f.Handle == 0 {
			continue
		}
		any = append(any, f.Handle)
		if f.Kind == "fw" {
			fw = append(fw, f.Handle)
		}
	}
	switch {
	case len(fw) != 0 && r.nOutOf(3, 4):
		return uint64(tlPick(r, fw))
	case len(any) != 0 && r.oneOf(2):
		return uint64(tlPick(r, any))
	}
	return uint64(r.Intn(17))
}

// tos returns a value for IP_TOS/IPV6_TCLASS (dsfield, ECN bits for red/codel/pie/...).
func (g *tlGen) tos() uint64 {
	vals := []uint64{0x0, 0x1, 0x2, 0x3, 0x10, 0x08, 0x04, 0xb8, 0x28, 0xfc, 0xff}
	if g.r.oneOf(8) {
		return uint64(g.r.Intn(256))
	}
	return tlPick(g.r, vals)
}

func (g *tlGen) sendFlags() uint64 {
	flags := g.constVal("MSG_DONTWAIT", 0x40)
	if g.r.oneOf(10) {
		flags |= g.constVal("MSG_MORE", 0x8000)
	}
	return flags
}

// ---------------------------------------------------------------------------
// Traffic ops.

const (
	tlFamPacket = iota
	tlFamIPv4
	tlFamIPv6
)

// sockopts emits a few setsockopt calls on fd that steer packets into tree classes.
func (g *tlGen) sockopts(fd *ResultArg, fam int) {
	r := g.r
	if g.room() > 1 && r.nOutOf(2, 3) && g.enabled("setsockopt$sock_int") {
		g.setsockopt("setsockopt$sock_int", g.constVal("SO_PRIORITY", 12), g.priority(), fd)
	}
	if g.room() > 1 && r.oneOf(3) && g.enabled("setsockopt$sock_int") {
		g.setsockopt("setsockopt$sock_int", g.constVal("SO_MARK", 36), g.mark(), fd)
	}
	if g.room() > 1 && r.oneOf(3) {
		switch {
		case fam == tlFamIPv4 && g.enabled("setsockopt$inet_int"):
			g.setsockopt("setsockopt$inet_int", g.constVal("IP_TOS", 1), g.tos(), fd)
		case fam == tlFamIPv6 && g.enabled("setsockopt$inet6_int"):
			g.setsockopt("setsockopt$inet6_int", g.constVal("IPV6_TCLASS", 67), g.tos(), fd)
		}
	}
	if g.room() > 1 && g.hasKind("taprio", "etf") && r.bin() && g.enabled(tlTxtimeCall) {
		// SO_TXTIME: etf and txtime-assist taprio schedule by skb->tstamp.
		clock := uint64(tcClockTAI)
		if r.oneOf(5) {
			clock = g.constVal("CLOCK_MONOTONIC", 1)
		}
		g.call(tlTxtimeCall, tlNewSpec(false).res("fd", fd).val("optval.clockid", clock).
			val("optval.flags", uint64(r.Intn(4))))
	}
}

// tlTxtimeCall is the SO_TXTIME variant from socket_netlink_tc_custom.txt.
const tlTxtimeCall = "setsockopt$sock_txtime_tc"

func (g *tlGen) setsockopt(name string, opt, val uint64, fd *ResultArg) *Call {
	return g.call(name, tlNewSpec(false).res("fd", fd).val("optname", opt).val("optval", val))
}

func (g *tlGen) socket(name string) *ResultArg {
	return g.call(name, tlNewSpec(false)).Ret
}

// dst sets the destination address at path (sockaddr_in/sockaddr_in6): 172.30.0.2 (the
// remote end of tc_veth0) for IPv4 on tc_veth0 trees, otherwise 127.0.0.1/::1 (lo).
func (g *tlGen) dst(sp *tlSpec, path string, fam int) *tlSpec {
	if g.veth() && fam == tlFamIPv4 {
		return sp.opt(path+".addr", "tc_remote")
	}
	return tlLoopback(sp, path, fam)
}

// loopback sets the address at path (sockaddr_in/sockaddr_in6) to 127.0.0.1/::1.
func tlLoopback(sp *tlSpec, path string, fam int) *tlSpec {
	sp.opt(path+".addr", "loopback")
	if fam == tlFamIPv6 {
		sp.val(path+".flow", 0).val(path+".scope", 0)
	}
	return sp
}

func tlInetNames(fam int) (udp, tcp, icmp, send, sendmmsg, sendICMP, bind string) {
	if fam == tlFamIPv6 {
		return "socket$inet6_udp", "socket$inet6_tcp", "socket$inet6_icmp", "sendto$inet6",
			"sendmmsg$inet6", "sendto$inet6_icmp_tc", "bind$inet6"
	}
	return "socket$inet_udp", "socket$inet_tcp", "socket$inet_icmp", "sendto$inet",
		"sendmmsg$inet", "sendto$inet_icmp_tc", "bind$inet"
}

func (g *tlGen) inetFam() int {
	// IPv6 traffic of tc_veth0 trees would go through lo (only IPv4 is routed to
	// tc_veth0); IPv6 frames are sent with AF_PACKET.
	if g.veth() || g.r.nOutOf(3, 5) {
		return tlFamIPv4
	}
	return tlFamIPv6
}

// opUDP: UDP datagrams to the loopback address (to 172.30.0.2 on tc_veth0 trees,
// from several sockets: every socket has its own tx hash and thus its own TX queue).
func (g *tlGen) opUDP() bool {
	fam := g.inetFam()
	sock, _, _, send, _, _, _ := tlInetNames(fam)
	if g.room() < 2 || !g.enabled(sock, send) {
		return false
	}
	socks := 1
	if g.veth() {
		socks += g.r.biasedRand(3, 3)
	}
	for j := 0; j < socks && g.room() >= 2; j++ {
		fd := g.socket(sock)
		g.sockopts(fd, fam)
		for i := 0; i < 1+g.r.biasedRand(3, 3) && g.room() > 0; i++ {
			g.sendto(send, fd, fam, g.sendFlags())
		}
	}
	return true
}

func (g *tlGen) sendto(name string, fd *ResultArg, fam int, flags uint64) *Call {
	sp := tlNewSpec(true).res("fd", fd).val("f", flags)
	return g.call(name, g.dst(sp, "addr", fam))
}

// opUDPBurst: sendmmsg with many datagrams to fill queues (drops, ECN marking, overlimits).
func (g *tlGen) opUDPBurst() bool {
	fam := g.inetFam()
	sock, _, _, _, sendmmsg, _, _ := tlInetNames(fam)
	if g.room() < 2 || !g.enabled(sock, sendmmsg) {
		return false
	}
	fd := g.socket(sock)
	g.sockopts(fd, fam)
	for i := 0; i < 1+g.r.biasedRand(2, 4) && g.room() > 0; i++ {
		n := 2 + g.r.biasedRand(tlMaxBurst-1, 3)
		sp := tlNewSpec(true).res("fd", fd).val("f", g.sendFlags()).n("mmsg", n).
			nilPtr("mmsg[].msg_hdr.msg_control")
		g.dst(sp, "mmsg[].msg_hdr.msg_name", fam)
		g.call(sendmmsg, sp)
	}
	return true
}

// opTCP: TCP SYN (with data) to the loopback address via non-blocking TCP fast open
// (no listener: answered with RST).
func (g *tlGen) opTCP() bool {
	fam := g.inetFam()
	_, sock, _, send, _, _, _ := tlInetNames(fam)
	if g.room() < 2 || !g.enabled(sock, send) {
		return false
	}
	fd := g.socket(sock)
	g.sockopts(fd, fam)
	g.sendto(send, fd, fam, g.constVal("MSG_FASTOPEN", 0x20000000)|g.constVal("MSG_DONTWAIT", 0x40))
	return true
}

// opTCPFlow: a real TCP connection over lo (handshake, data, ACKs).
// tc_veth0 has no peer that answers: a SYN (retransmitted) to 172.30.0.2 instead.
func (g *tlGen) opTCPFlow() bool {
	if g.veth() {
		return g.opTCP()
	}
	fam := g.inetFam()
	_, sock, _, send, _, _, bind := tlInetNames(fam)
	if g.room() < 5 || !g.enabled(sock, send, bind, "listen") {
		return false
	}
	port := uint64(20000 + g.r.Intn(5))
	srv := g.socket(sock)
	g.call(bind, tlLoopback(tlNewSpec(false).res("fd", srv).val("addr.port", port), "addr", fam))
	g.call("listen", tlNewSpec(false).res("fd", srv).val("backlog", 64))
	cli := g.socket(sock)
	g.sockopts(cli, fam)
	sp := tlNewSpec(true).res("fd", cli).val("addr.port", port).
		val("f", g.constVal("MSG_FASTOPEN", 0x20000000)|g.constVal("MSG_DONTWAIT", 0x40))
	g.call(send, tlLoopback(sp, "addr", fam))
	for i := 0; i < g.r.biasedRand(3, 3) && g.room() > 0; i++ {
		g.call(send, tlNewSpec(true).res("fd", cli).val("f", g.sendFlags()).nilPtr("addr"))
	}
	return true
}

// opICMP: ping (echo request + reply) over lo.
func (g *tlGen) opICMP() bool {
	fam := g.inetFam()
	_, _, sock, _, _, send, _ := tlInetNames(fam)
	if g.room() < 2 || !g.enabled(sock, send) {
		return false
	}
	fd := g.socket(sock)
	g.sockopts(fd, fam)
	for i := 0; i < 1+g.r.biasedRand(3, 3) && g.room() > 0; i++ {
		g.sendto(send, fd, fam, g.sendFlags())
	}
	return true
}

// ethKind chooses the frame type for raw packets, preferring protocols of the tree's
// filters: returns the eth2_packet option, whether to add a VLAN tag and the ethertype.
func (g *tlGen) ethKind() (string, bool, uint16) {
	r := g.r
	var protos []uint16
	for _, f := range g.t.Filters() {
		if f.Protocol != tcEthPAll {
			protos = append(protos, f.Protocol)
		}
	}
	if len(protos) != 0 && r.nOutOf(7, 10) {
		switch proto := tlPick(r, protos); proto {
		case tcEthPIP:
			return "ipv4", false, proto
		case tcEthPIPv6:
			return "ipv6", false, proto
		case tcEthPARP:
			return "arp", false, proto
		case tcEthP8021Q:
			return tlPick(r, []string{"ipv4", "ipv6"}), true, proto
		default:
			return "generic", false, proto
		}
	}
	switch v := r.Intn(11); {
	case v < 5:
		return "ipv4", false, tcEthPIP
	case v < 8:
		return "ipv6", false, tcEthPIPv6
	case v < 9:
		return "arp", false, tcEthPARP
	case v < 10:
		return tlPick(r, []string{"ipv4", "ipv6"}), true, tcEthP8021Q
	default:
		return "generic", false, uint16(r.Intn(1 << 16))
	}
}

// opPacket: raw ethernet frames on an AF_PACKET socket bound to the tree's device.
func (g *tlGen) opPacket() bool {
	if g.room() < 2 || !g.enabled("socket$packet", "sendto$packet_tc") {
		return false
	}
	fd := g.call("socket$packet", tlNewSpec(false).val("type", g.constVal("SOCK_RAW", 3))).Ret
	g.sockopts(fd, tlFamPacket)
	// On tc_veth0 trees with an ingress qdisc, frames sent on tc_veth1 are received by
	// tc_veth0 (ingress/clsact); frames sent on tc_veth0 traverse the egress tree.
	var peer *ResultArg
	if g.veth() && g.t.Ingress != nil && g.r.oneOf(3) {
		peer = g.vethIfindex(true)
	}
	for i := 0; i < 1+g.r.biasedRand(4, 3) && g.room() > 0; i++ {
		kind, vlan, proto := g.ethKind()
		sp := tlNewSpec(true).res("fd", fd).val("f", g.sendFlags()).opt("buf.payload.eth2", kind)
		if peer != nil {
			sp.res("addr.sll_ifindex", peer)
		} else {
			g.ifindex(sp, "addr.sll_ifindex")
		}
		if vlan {
			sp.opt("buf.vtag", "val").opt("buf.vtag.tag_ad", "void")
		} else {
			sp.opt("buf.vtag", "void")
		}
		if kind == "generic" {
			sp.val("buf.payload.eth2.etype", uint64(proto))
		}
		if g.r.oneOf(2) {
			sp.val("addr.sll_protocol", uint64(proto))
		} else {
			sp.val("addr.sll_protocol", tcEthPAll) // parsed from the frame
		}
		g.call("sendto$packet_tc", sp)
	}
	return true
}

// ---------------------------------------------------------------------------
// Control ops (netlink).

// nlSock returns the netlink route socket, creating one if necessary
// (or with a small probability, to use a fresh socket for dumps).
func (g *tlGen) nlSock(fresh bool) *ResultArg {
	if g.sock == nil || fresh {
		return g.socket("socket$nl_route")
	}
	return g.sock
}

// schedName returns the call a timeline netlink message with flags is sent with:
// syz_tc_nl (its errno shows the outcome of the request) if it's enabled, except for
// dumps if sendmsg$nl_route_sched is enabled (syz_tc_nl would read the whole dump).
func (g *tlGen) schedName(flags uint64) string {
	const sendmsg = "sendmsg$nl_route_sched"
	if g.enabled(tcAckCall) && (flags&tlNlmFDump != tlNlmFDump || !g.enabled(sendmsg)) {
		return tcAckCall
	}
	return sendmsg
}

// sched emits syz_tc_nl/sendmsg$nl_route_sched(sock, op{flags, tcmsg{ifindex, handle, parent, info}, attrs}).
func (g *tlGen) sched(sock *ResultArg, op string, flags uint64, handle, parent, info uint32, attrs []Arg) *Call {
	sp := tlNewSpec(false).res("fd", sock).opt("msg.vec.addr", op).
		val("msg.vec.addr.flags", flags).
		set("msg.vec.addr.attrs", func(typ Type, dir Dir) Arg {
			return MakeGroupArg(typ, dir, attrs)
		})
	g.ifindex(sp, "msg.vec.addr.payload.ifindex")
	c := g.call(g.schedName(flags), sp)
	payload := tcArgField(c.Args[1], "vec", "addr", "payload")
	tcSetHandle(tcArgField(payload, "tcm_handle"), handle)
	tcSetHandle(tcArgField(payload, "tcm_parent"), parent)
	tcSetHandle(tcArgField(payload, "tcm_info"), info)
	return c
}

func (g *tlGen) schedOK(min int) bool {
	return g.room() >= min && (g.enabled("sendmsg$nl_route_sched") || g.enabled(tcAckCall)) &&
		(g.sock != nil || g.enabled("socket$nl_route") && g.room() > min)
}

func (g *tlGen) qdiscOptions(n *TCNode) Arg {
	if n.Options != nil && g.r.oneOf(4) {
		return tcCloneArg(n.Options, g.t.Ifindex)
	}
	def := tcQdiscDefOf(n.Kind)
	return g.tg.options(g.d.qdiscKinds, g.d.qdiscKindIdx[n.Kind], def.Required, def.Forbidden)
}

// opQdiscChange: change parameters of an existing qdisc (RTM_NEWQDISC without
// NLM_F_CREATE, or with NLM_F_REPLACE on the same handle).
func (g *tlGen) opQdiscChange() bool {
	qdiscs := g.qdiscs()
	if len(qdiscs) == 0 || !g.schedOK(1) {
		return false
	}
	n := g.pickNode(qdiscs)
	attrs := []Arg{MakeUnionArg(g.d.qdiscAttrs, DirIn, g.qdiscOptions(n), g.d.qdiscKindAttr)}
	flags := uint64(tcNlmFRequest)
	switch v := g.r.Intn(10); {
	case v < 2:
		flags |= tlNlmFReplace
	case v < 4:
		flags |= tlNlmFReplace | tcNlmFCreate
	}
	g.sched(g.nlSock(false), "newqdisc", flags, g.h[n], g.parentHandle(n), 0, attrs)
	return true
}

// opQdiscGraft: replace the root qdisc or the leaf qdisc of a class with a new qdisc
// of a random kind at runtime (RTM_NEWQDISC NLM_F_CREATE|NLM_F_REPLACE, new handle).
func (g *tlGen) opQdiscGraft() bool {
	if !g.schedOK(1) {
		return false
	}
	r := g.r
	// Only classes that already have a leaf qdisc: grafting into an empty slot
	// is a tree operation (the lifter would treat it as a tree node).
	var full []*TCNode
	for _, cl := range g.classes(false) {
		if len(cl.Children) != 0 && cl.Children[0].Role == TCQdisc {
			full = append(full, cl)
		}
	}
	var parent uint32
	placement := tcAnywhere
	switch {
	case g.t.Root != nil && (len(full) == 0 || r.oneOf(4)):
		parent, placement = tcHRoot, tcRootOnly
	case len(full) != 0:
		parent = g.h[g.pickNode(full)]
	default:
		return false
	}
	maxMajor := uint32(0)
	for _, h := range g.h {
		if maj := h >> 16; maj != 0xffff && maj > maxMajor {
			maxMajor = maj
		}
	}
	handle := (maxMajor + 1 + uint32(r.Intn(3))) << 16
	g.tg.budget = 1 + r.Intn(2)
	n := g.tg.qdisc(placement, 1)
	attrs := []Arg{MakeUnionArg(g.d.qdiscAttrs, DirIn, n.Options, g.d.qdiscKindAttr)}
	g.sched(g.nlSock(false), "newqdisc", tcNlmFRequest|tcNlmFCreate|tlNlmFReplace, handle, parent, 0, attrs)
	return true
}

// opClassChange: change parameters of an existing explicit class.
func (g *tlGen) opClassChange() bool {
	classes := g.classes(true)
	if len(classes) == 0 || !g.schedOK(1) {
		return false
	}
	n := g.pickNode(classes)
	idx, ok := g.d.classKindIdx[n.Kind]
	if !ok {
		return false
	}
	var opts Arg
	if n.Options != nil && g.r.oneOf(4) {
		opts = tcCloneArg(n.Options, g.t.Ifindex)
	} else {
		def := tcQdiscDefOf(n.Kind)
		opts = g.tg.options(g.d.classKinds, idx, def.ClassRequired, nil)
		if n.Kind == "htb" {
			tcHtbClassFixup(opts)
		}
	}
	attrs := []Arg{MakeUnionArg(g.d.classAttrs, DirIn, opts, g.d.classKindAttr)}
	flags := uint64(tcNlmFRequest)
	if g.r.oneOf(4) {
		flags |= tlNlmFReplace
	}
	g.sched(g.nlSock(false), "newtclass", flags, g.h[n], g.h[n.Parent], 0, attrs)
	return true
}

// opFilterChange: change an existing filter (same parent/prio/protocol/handle,
// RTM_NEWTFILTER without NLM_F_CREATE) with fresh options, actions and target class.
func (g *tlGen) opFilterChange() bool {
	filters := g.t.Filters()
	if len(filters) == 0 || !g.schedOK(1) {
		return false
	}
	r := g.r
	f := g.pickFilter(filters)
	f2 := &TCFilter{
		Kind:     f.Kind,
		Protocol: f.Protocol,
		Handle:   tlFilterHandle(f),
		Options:  g.tg.options(g.d.filterKinds, g.d.filterKindIdx[f.Kind], nil, nil),
		Target:   f.Target,
	}
	if r.nOutOf(2, 3) {
		f2.Actions = f.Actions
	}
	if q := f.Owner.OwnerQdisc(); q != nil && tcQdiscDefOf(q.Kind).Model != tcClsactHook && r.oneOf(2) {
		if classes := q.Classes(); len(classes) != 0 {
			f2.Target = g.pickNode(classes)
		}
	}
	fake := &TCNode{Role: f.Owner.Role, Kind: f.Owner.Kind, Filters: []*TCFilter{f2}}
	sock := g.nlSock(false)
	var dev *ResultArg
	if g.veth() {
		dev = g.vethIfindex(false)
	}
	l := &tcLowerer{r: r, s: g.s, d: g.d, t: g.t, h: g.h, sock: sock, dev: dev}
	l.filters(fake)
	if len(l.calls) != 1 {
		g.calls = append(g.calls, l.calls...)
		return false
	}
	c := l.calls[0]
	g.calls = append(g.calls, c)
	tcSetConst(tcArgField(c.Args[1], "vec", "addr", "flags"), tcNlmFRequest)
	payload := tcArgField(c.Args[1], "vec", "addr", "payload")
	tcSetHandle(tcArgField(payload, "tcm_parent"), g.h[f.Owner])
	tcSetHandle(tcArgField(payload, "tcm_info"), tlFilterInfo(f))
	return true
}

// opQdiscDel: delete a qdisc (non-root qdiscs are replaced with the default one).
func (g *tlGen) opQdiscDel() bool {
	qdiscs := g.qdiscs()
	if len(qdiscs) == 0 || !g.schedOK(1) {
		return false
	}
	n := g.pickNode(qdiscs)
	if len(qdiscs) > 1 && n == g.t.Root && g.r.nOutOf(2, 3) {
		n = g.pickNode(qdiscs)
	}
	g.sched(g.nlSock(false), "delqdisc", tcNlmFRequest, g.h[n], g.parentHandle(n), 0, nil)
	return true
}

// opClassDel: delete a class (mostly explicit ones, implicit ones fail).
func (g *tlGen) opClassDel() bool {
	classes := g.classes(!g.r.oneOf(10))
	if len(classes) == 0 || !g.schedOK(1) {
		return false
	}
	n := g.pickNode(classes)
	g.sched(g.nlSock(false), "deltclass", tcNlmFRequest, g.h[n], g.h[n.Parent], 0, nil)
	return true
}

// opFilterDel: delete a filter, all filters of its priority or flush the block.
func (g *tlGen) opFilterDel() bool {
	filters := g.t.Filters()
	if len(filters) == 0 || !g.schedOK(1) {
		return false
	}
	f := g.pickFilter(filters)
	handle, info := tlFilterHandle(f), tlFilterInfo(f)
	switch v := g.r.Intn(10); {
	case v < 2:
		handle = 0 // whole priority
	case v < 3:
		handle, info = 0, 0 // flush
	}
	g.sched(g.nlSock(false), "deltfilter", tcNlmFRequest, handle, g.h[f.Owner], info, nil)
	return true
}

func (g *tlGen) chainAttr() Arg {
	idx := tcUnionFieldIdx(g.d.filterAttrs, "TCA_CHAIN")
	if idx < 0 {
		return nil
	}
	fld := g.d.filterAttrs.Fields[idx]
	attr := (&tcLowerer{r: g.r, s: g.s}).defaultArg(fld.Type, fld.Dir(DirIn))
	if !g.r.nOutOf(4, 5) {
		tcSetConst(tcArgField(attr, "payload"), uint64(1+g.r.Intn(3)))
	}
	arg := MakeUnionArg(g.d.filterAttrs, DirIn, attr, idx)
	tcAssignSizes(g.target, arg)
	return arg
}

// opChainDel: delete a filter chain of a block.
func (g *tlGen) opChainDel() bool {
	nodes := g.filterNodes()
	if len(nodes) == 0 || !g.schedOK(1) {
		return false
	}
	n := g.pickNode(nodes)
	var attrs []Arg
	if attr := g.chainAttr(); attr != nil {
		attrs = append(attrs, attr)
	}
	g.sched(g.nlSock(false), "delchain", tcNlmFRequest, 0, g.h[n], 0, attrs)
	return true
}

// opAction: standalone actions (RTM_NEWACTION/DELACTION).
func (g *tlGen) opAction() bool {
	if !g.schedOK(1) {
		return false
	}
	r := g.r
	sock := g.nlSock(false)
	if r.oneOf(3) {
		g.call(g.schedName(tcNlmFRequest), tlNewSpec(false).res("fd", sock).opt("msg.vec.addr", "deltaction").
			val("msg.vec.addr.flags", tcNlmFRequest).rand("msg.vec.addr.attrs"))
		return true
	}
	flags := uint64(tcNlmFRequest | tcNlmFCreate)
	if r.oneOf(3) {
		flags |= tlNlmFReplace
	}
	sp := tlNewSpec(false).res("fd", sock).opt("msg.vec.addr", "newtaction").
		val("msg.vec.addr.flags", flags).n("msg.vec.addr.attrs", 1)
	count := 1 + r.biasedRand(3, 3)
	sp.set("msg.vec.addr.attrs[].payload", func(typ Type, dir Dir) Arg {
		arr, ok := typ.(*ArrayType)
		if !ok || arr.Elem != g.d.actions {
			arg, calls := r.generateArg(g.s, typ, dir)
			tlDiscard(calls)
			return arg
		}
		var acts []Arg
		for i := 0; i < count; i++ {
			akind := tcPickWeighted(r, tcActionKinds, g.d.actionKindIdx)
			idx := g.d.actionKindIdx[akind]
			act := MakeUnionArg(g.d.actions, DirIn, g.tg.generate(g.d.actions.Fields[idx]), idx)
			tcSetConst(tcArgField(act, "nla_type"), uint64(i+1))
			acts = append(acts, act)
		}
		return MakeGroupArg(typ, dir, acts)
	})
	g.call(g.schedName(flags), sp)
	return true
}

// opDump: dump/get qdiscs, classes, filters, chains or actions (dump paths, stats).
func (g *tlGen) opDump() bool {
	if !g.schedOK(2) {
		return false
	}
	r := g.r
	sock := g.nlSock(r.oneOf(4) && g.enabled("socket$nl_route"))
	switch v := r.Intn(12); {
	case v < 3:
		g.sched(sock, "getqdisc", tcNlmFRequest|tlNlmFDump, 0, 0, 0, nil)
	case v < 5:
		var parent uint32
		if qdiscs := g.qdiscs(); len(qdiscs) != 0 && r.nOutOf(2, 3) {
			parent = g.h[g.pickNode(qdiscs)]
		}
		g.sched(sock, "gettclass", tcNlmFRequest|tlNlmFDump, 0, parent, 0, nil)
	case v < 7:
		var parent uint32
		if nodes := g.filterNodes(); len(nodes) != 0 && r.nOutOf(3, 4) {
			parent = g.h[g.pickNode(nodes)]
		}
		g.sched(sock, "gettfilter", tcNlmFRequest|tlNlmFDump, 0, parent, 0, nil)
	case v < 8:
		var parent uint32
		if nodes := g.filterNodes(); len(nodes) != 0 {
			parent = g.h[g.pickNode(nodes)]
		}
		g.sched(sock, "getchain", tcNlmFRequest|tlNlmFDump, 0, parent, 0, nil)
	case v < 9:
		g.call(g.schedName(tcNlmFRequest|tlNlmFDump), tlNewSpec(false).res("fd", sock).opt("msg.vec.addr", "gettaction").
			val("msg.vec.addr.flags", tcNlmFRequest|tlNlmFDump).rand("msg.vec.addr.attrs"))
	case v < 11:
		qdiscs := g.qdiscs()
		if len(qdiscs) == 0 {
			return false
		}
		n := g.pickNode(qdiscs)
		g.sched(sock, "getqdisc", tcNlmFRequest, g.h[n], g.parentHandle(n), 0, nil)
	default:
		filters := g.t.Filters()
		if len(filters) == 0 {
			return false
		}
		f := g.pickFilter(filters)
		g.sched(sock, "gettfilter", tcNlmFRequest, tlFilterHandle(f), g.h[f.Owner], tlFilterInfo(f), nil)
	}
	return true
}

// opLink: device events on the tree's device: down/up (deactivates/reactivates and
// resets qdiscs), mtu, txqueuelen and gso/gro limit changes.
func (g *tlGen) opLink() bool {
	if g.room() < 1 || !g.enabled(tlLinkCall) || g.sock == nil && !g.enabled("socket$nl_route") {
		return false
	}
	r := g.r
	sock := g.nlSock(false)
	up := g.constVal("IFF_UP", 1)
	link := func(flags, change uint64, attr string, val uint64) {
		sp := tlNewSpec(false).res("fd", sock).opt("msg.vec.addr", tlPick(r, []string{"newlink", "setlink"})).
			val("msg.vec.addr.flags", tcNlmFRequest).
			val("msg.vec.addr.payload.ifi_flags", flags).
			val("msg.vec.addr.payload.ifi_change", change)
		g.ifindex(sp, "msg.vec.addr.payload.ifi_index")
		if attr != "" {
			sp.n("msg.vec.addr.attrs", 1).opt("msg.vec.addr.attrs[]", attr).val("msg.vec.addr.attrs[].payload", val)
		} else {
			sp.n("msg.vec.addr.attrs", 0)
		}
		g.call(tlLinkCall, sp)
	}
	switch v := r.Intn(10); {
	case v < 4:
		link(0, up, "", 0)
		if g.room() > 0 && !r.oneOf(8) {
			link(up, up, "", 0)
		}
	case v < 7:
		mtus := []uint64{68, 576, 1280, 1500, 9000, 65535, 65536, uint64(r.Intn(1 << 17))}
		link(up, 0, "IFLA_MTU", tlPick(r, mtus))
	case v < 9:
		lens := []uint64{0, 1, 2, 10, 100, 1000, uint64(r.Intn(1 << 16))}
		link(up, 0, "IFLA_TXQLEN", tlPick(r, lens))
	default:
		attr := tlPick(r, []string{"IFLA_GSO_MAX_SEGS", "IFLA_GSO_MAX_SIZE", "IFLA_GRO_MAX_SIZE"})
		vals := []uint64{1, 2, 64, 1500, 16384, 65536, uint64(r.Intn(1 << 17))}
		link(up, 0, attr, tlPick(r, vals))
	}
	return true
}

// tlLinkCall is the narrow RTM_NEWLINK/RTM_SETLINK variant from socket_netlink_tc_custom.txt.
const tlLinkCall = "sendmsg$nl_route_tc_link"

// ---------------------------------------------------------------------------
// Generation.

// generateTCProgWithTimeline returns calls of a lowered random TC tree followed by
// 1..tlGenMaxOps timeline ops (at most ncalls calls in total) if the choice table
// enables TC tree generation, nil otherwise. Calls are analyzed in s.
func (r *randGen) generateTCProgWithTimeline(s *state, ncalls int) []*Call {
	if r.target.tcTreeGenPercent(s.ct) == 0 {
		return nil
	}
	reserve := 0
	if ncalls >= 8 {
		reserve = min(ncalls/2, 4+r.Intn(9))
	}
	calls := r.maybeGenerateTCProg(s, ncalls-reserve)
	if calls == nil {
		return nil
	}
	for _, c := range calls {
		s.analyze(c)
	}
	p := &Prog{Target: r.target, Calls: calls}
	l := LiftTCTree(p)
	nops := 1 + r.Intn(tlGenMaxOps)
	for i := 0; i < nops && len(p.Calls) < ncalls; i++ {
		g := r.newTLGen(s, l, ncalls-len(p.Calls))
		op := g.randomOp(i == 0)
		for _, c := range op {
			s.analyze(c)
		}
		p.Calls = append(p.Calls, op...)
	}
	return p.Calls
}

// ---------------------------------------------------------------------------
// Mutation.

type tlMutOp int

const (
	tlMutInsert tlMutOp = iota
	tlMutRemove
	tlMutDuplicate
	tlMutSwap
	tlMutRetarget
	tlMutArgs
)

// tlMutWeights are the weights of timeline mutation sub-ops (indexed by tlMutOp).
var tlMutWeights = []int{
	tlMutInsert:    30,
	tlMutRemove:    15,
	tlMutDuplicate: 15,
	tlMutSwap:      10,
	tlMutRetarget:  15,
	tlMutArgs:      15,
}

func (r *randGen) chooseTLMutOp() tlMutOp {
	total := 0
	for _, w := range tlMutWeights {
		total += w
	}
	v := r.Intn(total)
	for i, w := range tlMutWeights {
		if v -= w; v < 0 {
			return tlMutOp(i)
		}
	}
	return tlMutInsert
}

// mutateTCTimeline does a single mutation of the timeline of a TC program
// (the calls after the last tree call): inserts a new timeline op, removes, duplicates,
// reorders or retargets an op, or mutates arguments of a timeline call.
// Returns false if nothing was done (e.g. the program has no TC tree).
func (ctx *mutator) mutateTCTimeline() bool {
	p, r := ctx.p, ctx.r
	if p.Target.tcDesc() == nil {
		return false
	}
	l := LiftTCTree(p)
	if len(l.TreeCalls) == 0 || l.Sock == nil {
		return false
	}
	start := l.TreeCalls[len(l.TreeCalls)-1] + 1
	for attempt := 0; attempt < tlOpAttempts; attempt++ {
		var ok bool
		switch r.chooseTLMutOp() {
		case tlMutInsert:
			ok = ctx.tlInsert(l, start)
		case tlMutRemove:
			ok = ctx.tlRemove(start)
		case tlMutDuplicate:
			ok = ctx.tlDuplicate(start)
		case tlMutSwap:
			ok = ctx.tlSwap(start)
		case tlMutRetarget:
			ok = ctx.tlRetarget(l, start)
		case tlMutArgs:
			ok = ctx.tlMutateArgs(start)
		}
		if ok {
			return true
		}
	}
	return false
}

func (ctx *mutator) tlInsert(l *TCLift, start int) bool {
	p, r := ctx.p, ctx.r
	room := ctx.ncalls - len(p.Calls)
	if room <= 0 {
		return false
	}
	pos := start + r.Intn(len(p.Calls)-start+1)
	s := analyze(ctx.ct, ctx.corpus, p, nil)
	calls := r.newTLGen(s, l, room).randomOp(false)
	if calls == nil {
		return false
	}
	newCalls := make([]*Call, 0, len(p.Calls)+len(calls))
	newCalls = append(newCalls, p.Calls[:pos]...)
	newCalls = append(newCalls, calls...)
	newCalls = append(newCalls, p.Calls[pos:]...)
	p.Calls = newCalls
	return true
}

// tlProduced returns resources produced by c that are used by other calls.
func tlProduced(c *Call) map[*ResultArg]bool {
	res := make(map[*ResultArg]bool)
	if c.Ret != nil && len(c.Ret.uses) != 0 {
		res[c.Ret] = true
	}
	ForeachArg(c, func(arg Arg, _ *ArgCtx) {
		if a, ok := arg.(*ResultArg); ok && len(a.uses) != 0 {
			res[a] = true
		}
	})
	return res
}

func tlUses(c *Call, produced map[*ResultArg]bool) bool {
	uses := false
	ForeachArg(c, func(arg Arg, _ *ArgCtx) {
		if a, ok := arg.(*ResultArg); ok && a.Res != nil && produced[a.Res] {
			uses = true
		}
	})
	return uses
}

// tlRemove removes a timeline call together with the timeline calls that use its results.
func (ctx *mutator) tlRemove(start int) bool {
	p, r := ctx.p, ctx.r
	if start >= len(p.Calls) {
		return false
	}
	idx := start + r.Intn(len(p.Calls)-start)
	remove := []int{idx}
	if produced := tlProduced(p.Calls[idx]); len(produced) != 0 {
		for j := idx + 1; j < len(p.Calls); j++ {
			if tlUses(p.Calls[j], produced) {
				remove = append(remove, j)
			}
		}
	}
	sort.Sort(sort.Reverse(sort.IntSlice(remove)))
	for _, i := range remove {
		p.RemoveCall(i)
	}
	return true
}

// tlDuplicate repeats a timeline call (mostly traffic) 1-3 times later in the timeline.
func (ctx *mutator) tlDuplicate(start int) bool {
	p, r := ctx.p, ctx.r
	room := ctx.ncalls - len(p.Calls)
	if start >= len(p.Calls) || room <= 0 {
		return false
	}
	var cands, sends []int
	for i := start; i < len(p.Calls); i++ {
		c := p.Calls[i]
		if c.Ret != nil && len(c.Ret.uses) != 0 {
			continue // duplicating resource producers is not useful
		}
		cands = append(cands, i)
		if tlIsSend(c) {
			sends = append(sends, i)
		}
	}
	if len(cands) == 0 {
		return false
	}
	var idx int
	if len(sends) != 0 && r.nOutOf(3, 4) {
		idx = tlPick(r, sends)
	} else {
		idx = tlPick(r, cands)
	}
	c := p.Calls[idx]
	n := min(room, 1+r.biasedRand(3, 3))
	var copies []*Call
	for i := 0; i < n; i++ {
		copies = append(copies, cloneCall(c, nil))
	}
	pos := idx + 1
	if r.oneOf(3) {
		pos += r.Intn(len(p.Calls) - idx)
	}
	newCalls := make([]*Call, 0, len(p.Calls)+len(copies))
	newCalls = append(newCalls, p.Calls[:pos]...)
	newCalls = append(newCalls, copies...)
	newCalls = append(newCalls, p.Calls[pos:]...)
	p.Calls = newCalls
	return true
}

func tlIsSend(c *Call) bool {
	name := c.Meta.CallName
	return name == "sendto" || name == "sendmmsg" || name == "sendmsg" && c.Meta.Name != "sendmsg$nl_route_sched"
}

// tlDepsOK checks that every resource is produced by an earlier call.
func tlDepsOK(calls []*Call) bool {
	prod := make(map[*ResultArg]int)
	for i, c := range calls {
		if c.Ret != nil {
			prod[c.Ret] = i
		}
		ForeachArg(c, func(arg Arg, _ *ArgCtx) {
			if a, ok := arg.(*ResultArg); ok && len(a.uses) != 0 {
				prod[a] = i
			}
		})
	}
	ok := true
	for i, c := range calls {
		ForeachArg(c, func(arg Arg, _ *ArgCtx) {
			if a, isRes := arg.(*ResultArg); isRes && a.Res != nil {
				if j, found := prod[a.Res]; !found || j >= i {
					ok = false
				}
			}
		})
	}
	return ok
}

// tlSwap swaps two timeline calls if resource dependencies allow it.
func (ctx *mutator) tlSwap(start int) bool {
	p, r := ctx.p, ctx.r
	n := len(p.Calls) - start
	if n < 2 {
		return false
	}
	for attempt := 0; attempt < 4; attempt++ {
		i, j := start+r.Intn(n), start+r.Intn(n)
		if i == j {
			continue
		}
		p.Calls[i], p.Calls[j] = p.Calls[j], p.Calls[i]
		if tlDepsOK(p.Calls) {
			return true
		}
		p.Calls[i], p.Calls[j] = p.Calls[j], p.Calls[i]
	}
	return false
}

// tlRetarget points a timeline call to another object of the tree.
func (ctx *mutator) tlRetarget(l *TCLift, start int) bool {
	p, r := ctx.p, ctx.r
	if start >= len(p.Calls) {
		return false
	}
	s := analyze(ctx.ct, ctx.corpus, p, nil)
	g := r.newTLGen(s, l, 0)
	var cands []*Call
	for _, c := range p.Calls[start:] {
		if !ctx.noMutate[c.Meta.ID] && g.retargetable(c) {
			cands = append(cands, c)
		}
	}
	if len(cands) == 0 {
		return false
	}
	return g.retarget(tlPick(r, cands))
}

func (g *tlGen) retargetable(c *Call) bool {
	switch c.Meta.Name {
	case "sendmsg$nl_route_sched", tcAckCall:
		m := g.d.parseTCMsg(c)
		return m != nil && m.handle != nil
	case "setsockopt$sock_int", "setsockopt$inet_int", "setsockopt$inet6_int":
		return tlOptval(c) != nil
	case "sendto$packet_tc":
		return true
	}
	return false
}

func tlOptval(c *Call) *ConstArg {
	if len(c.Args) < 4 {
		return nil
	}
	ptr, ok := c.Args[3].(*PointerArg)
	if !ok || ptr.Res == nil {
		return nil
	}
	v, _ := ptr.Res.(*ConstArg)
	return v
}

func (g *tlGen) retarget(c *Call) bool {
	r := g.r
	switch c.Meta.Name {
	case "setsockopt$sock_int", "setsockopt$inet_int", "setsockopt$inet6_int":
		optval := tlOptval(c)
		opt := tcConstVal(c.Args[2])
		switch {
		case c.Meta.Name == "setsockopt$sock_int" && opt == g.constVal("SO_MARK", 36):
			optval.Val = g.mark()
		case c.Meta.Name == "setsockopt$sock_int":
			tcSetConst(c.Args[2], g.constVal("SO_PRIORITY", 12))
			optval.Val = g.priority()
		case c.Meta.Name == "setsockopt$inet_int":
			tcSetConst(c.Args[2], g.constVal("IP_TOS", 1))
			optval.Val = g.tos()
		default:
			tcSetConst(c.Args[2], g.constVal("IPV6_TCLASS", 67))
			optval.Val = g.tos()
		}
		return true
	case "sendto$packet_tc":
		proto, ok := tcArgField(c.Args[4], "sll_protocol").(*ConstArg)
		if !ok {
			return false
		}
		_, _, p := g.ethKind()
		proto.Val = uint64(p)
		if ifindex, ok := tcArgField(c.Args[4], "sll_ifindex").(*ResultArg); ok {
			g.retargetIfindex(ifindex, true)
		}
		return true
	}
	m := g.d.parseTCMsg(c)
	if m == nil || m.handle == nil {
		return false
	}
	switch m.op {
	case "newqdisc", "delqdisc", "getqdisc":
		qdiscs := g.qdiscs()
		if len(qdiscs) == 0 {
			return false
		}
		n := g.pickNode(qdiscs)
		known := false
		for _, h := range g.h {
			if h == tcHandleVal(m.handle) {
				known = true
			}
		}
		if m.op == "newqdisc" && m.flags&tcNlmFCreate != 0 && !known {
			// Graft of a new qdisc: move it to another slot.
			if classes := g.classes(false); len(classes) != 0 && r.nOutOf(3, 4) {
				tcSetHandle(m.parent, g.h[g.pickNode(classes)])
			} else {
				tcSetHandle(m.parent, tcHRoot)
			}
			return true
		}
		tcSetHandle(m.handle, g.h[n])
		tcSetHandle(m.parent, g.parentHandle(n))
	case "newtclass", "deltclass", "gettclass":
		classes := g.classes(!r.oneOf(10))
		if len(classes) == 0 {
			return false
		}
		n := g.pickNode(classes)
		tcSetHandle(m.handle, g.h[n])
		tcSetHandle(m.parent, g.h[n.Parent])
	case "newtfilter", "deltfilter", "gettfilter":
		filters := g.t.Filters()
		if len(filters) == 0 {
			return false
		}
		f := g.pickFilter(filters)
		if tcHandleVal(m.handle) != 0 || m.op == "newtfilter" {
			tcSetHandle(m.handle, tlFilterHandle(f))
		}
		tcSetHandle(m.parent, g.h[f.Owner])
		if tcHandleVal(m.info) != 0 || m.op != "deltfilter" {
			tcSetHandle(m.info, tlFilterInfo(f))
		}
	case "newchain", "delchain", "getchain":
		nodes := g.filterNodes()
		if len(nodes) == 0 {
			return false
		}
		tcSetHandle(m.parent, g.h[g.pickNode(nodes)])
	default:
		return false
	}
	g.retargetIfindex(m.ifindex, false)
	return true
}

// tlMutateArgs mutates arguments of a timeline call with the stock argument mutator.
func (ctx *mutator) tlMutateArgs(start int) bool {
	p, r := ctx.p, ctx.r
	if start >= len(p.Calls) {
		return false
	}
	return ctx.mutateCallArgs(start + r.Intn(len(p.Calls)-start))
}
