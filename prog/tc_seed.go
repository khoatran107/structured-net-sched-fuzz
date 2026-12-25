// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

// Seed trees from captured rtnetlink TC messages (e.g. iproute2 running the kernel's
// tc selftests, see tools/syz-tcseed): raw messages are decoded into typed args
// (tc_decode.go) and assembled into TCTrees by handles and parents.

package prog

import (
	"encoding/binary"
	"fmt"
	"math/rand"
	"sort"
	"strings"
)

// rtnetlink message types and flags used by the assembler.
const (
	tcRtmNewQdisc   = 36
	tcRtmNewTclass  = 40
	tcRtmNewTfilter = 44
	tcRtmNewAction  = 48
	tcNlmFReplace   = 0x100
	// tcmIfindexMagicBlock is TCM_IFINDEX_MAGIC_BLOCK: tcm_parent is a block index.
	tcmIfindexMagicBlock = 0xFFFFFFFF
)

// TCMsg is a decoded rtnetlink TC request.
type TCMsg struct {
	Type    uint16
	Flags   uint16
	Op      string // "newqdisc", "newtclass", "newtfilter", "newtaction", ...
	Ifindex uint32
	Handle  uint32
	Parent  uint32
	Info    uint32
	// Attrs is the array of top-level attributes (the "attrs" field of the message).
	Attrs *GroupArg
	Stats TCDecodeStats
	// synth are args that were missing in the message and were filled with defaults.
	synth map[Arg]bool
}

// DecodeTCMsg decodes a raw rtnetlink TC message (nlmsghdr + tcmsg/tcamsg + attributes).
func (target *Target) DecodeTCMsg(data []byte) (*TCMsg, error) {
	d := target.tcDesc()
	if d == nil {
		return nil, fmt.Errorf("no TC descriptions")
	}
	if len(data) < 16 {
		return nil, fmt.Errorf("short message")
	}
	l := int(binary.LittleEndian.Uint32(data))
	if l < 16 || l > len(data) {
		return nil, fmt.Errorf("bad message length %v (have %v)", l, len(data))
	}
	data = data[:l]
	m := &TCMsg{
		Type:  binary.LittleEndian.Uint16(data[4:]),
		Flags: binary.LittleEndian.Uint16(data[6:]),
	}
	for i, f := range d.msg.Fields {
		st := f.Type.(*StructType)
		ct, ok := tcStructFieldType(st, "type").(*ConstType)
		if ok && ct.Val == uint64(m.Type) {
			m.Op = d.msg.Fields[i].Name
			break
		}
	}
	if m.Op == "" {
		return nil, fmt.Errorf("unknown message type %v", m.Type)
	}
	st := d.msg.Fields[d.opIdx[m.Op]].Type.(*StructType)
	hdr := 16 + int(tcStructFieldType(st, "payload").Size())
	if len(data) < hdr {
		return nil, fmt.Errorf("short message")
	}
	if hdr == 16+20 {
		m.Ifindex = binary.LittleEndian.Uint32(data[20:])
		m.Handle = binary.LittleEndian.Uint32(data[24:])
		m.Parent = binary.LittleEndian.Uint32(data[28:])
		m.Info = binary.LittleEndian.Uint32(data[32:])
	}
	res, synth, err := target.decodeTCArg(tcStructFieldType(st, "attrs"), data[hdr:])
	if err != nil {
		return nil, err
	}
	arg, n, stats := res.arg, res.n, res.stats
	m.synth = synth
	if n != len(data)-hdr {
		stats.Penalty++
	}
	m.Attrs, m.Stats = arg.(*GroupArg), stats
	if err := target.validateTCArg(m.Attrs); err != nil {
		return nil, fmt.Errorf("decoded attrs are invalid: %w", err)
	}
	return m, nil
}

// EncodeTCAttrs serializes the attributes of a message (with sizes assigned).
func EncodeTCAttrs(attrs *GroupArg) []byte {
	return EncodeTCArg(attrs)
}

// TCAssembler builds TC trees from a sequence of accepted TC messages
// (one tree per device).
type TCAssembler struct {
	target *Target
	d      *tcDesc
	// VethIfindex is the captured ifindex of tc_veth0: its tree becomes a TCDevVeth tree.
	VethIfindex uint32
	devs        map[uint32]*tcAsmDev
	order       []uint32
	// Actions are standalone actions (RTM_NEWACTION).
	Actions []*TCAction
}

type tcAsmDev struct {
	t       *TCTree
	handles map[uint32]*TCNode
	qdiscs  map[uint32]*TCNode // major -> qdisc
	// majors are the handles of all nodes (qdiscs: maj:0, classes: maj:min).
	majors map[*TCNode]uint32
	prio   map[*TCFilter]uint32
	auto   uint32
}

func (target *Target) NewTCAssembler(vethIfindex uint32) *TCAssembler {
	return &TCAssembler{
		target:      target,
		d:           target.tcDesc(),
		VethIfindex: vethIfindex,
		devs:        make(map[uint32]*tcAsmDev),
	}
}

func (a *TCAssembler) dev(ifindex uint32) *tcAsmDev {
	if dev := a.devs[ifindex]; dev != nil {
		return dev
	}
	t := a.target.NewTCTree()
	t.Ifindex = 1
	if ifindex == a.VethIfindex {
		t.Dev = TCDevVeth
	}
	dev := &tcAsmDev{t: t}
	dev.reset()
	a.devs[ifindex] = dev
	a.order = append(a.order, ifindex)
	return dev
}

func (dev *tcAsmDev) reset() {
	dev.handles = make(map[uint32]*TCNode)
	dev.qdiscs = make(map[uint32]*TCNode)
	if dev.majors == nil {
		dev.majors = make(map[*TCNode]uint32)
		dev.prio = make(map[*TCFilter]uint32)
		dev.auto = 0x8000
	}
	for _, top := range dev.t.Tops() {
		dev.index(top)
	}
}

// index registers the handles of a subtree (after a part of the tree was replaced).
func (dev *tcAsmDev) index(n *TCNode) {
	if h, ok := dev.majors[n]; ok {
		dev.handles[h] = n
		if n.Role == TCQdisc {
			dev.qdiscs[h] = n
		}
	}
	for _, c := range n.Children {
		dev.index(c)
	}
}

// Add adds an accepted message to the trees. It returns an error if the message
// can't be represented (unsupported kind, unknown parent, ...).
func (a *TCAssembler) Add(m *TCMsg) error {
	tcRemapIfindexes(m.Attrs)
	switch m.Op {
	case "newqdisc":
		return a.addQdisc(m)
	case "newtclass":
		return a.addClass(m)
	case "newtfilter":
		return a.addFilter(m)
	case "newtaction":
		return a.addActions(m)
	}
	return fmt.Errorf("unsupported op %v", m.Op)
}

// tcRemapIfindexes points ifindex values inside of options to lo
// (captured devices don't exist in the fuzzer).
func tcRemapIfindexes(arg Arg) {
	ForeachSubArg(arg, func(a Arg, _ *ArgCtx) {
		if res, ok := a.(*ResultArg); ok && res.Res == nil && tcIsIfindex(res.Type()) && res.Val != 0 {
			res.Val = 1
		}
	})
}

func (a *TCAssembler) kindAttr(m *TCMsg, attrs *UnionType, kindIdx int) (*UnionArg, []Arg) {
	var kind *UnionArg
	var extra []Arg
	for _, e := range m.Attrs.Inner {
		ua, ok := e.(*UnionArg)
		if !ok || ua.Type() != attrs {
			continue
		}
		if ua.Index == kindIdx {
			kind = ua.Option.(*UnionArg)
			continue
		}
		extra = append(extra, ua)
	}
	return kind, extra
}

func (a *TCAssembler) addQdisc(m *TCMsg) error {
	d := a.d
	kindArg, extra := a.kindAttr(m, d.qdiscAttrs, d.qdiscKindAttr)
	if kindArg == nil {
		return fmt.Errorf("qdisc without a kind")
	}
	kind := tcKindName(d.qdiscKinds.Fields[kindArg.Index].Type, 0)
	def := d.qdiscDef(kind)
	if def == nil {
		return fmt.Errorf("unsupported qdisc kind %v", kind)
	}
	if m.Ifindex == tcmIfindexMagicBlock {
		return fmt.Errorf("qdisc on a block")
	}
	dev := a.dev(m.Ifindex)
	t := dev.t
	n := &TCNode{Role: TCQdisc, Kind: kind, Options: kindArg, Extra: extra}
	handle := m.Handle & 0xffff0000
	replace := m.Flags&tcNlmFExcl == 0
	switch m.Parent {
	case tcHRoot:
		if t.Root != nil {
			if !replace {
				return fmt.Errorf("root qdisc exists")
			}
			if t.Root.Kind == kind && (handle == 0 || handle == dev.majors[t.Root]) {
				t.Root.Options, t.Root.Extra = n.Options, n.Extra
				return nil
			}
			t.Root = nil
			dev.reset()
		}
		if def.Placement == tcIngressOnly {
			return fmt.Errorf("%v at the root", kind)
		}
		t.Root = n
	case tcHIngress:
		if t.Ingress != nil {
			if t.Ingress.Kind == kind && replace {
				t.Ingress.Options, t.Ingress.Extra = n.Options, n.Extra
				return nil
			}
			return fmt.Errorf("ingress qdisc exists")
		}
		if def.Placement != tcIngressOnly {
			return fmt.Errorf("%v at ingress", kind)
		}
		handle = tcHIngressMaj
		t.Ingress = n
	default:
		cl := dev.handles[m.Parent]
		if cl == nil || cl.Role != TCClass {
			return fmt.Errorf("unknown parent class %v", FormatTCHandle(m.Parent))
		}
		if len(cl.Children) != 0 {
			old := cl.Children[0]
			if old.Role != TCQdisc || !replace {
				return fmt.Errorf("class %v is not a leaf", FormatTCHandle(m.Parent))
			}
			if old.Kind == kind {
				old.Options, old.Extra = n.Options, n.Extra
				return nil
			}
			cl.Children = nil
			dev.reset()
		}
		if def.Placement != tcAnywhere {
			return fmt.Errorf("%v is not allowed in a class", kind)
		}
		if tcQdiscDefOf(cl.Kind).Model == tcClsactHook {
			return fmt.Errorf("qdisc in a clsact class")
		}
		n.Parent = cl
		cl.Children = append(cl.Children, n)
	}
	if handle == 0 {
		dev.auto++
		handle = dev.auto << 16
	}
	dev.majors[n] = handle
	dev.qdiscs[handle] = n
	dev.handles[handle] = n
	for i := 0; i < tcImplicitClasses(n); i++ {
		cl := &TCNode{Role: TCClass, Kind: kind, Implicit: true, Parent: n}
		n.Children = append(n.Children, cl)
		minor := uint32(i + 1)
		if def.Model == tcClsactHook {
			minor = tcHMinIngress + uint32(i)
		}
		dev.handles[handle|minor] = cl
		dev.majors[cl] = handle | minor
	}
	return nil
}

func (a *TCAssembler) addClass(m *TCMsg) error {
	d := a.d
	dev := a.devs[m.Ifindex]
	if dev == nil {
		return fmt.Errorf("class on a device without qdiscs")
	}
	handle := m.Handle
	if old := dev.handles[handle]; old != nil && old.Role == TCClass {
		if old.Implicit {
			return fmt.Errorf("change of an implicit class")
		}
		kindArg, extra := a.kindAttr(m, d.classAttrs, d.classKindAttr)
		tcFixEmptyClassOptions(m, old.Kind, kindArg)
		if kindArg != nil {
			old.Options = kindArg
		}
		if len(extra) != 0 {
			old.Extra = extra
		}
		return nil
	}
	var parentNode, q *TCNode
	if m.Parent&0xffff == 0 || m.Parent == tcHRoot {
		q = dev.qdiscs[handle&0xffff0000]
		parentNode = q
	} else if cl := dev.handles[m.Parent]; cl != nil && cl.Role == TCClass {
		parentNode, q = cl, cl.OwnerQdisc()
		def := tcQdiscDefOf(q.Kind)
		if cl.Implicit || !def.Hierarchical || len(cl.Children) != 0 && cl.Children[0].Role == TCQdisc {
			return fmt.Errorf("class %v can't have child classes", FormatTCHandle(m.Parent))
		}
	}
	if q == nil {
		return fmt.Errorf("unknown parent %v", FormatTCHandle(m.Parent))
	}
	def := tcQdiscDefOf(q.Kind)
	if def.Model != tcClassful {
		return fmt.Errorf("class of %v", q.Kind)
	}
	if handle&0xffff == 0 || handle&0xffff0000 != dev.majors[q] {
		return fmt.Errorf("bad class handle %v", FormatTCHandle(handle))
	}
	kindArg, extra := a.kindAttr(m, d.classAttrs, d.classKindAttr)
	n := &TCNode{Role: TCClass, Kind: q.Kind, Extra: extra, Parent: parentNode}
	tcFixEmptyClassOptions(m, q.Kind, kindArg)
	if kindArg != nil {
		if kindArg.Index != d.classKindIdx[q.Kind] {
			return fmt.Errorf("class options of a different kind")
		}
		n.Options = kindArg
	}
	parentNode.Children = append(parentNode.Children, n)
	dev.handles[handle] = n
	dev.majors[n] = handle
	return nil
}

func (a *TCAssembler) filterOwner(m *TCMsg) (*tcAsmDev, *TCNode, error) {
	if m.Ifindex == tcmIfindexMagicBlock {
		// A shared block: attach to the first ingress qdisc.
		for _, ifindex := range a.order {
			dev := a.devs[ifindex]
			if in := dev.t.Ingress; in != nil {
				if len(in.Children) != 0 {
					return dev, in.Children[0], nil
				}
				return dev, in, nil
			}
		}
		return nil, nil, fmt.Errorf("block filter without an ingress qdisc")
	}
	dev := a.devs[m.Ifindex]
	if dev == nil {
		return nil, nil, fmt.Errorf("filter on a device without qdiscs")
	}
	parent := m.Parent
	switch {
	case parent == 0 || parent == tcHRoot:
		if dev.t.Root == nil {
			return nil, nil, fmt.Errorf("filter on the root without a root qdisc")
		}
		return dev, dev.t.Root, nil
	case parent&0xffff0000 == tcHIngressMaj && dev.t.Ingress != nil && dev.t.Ingress.Kind == "ingress":
		return dev, dev.t.Ingress, nil
	}
	n := dev.handles[parent]
	if n == nil {
		return nil, nil, fmt.Errorf("unknown filter parent %v", FormatTCHandle(parent))
	}
	return dev, n, nil
}

func (a *TCAssembler) addFilter(m *TCMsg) error {
	d := a.d
	dev, owner, err := a.filterOwner(m)
	if err != nil {
		return err
	}
	if !owner.AcceptsFilters() {
		return fmt.Errorf("%v %v does not accept filters", owner.Role, owner.Kind)
	}
	kindArg, extra := a.kindAttr(m, d.filterAttrs, d.filterKindAttr)
	if kindArg == nil {
		return fmt.Errorf("filter without a kind")
	}
	kind := tcKindName(d.filterKinds.Fields[kindArg.Index].Type, 0)
	if _, ok := d.filterKindIdx[kind]; !ok {
		return fmt.Errorf("unsupported filter kind %v", kind)
	}
	f := &TCFilter{
		Kind:     kind,
		Protocol: tcHtons(uint16(m.Info & 0xffff)),
		Handle:   m.Handle,
		Options:  kindArg,
		Extra:    extra,
		Owner:    owner,
	}
	acts, classids := tcStripFilterOptions(d, kind, f.Options, true)
	tcAssignSizes(a.target, f.Options)
	for _, act := range acts {
		f.Actions = append(f.Actions, &TCAction{
			Kind: tcKindName(d.actions.Fields[act.(*UnionArg).Index].Type, 0),
			Arg:  act,
		})
	}
	if len(classids) != 0 {
		if cl := dev.handles[classids[len(classids)-1]]; cl != nil && cl.Role == TCClass &&
			cl.OwnerQdisc() == owner.OwnerQdisc() {
			f.Target = cl
		}
	}
	prio := m.Info >> 16
	// A change of an existing filter.
	for i, old := range owner.Filters {
		if old.Kind == kind && dev.prio[old] == prio && old.Handle == m.Handle && m.Handle != 0 {
			owner.Filters[i] = f
			dev.prio[f] = prio
			return nil
		}
	}
	dev.prio[f] = prio
	owner.Filters = append(owner.Filters, f)
	sort.SliceStable(owner.Filters, func(i, j int) bool {
		pi, pj := dev.prio[owner.Filters[i]], dev.prio[owner.Filters[j]]
		// Prio 0 means "kernel chooses": it goes after the explicit ones.
		if pi == 0 || pj == 0 {
			return pi != 0 && pj == 0
		}
		return pi < pj
	})
	return nil
}

func (a *TCAssembler) addActions(m *TCMsg) error {
	d := a.d
	n := 0
	ForeachSubArg(m.Attrs, func(arg Arg, ctx *ArgCtx) {
		if ua, ok := arg.(*UnionArg); ok && ua.Type() == d.actions {
			a.Actions = append(a.Actions, &TCAction{
				Kind: tcKindName(d.actions.Fields[ua.Index].Type, 0),
				Arg:  ua,
			})
			n++
			ctx.Stop = true
		}
	})
	if n == 0 {
		return fmt.Errorf("no actions")
	}
	return nil
}

// Trees returns the assembled trees (one per device that has qdiscs), detached,
// normalized with Fix. If withActions is set, standalone actions are added as a
// matchall filter to the ingress hook of the first tree (a clsact qdisc is created
// if necessary).
func (a *TCAssembler) Trees(withActions bool) []*TCTree {
	var res []*TCTree
	for _, ifindex := range a.order {
		t := a.devs[ifindex].t
		if !t.Empty() {
			res = append(res, t)
		}
	}
	if withActions && len(a.Actions) != 0 {
		var t *TCTree
		if len(res) != 0 {
			t = res[0]
		} else {
			t = a.target.NewTCTree()
			t.Ifindex = 1
			res = append(res, t)
		}
		a.target.AddTCActionsFilter(t, a.Actions)
	}
	for i, t := range res {
		t = t.Clone()
		tcStripBlockExtras(a.d, t)
		if t.Dev == TCDevIfindex && tcHasQdisc(t, "qfq") {
			// qfq classes without lmax use the device MTU, which is too big on lo.
			t.Dev = TCDevVeth
		}
		t.Fix()
		res[i] = t
	}
	return res
}

// tcFixEmptyClassOptions handles class messages with empty options (e.g. a drr class
// without quantum, the kernel uses defaults then). The description of drr class options
// is a single attribute, so they can't be empty: use the kernel's default explicitly
// (the synthesized zero would be rejected).
func tcFixEmptyClassOptions(m *TCMsg, kind string, kindArg *UnionArg) {
	if kindArg == nil || !m.synth[tcArgField(kindArg, "TCA_OPTIONS")] &&
		tcConstVal(tcArgField(kindArg, "TCA_OPTIONS", "nla_len")) != 4 {
		return
	}
	tcSetClassOptionDefault(kindArg, map[string]map[string]uint64{
		"drr": {"TCA_DRR_QUANTUM": 1514},
	}[kind])
}

// tcSetClassOptionDefault sets the TCA_OPTIONS payload union of kind options opts to
// the option with the given name and value (vals has at most one entry).
func tcSetClassOptionDefault(opts *UnionArg, vals map[string]uint64) {
	nla, ok := tcArgField(opts, "TCA_OPTIONS").(*GroupArg)
	if !ok {
		return
	}
	st := nla.Type().(*StructType)
	for i, f := range st.Fields {
		u, ok := f.Type.(*UnionType)
		if f.Name != "payload" || !ok {
			continue
		}
		for j, opt := range u.Fields {
			v, ok := vals[opt.Name]
			if !ok {
				continue
			}
			dec := &tcDecoder{}
			attr := dec.defaultArg(opt.Type, opt.Dir(DirIn))
			tcSetConst(tcArgField(attr, "payload"), v)
			nla.Inner[i] = MakeUnionArg(u, DirIn, attr, j)
		}
	}
}

// tcStripBlockExtras removes TCA_INGRESS_BLOCK/TCA_EGRESS_BLOCK from qdiscs with filters:
// the filters of shared blocks can't be changed via the device (EOPNOTSUPP), and the
// tree model has no block filters.
func tcStripBlockExtras(d *tcDesc, t *TCTree) {
	for _, n := range t.Nodes() {
		if n.Role != TCQdisc || len(t.Filters()) == 0 {
			continue
		}
		extra := n.Extra[:0]
		for _, e := range n.Extra {
			if ua, ok := e.(*UnionArg); ok && ua.Type() == d.qdiscAttrs &&
				strings.HasSuffix(d.qdiscAttrs.Fields[ua.Index].Name, "_BLOCK") {
				continue
			}
			extra = append(extra, e)
		}
		n.Extra = extra
	}
}

// AddTCActionsFilter adds a matchall filter with the actions (at most TCMaxActions)
// to the ingress hook of t, creating a clsact qdisc if t has no ingress qdisc.
func (target *Target) AddTCActionsFilter(t *TCTree, actions []*TCAction) {
	d := target.tcDesc()
	if t.Ingress == nil {
		idx := d.qdiscKindIdx["clsact"]
		f := d.qdiscKinds.Fields[idx]
		dec := &tcDecoder{target: target}
		q := &TCNode{Role: TCQdisc, Kind: "clsact",
			Options: MakeUnionArg(d.qdiscKinds, DirIn, dec.defaultArg(f.Type, f.Dir(DirIn)), idx)}
		for i := 0; i < 2; i++ {
			q.Children = append(q.Children, &TCNode{Role: TCClass, Kind: "clsact", Implicit: true, Parent: q})
		}
		t.Ingress = q
	}
	owner := t.Ingress
	if len(owner.Children) != 0 {
		owner = owner.Children[0]
	}
	idx := d.filterKindIdx["matchall"]
	fld := d.filterKinds.Fields[idx]
	dec := &tcDecoder{target: target}
	f := &TCFilter{
		Kind:     "matchall",
		Protocol: tcEthPAll,
		Options:  MakeUnionArg(d.filterKinds, DirIn, dec.defaultArg(fld.Type, fld.Dir(DirIn)), idx),
		Owner:    owner,
	}
	for _, act := range actions {
		if len(f.Actions) == TCMaxActions {
			break
		}
		f.Actions = append(f.Actions, &TCAction{Kind: act.Kind, Arg: act.Arg})
	}
	owner.Filters = append(owner.Filters, f)
}

// CombineTCTrees returns a copy of base with the filters of donor attached to the
// root qdisc of base (classifying into random classes of the root qdisc), and the
// ingress qdisc of donor if base has none. Returns nil if nothing can be combined.
func CombineTCTrees(r *rand.Rand, base, donor *TCTree) *TCTree {
	t := base.Clone()
	donor = donor.Clone()
	changed := false
	if t.Root != nil && t.Root.AcceptsFilters() {
		classes := t.Root.Classes()
		for _, f := range donor.Filters() {
			if tcHasAction(f, "ct") {
				// act_ct can be attached only to ingress/clsact qdiscs.
				continue
			}
			if owner := f.Owner; owner != nil {
				for i, f1 := range owner.Filters {
					if f1 == f {
						owner.Filters = append(owner.Filters[:i:i], owner.Filters[i+1:]...)
						break
					}
				}
			}
			f.Owner, f.Target = t.Root, nil
			if len(classes) != 0 {
				f.Target = classes[r.Intn(len(classes))]
			}
			t.Root.Filters = append(t.Root.Filters, f)
			changed = true
		}
	}
	if t.Ingress == nil && donor.Ingress != nil {
		// Filters that were not moved to the root stay on the ingress hook.
		t.Ingress = donor.Ingress
		changed = true
	}
	if !changed {
		return nil
	}
	t.Fix()
	return t
}

func tcHasQdisc(t *TCTree, kind string) bool {
	for _, n := range t.Nodes() {
		if n.Role == TCQdisc && n.Kind == kind {
			return true
		}
	}
	return false
}

func tcHasAction(f *TCFilter, kind string) bool {
	for _, a := range f.Actions {
		if a.Kind == kind {
			return true
		}
	}
	return false
}

// TCKinds returns the kinds supported by the tree model per role
// ("qdisc", "class", "filter", "action").
func (target *Target) TCKinds() map[string][]string {
	d := target.tcDesc()
	res := make(map[string][]string)
	if d == nil {
		return res
	}
	for _, def := range tcQdiscDefs {
		if d.qdiscDef(def.Kind) == nil {
			continue
		}
		res["qdisc"] = append(res["qdisc"], def.Kind)
		if def.Model == tcClassful {
			res["class"] = append(res["class"], def.Kind)
		}
	}
	for _, kind := range tcSortedKeys(d.filterKindIdx) {
		res["filter"] = append(res["filter"], kind)
	}
	for _, kind := range tcSortedKeys(d.actionKindIdx) {
		res["action"] = append(res["action"], kind)
	}
	return res
}
