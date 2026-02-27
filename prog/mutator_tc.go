// Copyright 2015 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
//
// TC 2D fuzzing: custom mutator for syz_tc_run_scenario (Dimension 1: topology, Dimension 2: timeline).

package prog

import (
	"bytes"
	"encoding/binary"
)

const syzTcRunScenarioName = "syz_tc_run_scenario"

// TC node roles (must match executor/syz-lang).
const tcRoleQdisc = 0
const tcRoleClass = 1

type tcKindDef struct {
	Name             string // TCA_KIND string ("htb", "netem", ...)
	QdiscPolicyType  string // syzkaller type for TCA_OPTIONS when used as qdisc
	ClassPolicyType  string // syzkaller type for TCA_OPTIONS when used as class
	Classful         bool   // if true, the class is a classful class (e.g. HTB)
	Hierarchical     bool   // qdisc only: classes under this root qdisc may contain nested classes (e.g. HTB)
	DirectInnerQdisc       bool   // if true, the qdisc has inner qdisc straight under the qdisc (e.g. TBF)
}

// tcQdiscKindDefs: index = kind value for qdisc nodes. Update syz_tc_qdisc_kind_strs in executor when adding.
// Order matches qdisc_kind_options in socket_netlink_route_sched.txt.
var tcQdiscKindDefs = []tcKindDef{
	{Name: "cake", QdiscPolicyType: "cake_policy", ClassPolicyType: "", Classful: false, Hierarchical: false, DirectInnerQdisc: false},
	{Name: "cbq", QdiscPolicyType: "cbs_policy", ClassPolicyType: "", Classful: true, Hierarchical: true, DirectInnerQdisc: false},
	{Name: "cbs", QdiscPolicyType: "cbs_policy", ClassPolicyType: "", Classful: false, Hierarchical: false, DirectInnerQdisc: false},
	{Name: "choke", QdiscPolicyType: "choke_policy", ClassPolicyType: "", Classful: false, Hierarchical: false, DirectInnerQdisc: false},
	{Name: "codel", QdiscPolicyType: "codel_policy", ClassPolicyType: "", Classful: false, Hierarchical: false, DirectInnerQdisc: false},
	{Name: "etf", QdiscPolicyType: "etf_policy", ClassPolicyType: "", Classful: false, Hierarchical: false, DirectInnerQdisc: false},
	{Name: "bfifo", QdiscPolicyType: "int32", ClassPolicyType: "", Classful: false, Hierarchical: false, DirectInnerQdisc: false},
	{Name: "pfifo", QdiscPolicyType: "int32", ClassPolicyType: "", Classful: false, Hierarchical: false, DirectInnerQdisc: false},
	{Name: "pfifo_head_drop", QdiscPolicyType: "int32", ClassPolicyType: "", Classful: false, Hierarchical: false, DirectInnerQdisc: false},
	{Name: "fq", QdiscPolicyType: "fq_policy", ClassPolicyType: "", Classful: false, Hierarchical: false, DirectInnerQdisc: false},
	{Name: "fq_codel", QdiscPolicyType: "fq_codel_policy", ClassPolicyType: "", Classful: false, Hierarchical: false, DirectInnerQdisc: false},
	{Name: "fq_pie", QdiscPolicyType: "fq_pie_policy", ClassPolicyType: "", Classful: false, Hierarchical: false, DirectInnerQdisc: false},
	{Name: "gred", QdiscPolicyType: "gred_policy", ClassPolicyType: "", Classful: false, Hierarchical: false, DirectInnerQdisc: false},
	{Name: "hfsc", QdiscPolicyType: "hfsc_policy", ClassPolicyType: "hfsc_policy", Classful: true, Hierarchical: true, DirectInnerQdisc: false},
	{Name: "hhf", QdiscPolicyType: "hhf_policy", ClassPolicyType: "", Classful: false, Hierarchical: false, DirectInnerQdisc: false},
	{Name: "htb", QdiscPolicyType: "htb_policy", ClassPolicyType: "htb_policy$class", Classful: true, Hierarchical: true, DirectInnerQdisc: false},
	{Name: "mqprio", QdiscPolicyType: "tc_mqprio_message", ClassPolicyType: "", Classful: false, Hierarchical: false, DirectInnerQdisc: false},
	{Name: "multiq", QdiscPolicyType: "tc_multiq_qopt", ClassPolicyType: "", Classful: false, Hierarchical: false, DirectInnerQdisc: true},
	{Name: "netem", QdiscPolicyType: "tc_netem_message", ClassPolicyType: "", Classful: false, Hierarchical: false, DirectInnerQdisc: true},
	{Name: "pie", QdiscPolicyType: "pie_policy", ClassPolicyType: "", Classful: false, Hierarchical: false, DirectInnerQdisc: false},
	{Name: "prio", QdiscPolicyType: "tc_prio_qopt", ClassPolicyType: "", Classful: false, Hierarchical: false, DirectInnerQdisc: true},
	{Name: "plug", QdiscPolicyType: "tc_plug_qopt", ClassPolicyType: "", Classful: false, Hierarchical: false, DirectInnerQdisc: false},
	{Name: "red", QdiscPolicyType: "red_policy", ClassPolicyType: "", Classful: false, Hierarchical: false, DirectInnerQdisc: false},
	{Name: "rr", QdiscPolicyType: "tc_prio_qopt", ClassPolicyType: "", Classful: false, Hierarchical: false, DirectInnerQdisc: true},
	{Name: "sfb", QdiscPolicyType: "sfb_policy", ClassPolicyType: "", Classful: false, Hierarchical: false, DirectInnerQdisc: false},
	{Name: "sfq", QdiscPolicyType: "tc_sfq_qopt_v1", ClassPolicyType: "", Classful: false, Hierarchical: false, DirectInnerQdisc: false},
	{Name: "skbprio", QdiscPolicyType: "int32", ClassPolicyType: "", Classful: false, Hierarchical: false, DirectInnerQdisc: false},
	{Name: "taprio", QdiscPolicyType: "taprio_policy", ClassPolicyType: "", Classful: false, Hierarchical: false, DirectInnerQdisc: false},
	{Name: "tbf", QdiscPolicyType: "tbf_policy", ClassPolicyType: "", Classful: false, Hierarchical: false, DirectInnerQdisc: true},
	{Name: "atm", QdiscPolicyType: "", ClassPolicyType: "", Classful: false, Hierarchical: false, DirectInnerQdisc: false},       // no TCA_OPTIONS
	{Name: "drr", QdiscPolicyType: "", ClassPolicyType: "drr_policy", Classful: true, Hierarchical: false, DirectInnerQdisc: false}, // qdisc: no opts; class: drr_policy
	{Name: "blackhole", QdiscPolicyType: "", ClassPolicyType: "", Classful: false, Hierarchical: false, DirectInnerQdisc: false}, // no TCA_OPTIONS
	{Name: "clsact", QdiscPolicyType: "", ClassPolicyType: "", Classful: false, Hierarchical: false, DirectInnerQdisc: false},    // no TCA_OPTIONS
	{Name: "pfifo_fast", QdiscPolicyType: "", ClassPolicyType: "", Classful: false, Hierarchical: false, DirectInnerQdisc: false}, // no TCA_OPTIONS
	{Name: "qfq", QdiscPolicyType: "", ClassPolicyType: "qfq_policy", Classful: true, Hierarchical: false, DirectInnerQdisc: false}, // qdisc: no opts; class: qfq_policy
	{Name: "ingress", QdiscPolicyType: "", ClassPolicyType: "", Classful: false, Hierarchical: false, DirectInnerQdisc: false},   // no TCA_OPTIONS
	{Name: "mq", QdiscPolicyType: "", ClassPolicyType: "", Classful: false, Hierarchical: false, DirectInnerQdisc: false},        // no TCA_OPTIONS
}

// tcClassKindIndices: indices into tcQdiscKindDefs where ClassPolicyType != "" (valid class kinds).
var tcClassKindIndices []uint64

func init() {
	for i := range tcQdiscKindDefs {
		if tcQdiscKindDefs[i].ClassPolicyType != "" {
			tcClassKindIndices = append(tcClassKindIndices, uint64(i))
		}
	}
}

const tcBlobMaxFromDesc = 512

// serializeArgToBytes serializes an Arg tree to packed binary (e.g. for netlink TCA_OPTIONS payload).
func serializeArgToBytes(arg Arg) []byte {
	var buf bytes.Buffer
	if !serializeArgRec(&buf, arg) {
		return nil
	}
	return buf.Bytes()
}

func serializeArgRec(buf *bytes.Buffer, arg Arg) bool {
	align := arg.Type().Alignment()
	if align == 0 {
		align = 1
	}
	for buf.Len()%int(align) != 0 {
		buf.WriteByte(0)
	}
	switch a := arg.(type) {
	case *ConstArg:
		val, _ := a.Value()
		switch a.Size() {
		case 1:
			buf.WriteByte(byte(val))
		case 2:
			binary.Write(buf, binary.LittleEndian, uint16(val))
		case 4:
			binary.Write(buf, binary.LittleEndian, uint32(val))
		case 8:
			binary.Write(buf, binary.LittleEndian, val)
		default:
			return false
		}
	case *DataArg:
		buf.Write(a.Data())
	case *GroupArg:
		for _, inner := range a.Inner {
			if inner == nil || IsPad(inner.Type()) {
				continue
			}
			if !serializeArgRec(buf, inner) {
				return false
			}
		}
	case *UnionArg:
		return serializeArgRec(buf, a.Option)
	case *PointerArg:
		return false
	default:
		return false
	}
	return true
}

// tcGenerateBlobFromDescription generates the TCA_OPTIONS blob from the (role, kind)-specific policy type.
// kind is always the index into tcQdiscKindDefs.
func (ctx *mutator) tcGenerateBlobFromDescription(role, kind uint64) ([]byte, bool) {
	if kind >= uint64(len(tcQdiscKindDefs)) {
		return nil, false
	}
	def := tcQdiscKindDefs[kind]
	var policyTypeName string
	if role == tcRoleQdisc {
		policyTypeName = def.QdiscPolicyType
	} else {
		policyTypeName = def.ClassPolicyType
	}
	if policyTypeName == "" {
		return nil, false
	}
	typ := ctx.p.Target.TypeByName(policyTypeName)
	if typ == nil {
		return nil, false
	}
	s := newState(ctx.p.Target, ctx.ct, ctx.corpus)
	var calls []*Call
	gen := &Gen{ctx.r, s}
	arg := gen.GenerateArg(typ, DirIn, &calls)
	if arg == nil {
		return nil, false
	}
	blob := serializeArgToBytes(arg)
	if len(blob) == 0 || len(blob) > tcBlobMaxFromDesc {
		return nil, false
	}
	return blob, true
}

// findTCCalls returns indices of all syz_tc_run_scenario calls in p.
func findTCCalls(p *Prog) []int {
	var out []int
	for i, c := range p.Calls {
		if c.Meta.Name == syzTcRunScenarioName {
			out = append(out, i)
		}
	}
	return out
}

// tcCallArgs holds the 8 arguments of syz_tc_run_scenario for easier mutation.
type tcCallArgs struct {
	topology     *PointerArg
	topoCnt      *ConstArg
	dataBlob     *PointerArg
	blobLen      *ConstArg
	timeline     *PointerArg
	timeCnt      *ConstArg
	timelineBlob *PointerArg
	timelineLen  *ConstArg
}

// getTCArgs validates c is syz_tc_run_scenario with 8 args and returns them. Returns nil if structure is wrong.
func getTCArgs(c *Call) *tcCallArgs {
	if c.Meta.Name != syzTcRunScenarioName || len(c.Args) != 8 {
		return nil
	}
	topology, ok0 := c.Args[0].(*PointerArg)
	topoCnt, ok1 := c.Args[1].(*ConstArg)
	dataBlob, ok2 := c.Args[2].(*PointerArg)
	blobLen, ok3 := c.Args[3].(*ConstArg)
	timeline, ok4 := c.Args[4].(*PointerArg)
	timeCnt, ok5 := c.Args[5].(*ConstArg)
	timelineBlob, ok6 := c.Args[6].(*PointerArg)
	timelineLen, ok7 := c.Args[7].(*ConstArg)
	if !ok0 || !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !ok6 || !ok7 {
		return nil
	}
	if topology.Res == nil || dataBlob.Res == nil || timeline.Res == nil || timelineBlob.Res == nil {
		return nil
	}
	return &tcCallArgs{
		topology: topology, topoCnt: topoCnt, dataBlob: dataBlob, blobLen: blobLen,
		timeline: timeline, timeCnt: timeCnt, timelineBlob: timelineBlob, timelineLen: timelineLen,
	}
}

// fuzzTCStructure mutates the TC graph (topology / data_blob). Dimension 1.
// - Append: add a new tc_node_header and append bytes to data_blob.
// - Bit-flip: flip a random bit in data_blob.
// - Crossover: if two TC calls exist, swap subtrees (simplified: swap a random node's data slice).
func (ctx *mutator) fuzzTCStructure(callIdx int) bool {
	c := ctx.p.Calls[callIdx]
	tc := getTCArgs(c)
	if tc == nil {
		return false
	}
	r := ctx.r

	topoArr, topoOk := tc.topology.Res.(*GroupArg)
	dataArg, dataOk := tc.dataBlob.Res.(*DataArg)
	if !topoOk || !dataOk {
		return false
	}

	choice := r.Intn(3)
	switch choice {
	case 0:
		// Append: add a new node to the tree (valid parent_id, topologically ordered).
		return ctx.tcAppendNode(tc, topoArr, dataArg, c)
	case 1:
		// Bit-flip within data_blob, restricted to node data regions (structure-aware).
		return ctx.tcBitflipDataBlob(tc, topoArr, dataArg)
	case 2:
		// Crossover: with another TC call from this program or from the corpus.
		return ctx.tcCrossover(callIdx)
	}
	return false
}

// getTcNodeRoleAndKind returns role (field 1) and kind (field 2) of a topology node. ok=false if invalid.
func getTcNodeRoleAndKind(node Arg) (role, kind uint64, ok bool) {
	ga, ok := node.(*GroupArg)
	if !ok || len(ga.Inner) < 3 {
		return 0, 0, false
	}
	rArg, ok0 := ga.Inner[1].(*ConstArg)
	kArg, ok1 := ga.Inner[2].(*ConstArg)
	if !ok0 || !ok1 {
		return 0, 0, false
	}
	return rArg.Val, kArg.Val, true
}

// getRootQdiscKind walks parent_id from the given node index until a qdisc (role 0) is found and returns its kind.
func getRootQdiscKind(topoArr *GroupArg, nodeIdx int) (kind uint64, ok bool) {
	for nodeIdx >= 0 && nodeIdx < len(topoArr.Inner) {
		role, k, ok := getTcNodeRoleAndKind(topoArr.Inner[nodeIdx])
		if !ok {
			return 0, false
		}
		if role == tcRoleQdisc {
			return k, true
		}
		// This node is a class; follow parent.
		ga := topoArr.Inner[nodeIdx].(*GroupArg)
		if len(ga.Inner) < 1 {
			return 0, false
		}
		pArg, ok := ga.Inner[0].(*ConstArg)
		if !ok {
			return 0, false
		}
		nodeIdx = int(pArg.Val)
	}
	return 0, false
}

func (ctx *mutator) tcAppendNode(tc *tcCallArgs, topoArr *GroupArg, dataArg *DataArg, c *Call) bool {
	target := ctx.p.Target
	r := ctx.r
	arrType, ok := topoArr.Type().(*ArrayType)
	if !ok {
		return false
	}
	elemType := arrType.Elem
	tcNodeHeaderType, ok := elemType.(*StructType)
	if !ok || len(tcNodeHeaderType.Fields) != 5 {
		return false
	}
	currentLen := len(topoArr.Inner)

	// Step 1: Select parent (any existing node; if tree is empty we add root with parent_id 0).
	parentID := int64(0)
	if currentLen > 0 {
		parentID = int64(r.Intn(currentLen))
	}

	// Step 2: Build allowedRoles from tcQdiscKindDefs properties.
	// - Parent is class: +qdisc; +class if root qdisc kind is Hierarchical.
	// - Parent is qdisc: +class if kind is Classful; +qdisc if kind is DirectInnerQdisc.
	parentRole, parentKind, ok := getTcNodeRoleAndKind(topoArr.Inner[parentID])
	if !ok {
		return false
	}

	var allowedRoles []uint64
	if parentRole == tcRoleClass {
		allowedRoles = append(allowedRoles, tcRoleQdisc)
		rootKind, ok := getRootQdiscKind(topoArr, int(parentID))
		if ok && rootKind < uint64(len(tcQdiscKindDefs)) && tcQdiscKindDefs[rootKind].Hierarchical {
			allowedRoles = append(allowedRoles, tcRoleClass)
		}
	} else {
		if parentKind < uint64(len(tcQdiscKindDefs)) {
			def := tcQdiscKindDefs[parentKind]
			if def.Classful {
				allowedRoles = append(allowedRoles, tcRoleClass)
			}
			if def.DirectInnerQdisc {
				allowedRoles = append(allowedRoles, tcRoleQdisc)
			}
		}
		if len(allowedRoles) == 0 {
			allowedRoles = []uint64{tcRoleQdisc}
		}
	}
	newRole := allowedRoles[r.Intn(len(allowedRoles))]

	// Step 3: Choose kind from tcQdiscKindDefs. For class, kind must match parent (root qdisc).
	kindVal := uint64(0)
	if newRole == tcRoleQdisc && len(tcQdiscKindDefs) > 0 {
		kindVal = uint64(r.Intn(len(tcQdiscKindDefs)))
	} else if newRole == tcRoleClass {
		rootKind, ok := getRootQdiscKind(topoArr, int(parentID))
		if ok && rootKind < uint64(len(tcQdiscKindDefs)) {
			kindVal = rootKind
		} else {
			kindVal = tcClassKindIndices[r.Intn(len(tcClassKindIndices))]
		}
	}

	// Prefer blob = serialized TCA_OPTIONS from (role, kind), e.g. c_drr → drr_policy, q_htb → htb_policy.
	dataOffset := uint64(len(dataArg.Data()))
	var newBlob []byte
	if descBlob, ok := ctx.tcGenerateBlobFromDescription(newRole, kindVal); ok {
		newBlob = descBlob
	}
	if len(newBlob) == 0 {
		appendLen := r.Intn(32) + 1
		if appendLen > 256 {
			appendLen = 256
		}
		newBlob = make([]byte, appendLen)
		for i := range newBlob {
			newBlob[i] = byte(r.Intn(256))
		}
	}
	dataArg.SetData(append(dataArg.Data(), newBlob...))
	tc.blobLen.Val = uint64(len(dataArg.Data()))
	appendLen := len(newBlob)

	// Build new node: parent_id, role, kind, data_offset, data_len
	inner := make([]Arg, len(tcNodeHeaderType.Fields))
	for i, f := range tcNodeHeaderType.Fields {
		var v uint64
		switch i {
		case 0:
			v = uint64(parentID)
		case 1:
			v = newRole
		case 2:
			v = kindVal
		case 3:
			v = dataOffset
		case 4:
			v = uint64(appendLen)
		default:
			v = 0
		}
		inner[i] = MakeConstArg(f.Type, DirIn, v)
	}
	newNode := MakeGroupArg(tcNodeHeaderType, DirIn, inner)
	topoArr.Inner = append(topoArr.Inner, newNode)
	tc.topoCnt.Val = uint64(len(topoArr.Inner))
	target.assignSizesCall(c)
	return true
}

// tcBitflipDataBlob flips a random bit only within regions that correspond to node data
// (data_offset, data_offset+data_len from each topology node), so structure is preserved.
func (ctx *mutator) tcBitflipDataBlob(tc *tcCallArgs, topoArr *GroupArg, dataArg *DataArg) bool {
	data := dataArg.Data()
	blobLen := uint64(len(data))
	if blobLen == 0 {
		return false
	}
	type region struct{ start, end uint64 }
	var regions []region
	for _, n := range topoArr.Inner {
		ga, ok := n.(*GroupArg)
		if !ok || len(ga.Inner) < 5 {
			continue
		}
		offArg, ok0 := ga.Inner[3].(*ConstArg)
		lenArg, ok1 := ga.Inner[4].(*ConstArg)
		if !ok0 || !ok1 {
			continue
		}
		start, length := offArg.Val, lenArg.Val
		if length == 0 || start+length > blobLen {
			continue
		}
		regions = append(regions, region{start, start + length})
	}
	if len(regions) == 0 {
		// Fallback: flip anywhere in blob.
		byt := ctx.r.Intn(len(data))
		bit := ctx.r.Intn(8)
		data[byt] ^= 1 << uint(bit)
		dataArg.SetData(data)
		return true
	}
	r := regions[ctx.r.Intn(len(regions))]
	byteOffset := r.start + uint64(ctx.r.Intn(int(r.end-r.start)))
	bit := ctx.r.Intn(8)
	data[byteOffset] ^= 1 << uint(bit)
	dataArg.SetData(data)
	return true
}

// tcCrossover mutates the current TC call by crossing with another TC call from this program
// or from a program in the corpus.
func (ctx *mutator) tcCrossover(callIdx int) bool {
	r := ctx.r
	c := ctx.p.Calls[callIdx]
	tc := getTCArgs(c)
	if tc == nil {
		return false
	}
	dstData, okDst := tc.dataBlob.Res.(*DataArg)
	if !okDst {
		return false
	}

	// Prefer crossover with another program from the corpus.
	if len(ctx.corpus) > 0 && r.Intn(2) == 0 {
		other := ctx.corpus[r.Intn(len(ctx.corpus))]
		otherIdxs := findTCCalls(other)
		if len(otherIdxs) > 0 {
			otherIdx := otherIdxs[r.Intn(len(otherIdxs))]
			otherCall := other.Calls[otherIdx]
			otherTC := getTCArgs(otherCall)
			if otherTC != nil {
				if srcData, ok := otherTC.dataBlob.Res.(*DataArg); ok {
					dstData.SetData(append([]byte{}, srcData.Data()...))
					tc.blobLen.Val = otherTC.blobLen.Val
					ctx.p.Target.assignSizesCall(c)
					return true
				}
			}
		}
	}

	// Otherwise crossover with another TC call in the same program.
	idxs := findTCCalls(ctx.p)
	if len(idxs) < 2 {
		return false
	}
	i0 := callIdx
	i1 := idxs[r.Intn(len(idxs))]
	for i1 == i0 {
		i1 = idxs[r.Intn(len(idxs))]
	}
	c1 := ctx.p.Calls[i1]
	tc1 := getTCArgs(c1)
	if tc1 == nil {
		return false
	}
	d1, ok1 := tc1.dataBlob.Res.(*DataArg)
	if !ok1 {
		return false
	}
	d0Data, d1Data := dstData.Data(), d1.Data()
	dstData.SetData(append([]byte{}, d1Data...))
	d1.SetData(append([]byte{}, d0Data...))
	tc.blobLen.Val, tc1.blobLen.Val = tc1.blobLen.Val, tc.blobLen.Val
	ctx.p.Target.assignSizesCall(c)
	ctx.p.Target.assignSizesCall(c1)
	return true
}

// fuzzTCAction mutates the timeline (traffic / update actions). Dimension 2.
// - Send packet: append tc_op_traffic with random packet_len.
// - Modify: append random bytes to timeline_blob and append tc_op_update.
func (ctx *mutator) fuzzTCAction(callIdx int) bool {
	c := ctx.p.Calls[callIdx]
	tc := getTCArgs(c)
	if tc == nil {
		return false
	}
	r := ctx.r

	timelineArr, tok := tc.timeline.Res.(*GroupArg)
	blobArg, blobOk := tc.timelineBlob.Res.(*DataArg)
	if !tok || !blobOk {
		return false
	}

	timelineType, ok := timelineArr.Type().(*ArrayType)
	if !ok {
		return false
	}
	unionType, ok := timelineType.Elem.(*UnionType)
	if !ok || len(unionType.Fields) < 2 {
		return false
	}
	// Fields: act_traffic (tc_op_traffic), act_update (tc_op_update)
	trafficOpt := unionType.Fields[0]
	updateOpt := unionType.Fields[1]
	trafficStruct, _ := trafficOpt.Type.(*StructType)
	updateStruct, _ := updateOpt.Type.(*StructType)
	if trafficStruct == nil || updateStruct == nil {
		return false
	}

	if r.Intn(2) == 0 {
		// Append act_traffic: target_id, packet_len, priority.
		targetID := uint64(0)
		if n := len(tc.topology.Res.(*GroupArg).Inner); n > 0 {
			targetID = uint64(r.Intn(n))
		}
		inner := make([]Arg, len(trafficStruct.Fields))
		for i, f := range trafficStruct.Fields {
			switch i {
			case 0:
				inner[i] = MakeConstArg(f.Type, DirIn, targetID)
			case 1:
				inner[i] = MakeConstArg(f.Type, DirIn, uint64(r.Intn(1500)+1))
			case 2:
				inner[i] = MakeConstArg(f.Type, DirIn, uint64(r.Intn(8)))
			default:
				inner[i] = MakeConstArg(f.Type, DirIn, 0)
			}
		}
		optArg := MakeGroupArg(trafficStruct, DirIn, inner)
		unionArg := MakeUnionArg(unionType, DirIn, optArg, 0)
		timelineArr.Inner = append(timelineArr.Inner, unionArg)
	} else {
		// Append act_update: target_id, new_offset, new_len; append bytes to timeline_blob.
		targetID := uint64(0)
		if n := len(tc.topology.Res.(*GroupArg).Inner); n > 0 {
			targetID = uint64(r.Intn(n))
		}
		newOffset := uint64(len(blobArg.Data()))
		newLen := uint64(r.Intn(64) + 1)
		extra := make([]byte, newLen)
		for i := range extra {
			extra[i] = byte(r.Intn(256))
		}
		blobArg.SetData(append(blobArg.Data(), extra...))
		tc.timelineLen.Val = uint64(len(blobArg.Data()))
		inner := make([]Arg, len(updateStruct.Fields))
		for i, f := range updateStruct.Fields {
			switch i {
			case 0:
				inner[i] = MakeConstArg(f.Type, DirIn, targetID)
			case 1:
				inner[i] = MakeConstArg(f.Type, DirIn, newOffset)
			case 2:
				inner[i] = MakeConstArg(f.Type, DirIn, newLen)
			default:
				inner[i] = MakeConstArg(f.Type, DirIn, 0)
			}
		}
		optArg := MakeGroupArg(updateStruct, DirIn, inner)
		unionArg := MakeUnionArg(unionType, DirIn, optArg, 1)
		timelineArr.Inner = append(timelineArr.Inner, unionArg)
	}
	tc.timeCnt.Val = uint64(len(timelineArr.Inner))
	ctx.p.Target.assignSizesCall(c)
	return true
}

// mutateTC runs a single TC-specific mutation (structure or action) on a random syz_tc_run_scenario call.
func (ctx *mutator) mutateTC() bool {
	idxs := findTCCalls(ctx.p)
	if len(idxs) == 0 {
		return false
	}
	if ctx.noMutate != nil {
		for _, i := range idxs {
			if ctx.noMutate[ctx.p.Calls[i].Meta.ID] {
				return false
			}
		}
	}
	callIdx := idxs[ctx.r.Intn(len(idxs))]
	if ctx.r.Intn(2) == 0 {
		return ctx.fuzzTCStructure(callIdx)
	}
	return ctx.fuzzTCAction(callIdx)
}
