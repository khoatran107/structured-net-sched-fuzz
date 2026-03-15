// Copyright 2015 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.
//
// TC 2D fuzzing: custom mutator for syz_tc_run_scenario (Dimension 1: topology, Dimension 2: timeline).

package prog

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math/rand"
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
	DirectInnerQdisc bool   // if true, the qdisc has inner qdisc straight under the qdisc (e.g. TBF)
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
	{Name: "atm", QdiscPolicyType: "", ClassPolicyType: "", Classful: false, Hierarchical: false, DirectInnerQdisc: false},          // no TCA_OPTIONS
	{Name: "drr", QdiscPolicyType: "", ClassPolicyType: "drr_policy", Classful: true, Hierarchical: false, DirectInnerQdisc: false}, // qdisc: no opts; class: drr_policy
	{Name: "blackhole", QdiscPolicyType: "", ClassPolicyType: "", Classful: false, Hierarchical: false, DirectInnerQdisc: false},    // no TCA_OPTIONS
	{Name: "clsact", QdiscPolicyType: "", ClassPolicyType: "", Classful: false, Hierarchical: false, DirectInnerQdisc: false},       // no TCA_OPTIONS
	{Name: "pfifo_fast", QdiscPolicyType: "", ClassPolicyType: "", Classful: false, Hierarchical: false, DirectInnerQdisc: false},   // no TCA_OPTIONS
	{Name: "qfq", QdiscPolicyType: "", ClassPolicyType: "qfq_policy", Classful: true, Hierarchical: false, DirectInnerQdisc: false}, // qdisc: no opts; class: qfq_policy
	{Name: "ingress", QdiscPolicyType: "", ClassPolicyType: "", Classful: false, Hierarchical: false, DirectInnerQdisc: false},      // no TCA_OPTIONS
	{Name: "mq", QdiscPolicyType: "", ClassPolicyType: "", Classful: false, Hierarchical: false, DirectInnerQdisc: false},           // no TCA_OPTIONS
}

// tcClassKindIndices: indices into tcQdiscKindDefs where ClassPolicyType != "" (valid class kinds).
var tcClassKindIndices []uint64

// tcNodeHeaderFieldIndices returns field indices for tc_node_header by name. ok=false if struct layout is unexpected.
func tcNodeHeaderFieldIndices(st *StructType) (parentID, role, kind, dataOffset, dataLen int, ok bool) {
	var do, dl int
	var foundDo, foundDl bool
	for i, f := range st.Fields {
		switch f.Name {
		case "parent_id":
			parentID = i
		case "role":
			role = i
		case "kind":
			kind = i
		case "data_offset":
			do = i
			foundDo = true
		case "data_len":
			dl = i
			foundDl = true
		}
	}
	return parentID, role, kind, do, dl, foundDo && foundDl
}

func init() {
	for i := range tcQdiscKindDefs {
		if tcQdiscKindDefs[i].ClassPolicyType != "" {
			tcClassKindIndices = append(tcClassKindIndices, uint64(i))
		}
	}
}

// GenerateTcRunScenarioCall produces a complete syz_tc_run_scenario call with topology + data blobs.
// - Picks one qdisc kind; if classful: root + 3-5 classes (with optional inner qdiscs); else: root only.
// - Each node gets a proper TCA_OPTIONS blob from policy descriptions.
// - Timeline is empty.
func GenerateTcRunScenarioCall(g *Gen, meta *Syscall) (*Call, []*Call) {
	if meta.Name != syzTcRunScenarioName || len(meta.Args) != 8 {
		return nil, nil
	}
	target := g.Target()
	r := g.Rand()

	// Pick one qdisc kind.
	kindIdx := r.Intn(len(tcQdiscKindDefs))
	def := tcQdiscKindDefs[kindIdx]
	tcNodeHeaderType := target.TypeByName("tc_node_header")
	if tcNodeHeaderType == nil {
		return nil, nil
	}
	st, ok := tcNodeHeaderType.(*StructType)
	if !ok || len(st.Fields) < 5 {
		return nil, nil
	}
	pidx, ridx, kidx, oidx, lidx, ok := tcNodeHeaderFieldIndices(st)
	if !ok {
		return nil, nil
	}

	// Build topology: classful -> root + 3-5 classes; classless -> root only.
	type nodeInfo struct {
		parentID, role, kind uint64
		blob                 []byte
	}
	var nodes []nodeInfo

	// Root qdisc.
	rootBlob, _ := GenerateTcBlobFromDescription(g, tcRoleQdisc, uint64(kindIdx))
	if len(rootBlob) == 0 {
		rootBlob = make([]byte, 8)
		for i := range rootBlob {
			rootBlob[i] = byte(r.Intn(256))
		}
	}
	nodes = append(nodes, nodeInfo{parentID: 0, role: tcRoleQdisc, kind: uint64(kindIdx), blob: rootBlob})

	if def.Classful {
		numClasses := 3 + r.Intn(3) // 3-5 classes
		for i := 0; i < numClasses; i++ {
			parentID := uint64(0)
			if def.Hierarchical && i > 0 {
				parentID = uint64(r.Intn(i))
			}
			classBlob, ok := GenerateTcBlobFromDescription(g, tcRoleClass, uint64(kindIdx))
			if !ok {
				classBlob = make([]byte, 16)
				for j := range classBlob {
					classBlob[j] = byte(r.Intn(256))
				}
			}
			nodes = append(nodes, nodeInfo{parentID: parentID, role: tcRoleClass, kind: uint64(kindIdx), blob: classBlob})

			// Optional inner qdisc under class (if DirectInnerQdisc on some common inner type).
			if def.Hierarchical && r.Intn(3) == 0 {
				innerKind := r.Intn(len(tcQdiscKindDefs))
				innerBlob, ok := GenerateTcBlobFromDescription(g, tcRoleQdisc, uint64(innerKind))
				if !ok {
					innerBlob = make([]byte, 8)
					for j := range innerBlob {
						innerBlob[j] = byte(r.Intn(256))
					}
				}
				nodes = append(nodes, nodeInfo{parentID: uint64(len(nodes) - 1), role: tcRoleQdisc, kind: uint64(innerKind), blob: innerBlob})
			}
		}
	}

	// Build data_blob: concatenate all blobs, set data_offset/data_len per node.
	var blobBytes []byte
	topoInner := make([]Arg, len(nodes))
	for i, n := range nodes {
		offset := uint64(len(blobBytes))
		blobBytes = append(blobBytes, n.blob...)
		inner := make([]Arg, len(st.Fields))
		// Put offset in the first of (data_offset, data_len) and len in the second, by struct field order.
		// The compiler may place data_len before data_offset; we must output (offset, len) for the executor.
		offsetIdx, lenIdx := oidx, lidx
		if lidx < oidx {
			offsetIdx, lenIdx = lidx, oidx
		}
		for j := range st.Fields {
			var v uint64
			switch j {
			case pidx:
				v = n.parentID
			case ridx:
				v = n.role
			case kidx:
				v = n.kind
			case offsetIdx:
				v = offset
			case lenIdx:
				v = uint64(len(n.blob))
			default:
				inner[j] = st.Fields[j].Type.DefaultArg(DirIn)
				continue
			}
			inner[j] = MakeConstArg(st.Fields[j].Type, DirIn, v)
		}
		topoInner[i] = MakeGroupArg(st, DirIn, inner)
	}

	// Create topology array and ptr. Get array type from first arg (ptr[in, tc_topology]).
	topoPtrType := meta.Args[0].Type.(*PtrType)
	arrType, ok := topoPtrType.Elem.(*ArrayType)
	if !ok {
		return nil, nil
	}
	topoData := MakeGroupArg(arrType, DirIn, topoInner)

	// Create data_blob: array[int8] or buffer (both supported by syz-lang).
	dataBlobPtrType := meta.Args[2].Type.(*PtrType)
	var dataBlobInner Arg
	switch elem := dataBlobPtrType.Elem.(type) {
	case *ArrayType:
		blobInner := make([]Arg, len(blobBytes))
		for i, b := range blobBytes {
			blobInner[i] = MakeConstArg(elem.Elem, DirIn, uint64(b))
		}
		dataBlobInner = MakeGroupArg(elem, DirIn, blobInner)
	case *BufferType:
		dataBlobInner = MakeDataArg(elem, DirIn, blobBytes)
	default:
		return nil, nil
	}

	// Create timeline with tc_op_traffic actions (act_traffic only for now).
	timelinePtrType := meta.Args[4].Type.(*PtrType)
	var timelineInner Arg
	var numTimelineActions int
	switch elem := timelinePtrType.Elem.(type) {
	case *ArrayType:
		unionType, ok := elem.Elem.(*UnionType)
		if !ok || len(unionType.Fields) < 1 {
			return nil, nil
		}
		trafficOpt := unionType.Fields[0]
		trafficStruct, ok := trafficOpt.Type.(*StructType)
		if !ok || len(trafficStruct.Fields) < 3 {
			return nil, nil
		}
		numTimelineActions = 1 + r.Intn(4) // 1-5 act_traffic entries
		timelineActions := make([]Arg, numTimelineActions)
		for i := 0; i < numTimelineActions; i++ {
			targetID := uint64(0)
			if len(nodes) > 0 {
				targetID = uint64(r.Intn(len(nodes)))
			}
			inner := make([]Arg, len(trafficStruct.Fields))
			for j, f := range trafficStruct.Fields {
				switch f.Name {
				case "target_id":
					inner[j] = MakeConstArg(f.Type, DirIn, targetID)
				case "packet_num":
					inner[j] = MakeConstArg(f.Type, DirIn, uint64(r.Intn(4)+1))
				case "packet_len":
					inner[j] = MakeConstArg(f.Type, DirIn, uint64(r.Intn(1500)+1))
				default:
					inner[j] = f.Type.DefaultArg(DirIn)
				}
			}
			optArg := MakeGroupArg(trafficStruct, DirIn, inner)
			timelineActions[i] = MakeUnionArg(unionType, DirIn, optArg, 0) // 0 = act_traffic
		}
		timelineInner = MakeGroupArg(elem, DirIn, timelineActions)
	case *BufferType:
		// BufferType produces empty timeline; return nil to fall back to generateArgs + EnsureMinimalTimeline.
		return nil, nil
	default:
		return nil, nil
	}

	timelineBlobPtrType := meta.Args[6].Type.(*PtrType)
	var timelineBlobInner Arg
	switch elem := timelineBlobPtrType.Elem.(type) {
	case *ArrayType:
		timelineBlobInner = MakeGroupArg(elem, DirIn, nil)
	case *BufferType:
		timelineBlobInner = MakeDataArg(elem, DirIn, nil)
	default:
		return nil, nil
	}

	// Allocate pointers.
	topoPtr, _ := g.Alloc(meta.Args[0].Type.(*PtrType), DirIn, topoData)
	dataBlobPtr, _ := g.Alloc(dataBlobPtrType, DirIn, dataBlobInner)
	timelinePtr, _ := g.Alloc(timelinePtrType, DirIn, timelineInner)
	timelineBlobPtr, _ := g.Alloc(timelineBlobPtrType, DirIn, timelineBlobInner)

	topoCnt := MakeConstArg(meta.Args[1].Type, DirIn, uint64(len(nodes)))
	blobLen := MakeConstArg(meta.Args[3].Type, DirIn, uint64(len(blobBytes)))
	timeCnt := MakeConstArg(meta.Args[5].Type, DirIn, uint64(numTimelineActions))
	timelineLen := MakeConstArg(meta.Args[7].Type, DirIn, 0)

	c := MakeCall(meta, []Arg{
		topoPtr, topoCnt, dataBlobPtr, blobLen,
		timelinePtr, timeCnt, timelineBlobPtr, timelineLen,
	})
	return c, nil
}

// GenerateTcTopology builds a valid TC topology for initial program generation.
// Uses the same parent/role/kind rules as tcAppendNode. All nodes get data_offset=0, data_len=0.
func GenerateTcTopology(_ *Target, r *rand.Rand, arrType *ArrayType) Arg {
	elemType := arrType.Elem
	tcNodeHeaderType, ok := elemType.(*StructType)
	if !ok || len(tcNodeHeaderType.Fields) != 5 {
		return arrType.DefaultArg(DirIn)
	}
	numNodes := 1 + r.Intn(5) // 1 to 5 nodes
	if numNodes < 1 {
		numNodes = 1
	}
	// Simulate tcAppendNode logic to build valid topology.
	type nodeData struct {
		parentID, role, kind uint64
	}
	nodes := make([]nodeData, numNodes)
	for i := 0; i < numNodes; i++ {
		parentID := int64(0)
		if i > 0 {
			parentID = int64(r.Intn(i))
		}
		parentRole := nodes[parentID].role
		parentKind := nodes[parentID].kind

		var allowedRoles []uint64
		if parentRole == tcRoleClass {
			allowedRoles = append(allowedRoles, tcRoleQdisc)
			rootKind := uint64(0)
			for j := int(parentID); j >= 0; j = int(nodes[j].parentID) {
				if nodes[j].role == tcRoleQdisc {
					rootKind = nodes[j].kind
					break
				}
			}
			if rootKind < uint64(len(tcQdiscKindDefs)) && tcQdiscKindDefs[rootKind].Hierarchical {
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

		kindVal := uint64(0)
		if newRole == tcRoleQdisc && len(tcQdiscKindDefs) > 0 {
			kindVal = uint64(r.Intn(len(tcQdiscKindDefs)))
		} else if newRole == tcRoleClass {
			rootKind := uint64(0)
			for j := int(parentID); j >= 0; j = int(nodes[j].parentID) {
				if nodes[j].role == tcRoleQdisc {
					rootKind = nodes[j].kind
					break
				}
			}
			if rootKind < uint64(len(tcQdiscKindDefs)) {
				kindVal = rootKind
			} else if len(tcClassKindIndices) > 0 {
				kindVal = tcClassKindIndices[r.Intn(len(tcClassKindIndices))]
			}
		}

		nodes[i] = nodeData{parentID: uint64(parentID), role: newRole, kind: kindVal}
	}

	inner := make([]Arg, numNodes)
	for i, nd := range nodes {
		inner[i] = MakeGroupArg(tcNodeHeaderType, DirIn, []Arg{
			MakeConstArg(tcNodeHeaderType.Fields[0].Type, DirIn, nd.parentID),
			MakeConstArg(tcNodeHeaderType.Fields[1].Type, DirIn, nd.role),
			MakeConstArg(tcNodeHeaderType.Fields[2].Type, DirIn, nd.kind),
			MakeConstArg(tcNodeHeaderType.Fields[3].Type, DirIn, 0),
			MakeConstArg(tcNodeHeaderType.Fields[4].Type, DirIn, 0),
		})
	}
	return MakeGroupArg(arrType, DirIn, inner)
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
	return GenerateTcBlobFromDescription(&Gen{ctx.r, newState(ctx.p.Target, ctx.ct, ctx.corpus)}, role, kind)
}

// GenerateTcBlobFromDescription is a standalone helper for generating TCA_OPTIONS blobs (used by custom call generator).
func GenerateTcBlobFromDescription(g *Gen, role, kind uint64) ([]byte, bool) {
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
	typ := g.Target().TypeByName(policyTypeName)
	if typ == nil {
		return nil, false
	}
	var calls []*Call
	arg := g.GenerateArg(typ, DirIn, &calls)
	if arg == nil {
		return nil, false
	}
	if debug {
		for _, line := range FormatArg(arg, policyTypeName) {
			fmt.Println(line)
		}
	}
	blob := serializeArgToBytes(arg)
	if len(blob) == 0 || len(blob) > tcBlobMaxFromDesc {
		return nil, false
	}
	return blob, true
}

// TCProgHasTimeline returns true if every syz_tc_run_scenario call in p
// has at least one timeline action (time_cnt > 0).
// Returns true for programs that contain no TC calls at all.
func TCProgHasTimeline(p *Prog) bool {
	for _, c := range p.Calls {
		if c.Meta.Name != syzTcRunScenarioName || len(c.Args) != 8 {
			continue
		}
		timeCnt, ok := c.Args[5].(*ConstArg)
		if !ok || timeCnt.Val == 0 {
			return false
		}
	}
	return true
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

// EnsureMinimalTimeline ensures syz_tc_run_scenario has at least one act_traffic in timeline.
// Handles both empty arrays and NULL pointers (special pointers where Res == nil).
// Returns true if the call was modified.
func EnsureMinimalTimeline(target *Target, c *Call) bool {
	if c.Meta.Name != syzTcRunScenarioName || len(c.Args) != 8 {
		return false
	}

	// Resolve the timeline array type from the syscall definition.
	timelinePtrType, ok := c.Meta.Args[4].Type.(*PtrType)
	if !ok {
		return false
	}
	arrType, ok := timelinePtrType.Elem.(*ArrayType)
	if !ok {
		return false
	}
	unionType, ok := arrType.Elem.(*UnionType)
	if !ok || len(unionType.Fields) < 1 {
		return false
	}
	trafficOpt := unionType.Fields[0]
	trafficStruct, ok := trafficOpt.Type.(*StructType)
	if !ok || len(trafficStruct.Fields) < 3 {
		return false
	}

	// Also fix timeline_blob if it's a NULL pointer.
	timelineBlobPtrType, ok := c.Meta.Args[6].Type.(*PtrType)
	if ok {
		if tbPtr, ok := c.Args[6].(*PointerArg); ok && tbPtr.Res == nil {
			var blobInner Arg
			switch elem := timelineBlobPtrType.Elem.(type) {
			case *ArrayType:
				blobInner = MakeGroupArg(elem, DirIn, nil)
			case *BufferType:
				blobInner = MakeDataArg(elem, DirIn, nil)
			default:
				blobInner = timelineBlobPtrType.Elem.DefaultArg(DirIn)
			}
			c.Args[6] = MakePointerArg(timelineBlobPtrType, DirIn, 0, blobInner)
		}
	}

	// Check existing timeline pointer.
	timeline, ok := c.Args[4].(*PointerArg)
	if !ok {
		return false
	}

	needsAction := false
	if timeline.Res == nil {
		// NULL pointer — create a fresh array with one action.
		needsAction = true
	} else if timelineArr, ok := timeline.Res.(*GroupArg); ok && len(timelineArr.Inner) == 0 {
		// Valid pointer but empty array — add one action.
		needsAction = true
	}

	if !needsAction {
		return false
	}

	action := makeTrafficAction(trafficStruct, unionType)

	if timeline.Res == nil {
		// Replace NULL pointer with a proper pointer to an array containing one action.
		timelineInner := MakeGroupArg(arrType, DirIn, []Arg{action})
		c.Args[4] = MakePointerArg(timelinePtrType, DirIn, 0, timelineInner)
	} else if timelineArr, ok := timeline.Res.(*GroupArg); ok {
		timelineArr.Inner = append(timelineArr.Inner, action)
	}

	if timeCnt, ok := c.Args[5].(*ConstArg); ok {
		timeCnt.Val = 1
	}
	target.assignSizesCall(c)
	return true
}

func makeTrafficAction(trafficStruct *StructType, unionType *UnionType) Arg {
	inner := make([]Arg, len(trafficStruct.Fields))
	for j, f := range trafficStruct.Fields {
		switch f.Name {
		case "target_id":
			inner[j] = MakeConstArg(f.Type, DirIn, 0)
		case "packet_num":
			inner[j] = MakeConstArg(f.Type, DirIn, 1)
		case "packet_len":
			inner[j] = MakeConstArg(f.Type, DirIn, 64)
		default:
			inner[j] = f.Type.DefaultArg(DirIn)
		}
	}
	optArg := MakeGroupArg(trafficStruct, DirIn, inner)
	return MakeUnionArg(unionType, DirIn, optArg, 0)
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
	if !ok || len(tcNodeHeaderType.Fields) < 5 {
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
	pidx, ridx, kidx, oidx, lidx, ok := tcNodeHeaderFieldIndices(tcNodeHeaderType)
	if !ok {
		return false
	}
	offsetIdx, lenIdx := oidx, lidx
	if lidx < oidx {
		offsetIdx, lenIdx = lidx, oidx
	}
	inner := make([]Arg, len(tcNodeHeaderType.Fields))
	for i, f := range tcNodeHeaderType.Fields {
		var v uint64
		switch i {
		case pidx:
			v = uint64(parentID)
		case ridx:
			v = newRole
		case kidx:
			v = kindVal
		case offsetIdx:
			v = dataOffset
		case lenIdx:
			v = uint64(appendLen)
		default:
			inner[i] = f.Type.DefaultArg(DirIn)
			continue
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
	arrType, ok := topoArr.Type().(*ArrayType)
	if !ok {
		return false
	}
	st, ok := arrType.Elem.(*StructType)
	if !ok {
		return false
	}
	_, _, _, oidx, lidx, ok := tcNodeHeaderFieldIndices(st)
	if !ok {
		return false
	}
	offsetIdx, lenIdx := oidx, lidx
	if lidx < oidx {
		offsetIdx, lenIdx = lidx, oidx
	}
	type region struct{ start, end uint64 }
	var regions []region
	for _, n := range topoArr.Inner {
		ga, ok := n.(*GroupArg)
		if !ok || len(ga.Inner) <= lenIdx {
			continue
		}
		offArg, ok0 := ga.Inner[offsetIdx].(*ConstArg)
		lenArg, ok1 := ga.Inner[lenIdx].(*ConstArg)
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
// - Send packet: append tc_op_traffic with random packet_num and packet_len.
// - Modify: append random bytes to timeline_blob and append tc_op_update.
func (ctx *mutator) fuzzTCAction(callIdx int) bool {
	c := ctx.p.Calls[callIdx]
	tc := getTCArgs(c)
	if tc == nil {
		return false
	}
	r := ctx.r

	timelineArr, tok := tc.timeline.Res.(*GroupArg)
	if !tok {
		return false
	}
	// timelineBlob can be DataArg (buffer) or GroupArg (array[int8]); act_update needs DataArg.
	blobArg, blobOk := tc.timelineBlob.Res.(*DataArg)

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

	doActUpdate := blobOk && r.Intn(2) == 1
	if doActUpdate {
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
			switch f.Name {
			case "target_id":
				inner[i] = MakeConstArg(f.Type, DirIn, targetID)
			case "new_offset":
				inner[i] = MakeConstArg(f.Type, DirIn, newOffset)
			case "new_len":
				inner[i] = MakeConstArg(f.Type, DirIn, newLen)
			default:
				inner[i] = f.Type.DefaultArg(DirIn)
			}
		}
		optArg := MakeGroupArg(updateStruct, DirIn, inner)
		unionArg := MakeUnionArg(unionType, DirIn, optArg, 1)
		timelineArr.Inner = append(timelineArr.Inner, unionArg)
	} else {
		targetID := uint64(0)
		if n := len(tc.topology.Res.(*GroupArg).Inner); n > 0 {
			targetID = uint64(r.Intn(n))
		}
		inner := make([]Arg, len(trafficStruct.Fields))
		for i, f := range trafficStruct.Fields {
			switch f.Name {
			case "target_id":
				inner[i] = MakeConstArg(f.Type, DirIn, targetID)
			case "packet_num":
				inner[i] = MakeConstArg(f.Type, DirIn, uint64(r.Intn(4)+1))
			case "packet_len":
				inner[i] = MakeConstArg(f.Type, DirIn, uint64(r.Intn(1500)+1))
			default:
				inner[i] = f.Type.DefaultArg(DirIn)
			}
		}
		optArg := MakeGroupArg(trafficStruct, DirIn, inner)
		unionArg := MakeUnionArg(unionType, DirIn, optArg, 0)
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
	// if ctx.r.Intn(2) == 0 {
	// 	// fmt.Println("TC mutate: structure")
	// 	return ctx.fuzzTCStructure(callIdx)
	// }
	// fmt.Println("TC mutate: action")
	return ctx.fuzzTCAction(callIdx)
}
