// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

// Decoder of raw rtnetlink TC messages into typed syzkaller args.
//
// The decoder walks the description types: netlink attribute unions select their
// option by trying all options (constants such as nla_type and TCA_KIND strings must
// match), structs are filled field by field, arrays and nested attributes recurse,
// and len/offsetof fields bound the data of the following fields (nla_len bounds the
// attribute payload). It is lenient where the descriptions are stricter than the
// kernel: attributes the descriptions don't know are dropped, missing attributes of
// struct-shaped attribute lists (e.g. TCA_ACT_COOKIE in tcf_action_policy) are filled
// with defaults, and NLA_F_NESTED/NLA_F_NET_BYTEORDER flags on plain nlattr types are
// ignored. Every such deviation is counted in TCDecodeStats.Penalty.

package prog

import (
	"encoding/binary"
	"fmt"
	"sync"
)

// TCDecodeStats describes how faithfully some bytes were decoded.
type TCDecodeStats struct {
	// Penalty counts lossy decisions (dropped attributes, synthesized fields,
	// truncated or padded payloads, ignored attribute flags).
	Penalty int
	// Dropped counts attributes that were dropped.
	Dropped int
	// Synthesized counts fields filled with default values.
	Synthesized int
}

func (s *TCDecodeStats) add(o TCDecodeStats) {
	s.Penalty += o.Penalty
	s.Dropped += o.Dropped
	s.Synthesized += o.Synthesized
}

type tcDecodeResult struct {
	arg   Arg
	n     int // consumed bytes
	stats TCDecodeStats
	// matched is set if a constant (nla_type, kind string, ...) matched in the subtree:
	// the decoded bytes are recognized, not just accepted.
	matched bool
}

type tcDecoder struct {
	target *Target
	depth  int
	// synth are args filled with defaults because they were missing in the data.
	synth map[Arg]bool
}

// DecodeTCArg decodes data as an arg of type typ (direction in).
// It returns the arg, the number of consumed bytes and the decoding stats.
func (target *Target) DecodeTCArg(typ Type, data []byte) (Arg, int, TCDecodeStats, error) {
	res, _, err := target.decodeTCArg(typ, data)
	if err != nil {
		return nil, 0, TCDecodeStats{}, err
	}
	return res.arg, res.n, res.stats, nil
}

func (target *Target) decodeTCArg(typ Type, data []byte) (*tcDecodeResult, map[Arg]bool, error) {
	dec := &tcDecoder{target: target, synth: make(map[Arg]bool)}
	res, err := dec.decode(typ, DirIn, data, "")
	return res, dec.synth, err
}

const tcDecodeMaxDepth = 64

func (dec *tcDecoder) decode(typ Type, dir Dir, data []byte, name string) (*tcDecodeResult, error) {
	dec.depth++
	defer func() { dec.depth-- }()
	if dec.depth > tcDecodeMaxDepth {
		return nil, fmt.Errorf("too deep")
	}
	switch t := typ.(type) {
	case *ConstType:
		return dec.decodeConst(t, dir, data, name)
	case *IntType, *FlagsType, *LenType, *CsumType, *ProcType:
		v, n, err := tcReadInt(typ, data)
		if err != nil {
			return nil, err
		}
		if pt, ok := typ.(*ProcType); ok {
			if v < pt.ValuesStart || v-pt.ValuesStart >= pt.ValuesPerProc {
				return nil, fmt.Errorf("proc value %v out of range", v)
			}
			v -= pt.ValuesStart
		}
		if _, ok := typ.(*CsumType); ok {
			v = 0
		}
		return &tcDecodeResult{arg: MakeConstArg(typ, dir, v), n: n}, nil
	case *ResourceType:
		v, n, err := tcReadInt(typ, data)
		if err != nil {
			return nil, err
		}
		return &tcDecodeResult{arg: MakeResultArg(typ, dir, nil, v), n: n}, nil
	case *BufferType:
		return dec.decodeBuffer(t, dir, data)
	case *ArrayType:
		return dec.decodeArray(t, dir, data, -1)
	case *StructType:
		return dec.decodeStruct(t, dir, data)
	case *UnionType:
		return dec.decodeUnion(t, dir, data)
	}
	return nil, fmt.Errorf("can't decode type %v", typ.Name())
}

func tcIntFormatOK(typ Type) error {
	var format BinaryFormat
	switch t := typ.(type) {
	case *ResourceType:
		format = t.ArgFormat
	default:
		format = typ.Format()
	}
	if format != FormatNative && format != FormatBigEndian {
		return fmt.Errorf("unsupported int format of %v", typ.Name())
	}
	return nil
}

// tcReadInt reads a (non-bitfield) integer of type typ at the start of data.
func tcReadInt(typ Type, data []byte) (uint64, int, error) {
	if err := tcIntFormatOK(typ); err != nil {
		return 0, 0, err
	}
	if typ.IsBitfield() {
		return 0, 0, fmt.Errorf("bitfield %v outside of a struct", typ.Name())
	}
	size := typ.Size()
	if uint64(len(data)) < size {
		return 0, 0, fmt.Errorf("short data for %v: %v < %v", typ.Name(), len(data), size)
	}
	return tcGetRaw(typ, data, size), int(size), nil
}

func tcGetRaw(typ Type, data []byte, size uint64) uint64 {
	var v uint64
	switch size {
	case 1:
		v = uint64(data[0])
	case 2:
		v = uint64(binary.LittleEndian.Uint16(data))
	case 4:
		v = uint64(binary.LittleEndian.Uint32(data))
	case 8:
		v = binary.LittleEndian.Uint64(data)
	}
	if typ.Format() == FormatBigEndian {
		v = tcSwapInt(v, size)
	}
	return v
}

// tcReadBitfield reads bitfield typ located at offset pos of data. The bitfield unit
// starts UnitOffset() bytes before pos and may extend past the end of data (zeros).
func tcReadBitfield(typ Type, data []byte, pos int) (uint64, error) {
	if err := tcIntFormatOK(typ); err != nil {
		return 0, err
	}
	start := pos - int(typ.UnitOffset())
	if start < 0 {
		return 0, fmt.Errorf("bad bitfield unit offset")
	}
	unit := make([]byte, 8)
	if start < len(data) {
		copy(unit, data[start:min(len(data), start+int(typ.UnitSize()))])
	}
	v := tcGetRaw(typ, unit, typ.UnitSize())
	it := typ.(interface {
		BitfieldOffset() uint64
		BitfieldLength() uint64
	})
	return v >> it.BitfieldOffset() & (1<<it.BitfieldLength() - 1), nil
}

func tcSwapInt(v, size uint64) uint64 {
	switch size {
	case 2:
		return uint64(swap16(uint16(v)))
	case 4:
		return uint64(swap32(uint32(v)))
	case 8:
		return swap64(v)
	}
	return v
}

func (dec *tcDecoder) decodeConst(t *ConstType, dir Dir, data []byte, name string) (*tcDecodeResult, error) {
	v, n, err := tcReadInt(t, data)
	if err != nil {
		return nil, err
	}
	return dec.matchConst(t, dir, v, n, name)
}

func (dec *tcDecoder) matchConst(t *ConstType, dir Dir, v uint64, n int, name string) (*tcDecodeResult, error) {
	res := &tcDecodeResult{arg: MakeConstArg(t, dir, t.Val), n: n}
	if t.IsPad {
		return res, nil
	}
	mask := uint64(1)<<t.TypeBitSize() - 1
	if t.TypeBitSize() >= 64 {
		mask = ^uint64(0)
	}
	if v&mask == t.Val&mask {
		res.matched = true
		return res, nil
	}
	// iproute2 sets NLA_F_NESTED on nested attributes, the kernel ignores the flags
	// on attributes parsed with the (non-strict) nla_parse.
	const nlaFlags = 0xc000
	if name == "nla_type" && t.Size() == 2 && !t.IsBitfield() && t.Val < 0x4000 && v&^nlaFlags == t.Val {
		res.matched = true
		res.stats.Penalty++
		return res, nil
	}
	if name == "NLA_F_NESTED" && t.IsBitfield() {
		// The kernel does not require NLA_F_NESTED unless it uses nla_parse_nested,
		// and setting it is always fine.
		res.matched = true
		res.stats.Penalty++
		return res, nil
	}
	return nil, fmt.Errorf("const %v mismatch: %#x != %#x", t.Name(), v, t.Val)
}

func (dec *tcDecoder) decodeBuffer(t *BufferType, dir Dir, data []byte) (*tcDecodeResult, error) {
	if dir == DirOut {
		return nil, fmt.Errorf("out buffer")
	}
	if !t.Varlen() {
		size := int(t.Size())
		if len(data) < size {
			return nil, fmt.Errorf("short data for %v", t.Name())
		}
		res := &tcDecodeResult{arg: MakeDataArg(t, dir, append([]byte{}, data[:size]...)), n: size}
		if t.Kind == BufferString && len(t.Values) != 0 {
			for _, v := range t.Values {
				if string(data[:size]) == v {
					res.matched = true
					return res, nil
				}
			}
			return nil, fmt.Errorf("string mismatch")
		}
		return res, nil
	}
	switch t.Kind {
	case BufferString:
		if len(t.Values) != 0 {
			best := -1
			for i, v := range t.Values {
				if len(v) <= len(data) && string(data[:len(v)]) == v && (best < 0 || len(v) > len(t.Values[best])) {
					best = i
				}
			}
			if best < 0 {
				return nil, fmt.Errorf("string mismatch")
			}
			v := t.Values[best]
			return &tcDecodeResult{arg: MakeDataArg(t, dir, []byte(v)), n: len(v), matched: true}, nil
		}
	case BufferBlobRange:
		n := len(data)
		if uint64(n) < t.RangeBegin {
			return nil, fmt.Errorf("short blob")
		}
		if uint64(n) > t.RangeEnd {
			n = int(t.RangeEnd)
		}
		return &tcDecodeResult{arg: MakeDataArg(t, dir, append([]byte{}, data[:n]...)), n: n}, nil
	}
	return &tcDecodeResult{arg: MakeDataArg(t, dir, append([]byte{}, data...)), n: len(data)}, nil
}

// decodeArray decodes elements until data is exhausted (or count elements if count >= 0).
// Undecodable netlink attributes are skipped.
func (dec *tcDecoder) decodeArray(t *ArrayType, dir Dir, data []byte, count int) (*tcDecodeResult, error) {
	fixed := t.Kind == ArrayRangeLen && t.RangeBegin == t.RangeEnd
	if fixed {
		count = int(t.RangeBegin)
	}
	res := &tcDecodeResult{}
	var inner []Arg
	if bt, ok := t.Elem.(*IntType); ok && bt.Size() == 1 && !bt.IsBitfield() && count < 0 {
		// Fast path for array[int8].
		for _, b := range data {
			inner = append(inner, MakeConstArg(bt, dir, uint64(b)))
		}
		res.arg, res.n = MakeGroupArg(t, dir, inner), len(data)
		return res, nil
	}
	pos := 0
	for count < 0 && pos < len(data) || count >= 0 && len(inner) < count {
		if count < 0 && t.Kind == ArrayRangeLen && t.RangeEnd != 0 && uint64(len(inner)) >= t.RangeEnd {
			// More elements than the description allows: drop the rest.
			res.stats.Penalty++
			res.stats.Dropped++
			pos = len(data)
			break
		}
		elem, err := dec.decode(t.Elem, dir, data[pos:], "")
		if err == nil && elem.n == 0 && count < 0 {
			break
		}
		if err != nil {
			if count >= 0 {
				return nil, fmt.Errorf("array %v elem %v: %w", t.Name(), len(inner), err)
			}
			if !tcIsNlattrType(t.Elem) {
				// Trailing bytes (e.g. alignment of the parent): leave them to the parent.
				break
			}
			// Skip an unknown netlink attribute.
			skip := tcNlattrSize(data[pos:])
			if skip == 0 {
				return nil, fmt.Errorf("array %v elem %v: %w", t.Name(), len(inner), err)
			}
			res.stats.Penalty++
			res.stats.Dropped++
			pos += skip
			continue
		}
		inner = append(inner, elem.arg)
		res.stats.add(elem.stats)
		res.matched = res.matched || elem.matched
		pos += elem.n
	}
	res.arg, res.n = MakeGroupArg(t, dir, inner), pos
	return res, nil
}

// tcNlattrSize returns the aligned size of the netlink attribute at the start of data,
// or 0 if data does not start with a valid attribute.
func tcNlattrSize(data []byte) int {
	if len(data) < 4 {
		return 0
	}
	l := int(binary.LittleEndian.Uint16(data))
	if l < 4 || l > len(data) {
		return 0
	}
	return min((l+3)&^3, len(data))
}

// tcIsNlattrType returns true if values of typ are netlink attributes
// (nlattr_t-like structs, or unions of them).
func tcIsNlattrType(typ Type) bool {
	switch t := typ.(type) {
	case *StructType:
		return len(t.Fields) >= 2 && t.Fields[0].Name == "nla_len" && t.Fields[1].Name == "nla_type"
	case *UnionType:
		for _, f := range t.Fields {
			if !tcIsNlattrType(f.Type) && !tcIsNlattrList(f.Type) {
				return false
			}
		}
		return true
	}
	return false
}

// tcIsNlattrList returns true for structs that consist of netlink attributes only
// (tca_kind_options_t, tcf_action_policy, ...).
func tcIsNlattrList(typ Type) bool {
	t, ok := typ.(*StructType)
	if !ok || len(t.Fields) == 0 || tcIsNlattrType(t) {
		return false
	}
	for _, f := range t.Fields {
		if !tcIsNlattrType(f.Type) {
			return false
		}
	}
	return true
}

func (dec *tcDecoder) decodeStruct(t *StructType, dir Dir, data []byte) (*tcDecodeResult, error) {
	if t.OverlayField != 0 {
		return nil, fmt.Errorf("overlay struct %v", t.Name())
	}
	res := &tcDecodeResult{}
	inner := make([]Arg, len(t.Fields))
	end := len(data)
	// limitBefore[j] limits the data of fields before field j (offsetof), byteLimit/count
	// limit the data of field j (bytesize/len).
	limitField, limitEnd := -1, 0
	byteLimit := make(map[int]int)
	countLimit := make(map[int]int)
	nlattrList := tcIsNlattrList(t)
	pos := 0
	for i, f := range t.Fields {
		fdir := f.Dir(dir)
		fend := end
		if limitField >= 0 && i < limitField {
			fend = min(fend, limitEnd)
		}
		if fend < pos {
			fend = pos
		}
		fdata := data[pos:fend]
		if lim, ok := byteLimit[i]; ok {
			if lim > len(fdata) {
				return nil, fmt.Errorf("field %v: bytesize %v > %v", f.Name, lim, len(fdata))
			}
			fdata = fdata[:lim]
		}
		var fres *tcDecodeResult
		var err error
		if f.Type.IsBitfield() {
			var v uint64
			v, err = tcReadBitfield(f.Type, data[:fend], pos)
			if err == nil {
				if ct, ok := f.Type.(*ConstType); ok {
					fres, err = dec.matchConst(ct, fdir, v, int(f.Type.Size()), f.Name)
				} else if _, ok := f.Type.(*ProcType); ok {
					err = fmt.Errorf("proc bitfield")
				} else {
					fres = &tcDecodeResult{arg: MakeConstArg(f.Type, fdir, v), n: int(f.Type.Size())}
				}
			}
			if err == nil && pos+fres.n > fend {
				err = fmt.Errorf("short data for bitfield %v", f.Name)
			}
		} else if cnt, ok := countLimit[i]; ok {
			if at, ok := f.Type.(*ArrayType); ok {
				fres, err = dec.decodeArray(at, fdir, fdata, cnt)
			} else {
				fres, err = dec.decode(f.Type, fdir, fdata, f.Name)
			}
		} else {
			if f.Type.Varlen() && i+1 < len(t.Fields) && !nlattrList && !tcIsNlattrType(f.Type) {
				// A varlen field in the middle of a struct: leave room for the rest.
				last := len(t.Fields)
				if limitField > i {
					last = limitField
				}
				rest := 0
				for _, f1 := range t.Fields[i+1 : last] {
					rest += tcMinSize(f1.Type)
				}
				fdata = fdata[:max(0, len(fdata)-rest)]
			}
			fres, err = dec.decode(f.Type, fdir, fdata, f.Name)
			if minSize := tcMinSize(f.Type); err != nil && tcIsPayloadField(t, i) && len(fdata) < minSize {
				// A payload shorter than described: pad with zeros.
				padded := make([]byte, minSize)
				copy(padded, fdata)
				fres, err = dec.decode(f.Type, fdir, padded, f.Name)
				if err == nil {
					fres.n = len(fdata)
					fres.stats.Penalty++
				}
			}
		}
		if err != nil {
			// A missing attribute of an attribute list: synthesize it if the list
			// was already recognized (e.g. TCA_KIND matched).
			if nlattrList && res.matched {
				inner[i] = dec.defaultArg(f.Type, fdir)
				if dec.synth != nil {
					dec.synth[inner[i]] = true
				}
				res.stats.Synthesized++
				res.stats.Penalty++
				continue
			}
			return nil, fmt.Errorf("%v.%v: %w", t.Name(), f.Name, err)
		}
		inner[i] = fres.arg
		res.stats.add(fres.stats)
		res.matched = res.matched || fres.matched
		pos += fres.n
		if lt, ok := f.Type.(*LenType); ok && len(lt.Path) == 1 {
			val := int(fres.arg.(*ConstArg).Val)
			target := lt.Path[0]
			if target == "parent" || target == t.TemplateName() || target == t.Name() {
				unit := 1
				if lt.BitSize > 8 {
					unit = int(lt.BitSize / 8)
				}
				if val*unit < pos || val*unit > len(data) {
					return nil, fmt.Errorf("%v.%v: bad len %v", t.Name(), f.Name, val)
				}
				end = min(end, val*unit)
				continue
			}
			j := -1
			for k := i + 1; k < len(t.Fields); k++ {
				if t.Fields[k].Name == target {
					j = k
				}
			}
			if j < 0 {
				continue
			}
			switch {
			case lt.Offset:
				if val < pos || val > end {
					return nil, fmt.Errorf("%v.%v: bad offset %v (pos %v, end %v)", t.Name(), f.Name, val, pos, end)
				}
				limitField, limitEnd = j, val
			case lt.BitSize != 0:
				byteLimit[j] = val * int(lt.BitSize) / 8
			default:
				switch ft := t.Fields[j].Type.(type) {
				case *ArrayType:
					countLimit[j] = val
				case *BufferType:
					byteLimit[j] = val
				default:
					_ = ft
				}
			}
		}
	}
	if limitField >= 0 && pos < limitEnd {
		// The attribute payload has trailing bytes that were not decoded.
		res.stats.Penalty++
		pos = limitEnd
	}
	if t.Varlen() && t.AlignAttr != 0 && pos%int(t.AlignAttr) != 0 {
		pos = min(pos+int(t.AlignAttr)-pos%int(t.AlignAttr), len(data))
	}
	res.arg, res.n = MakeGroupArg(t, dir, inner), pos
	return res, nil
}

var tcMinSizeCache sync.Map // Type -> int

// tcMinSize returns the minimal size of values of typ.
func tcMinSize(typ Type) int {
	if !typ.Varlen() {
		return int(typ.Size())
	}
	if v, ok := tcMinSizeCache.Load(typ); ok {
		return v.(int)
	}
	// Protect against recursive types.
	tcMinSizeCache.Store(typ, 0)
	size := 0
	switch t := typ.(type) {
	case *BufferType:
		switch {
		case t.Kind == BufferString && len(t.Values) != 0:
			size = len(t.Values[0])
			for _, v := range t.Values {
				size = min(size, len(v))
			}
		case t.Kind == BufferBlobRange:
			size = int(t.RangeBegin)
		}
	case *ArrayType:
		if t.Kind == ArrayRangeLen {
			size = int(t.RangeBegin) * tcMinSize(t.Elem)
		}
	case *StructType:
		for _, f := range t.Fields {
			size += tcMinSize(f.Type)
		}
	case *UnionType:
		for i, f := range t.Fields {
			if s := tcMinSize(f.Type); i == 0 || s < size {
				size = s
			}
		}
	}
	tcMinSizeCache.Store(typ, size)
	return size
}

// tcIsPayloadField returns true if field i of t is the payload of a netlink attribute.
func tcIsPayloadField(t *StructType, i int) bool {
	return tcIsNlattrType(t) && t.Fields[i].Name == "payload"
}

func (dec *tcDecoder) defaultArg(typ Type, dir Dir) Arg {
	switch t := typ.(type) {
	case *StructType:
		inner := make([]Arg, len(t.Fields))
		for i, f := range t.Fields {
			inner[i] = dec.defaultArg(f.Type, f.Dir(dir))
		}
		return MakeGroupArg(t, dir, inner)
	case *IntType:
		if t.Kind == IntRange && t.RangeBegin > 0 {
			return MakeConstArg(t, dir, t.RangeBegin)
		}
	}
	return typ.DefaultArg(dir)
}

func (dec *tcDecoder) decodeUnion(t *UnionType, dir Dir, data []byte) (*tcDecodeResult, error) {
	var best *tcDecodeResult
	bestIdx := -1
	var firstErr error
	for i, f := range t.Fields {
		res, err := dec.decode(f.Type, f.Dir(dir), data, f.Name)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if best == nil || tcBetter(res, best) {
			best, bestIdx = res, i
		}
	}
	if best == nil {
		return nil, fmt.Errorf("union %v: no option matches: %w", t.Name(), firstErr)
	}
	best.arg = MakeUnionArg(t, dir, best.arg, bestIdx)
	if !t.Varlen() {
		if uint64(len(data)) < t.Size() {
			return nil, fmt.Errorf("short data for union %v", t.Name())
		}
		best.n = int(t.Size())
	}
	return best, nil
}

func tcBetter(a, b *tcDecodeResult) bool {
	if a.matched != b.matched {
		return a.matched
	}
	if a.stats.Penalty != b.stats.Penalty {
		return a.stats.Penalty < b.stats.Penalty
	}
	return a.n > b.n
}

// EncodeTCArg serializes arg the way the executor lays it out in memory
// (pointers are not supported).
func EncodeTCArg(arg Arg) []byte {
	var buf []byte
	tcEncode(&buf, arg)
	return buf
}

func tcEncode(buf *[]byte, arg Arg) {
	pos := tcEncodeAt(buf, len(*buf), arg)
	*buf = (*buf)[:pos]
}

// tcEncodeAt writes arg at offset pos of buf (extending it as needed) and returns
// the offset after arg. Bitfield units may overlap following bytes, so writes are
// OR-ed into the existing contents.
func tcEncodeAt(buf *[]byte, pos int, arg Arg) int {
	switch a := arg.(type) {
	case *ConstArg:
		v, _ := a.Value()
		return tcPutAt(buf, pos, a.Type(), v)
	case *ResultArg:
		return tcPutAt(buf, pos, a.Type(), a.Val)
	case *DataArg:
		if a.Dir() == DirOut {
			return tcWriteAt(buf, pos, make([]byte, a.Size()))
		}
		return tcWriteAt(buf, pos, a.Data())
	case *UnionArg:
		end := tcEncodeAt(buf, pos, a.Option)
		if !a.Type().Varlen() {
			end = pos + int(a.Type().Size())
			tcWriteAt(buf, end, nil)
		}
		return end
	case *GroupArg:
		start := pos
		for _, inner := range a.Inner {
			pos = tcEncodeAt(buf, pos, inner)
		}
		if st, ok := a.Type().(*StructType); ok && st.Varlen() && st.AlignAttr != 0 {
			for uint64(pos-start)%st.AlignAttr != 0 {
				pos++
			}
			tcWriteAt(buf, pos, nil)
		}
		return pos
	case *PointerArg:
		panic("EncodeTCArg: pointers are not supported")
	}
	panic(fmt.Sprintf("unknown arg %#v", arg))
}

// tcWriteAt ORs data into buf at pos, extending buf with zeros as needed.
func tcWriteAt(buf *[]byte, pos int, data []byte) int {
	for len(*buf) < pos+len(data) {
		*buf = append(*buf, 0)
	}
	for i, b := range data {
		(*buf)[pos+i] |= b
	}
	return pos + len(data)
}

func tcPutAt(buf *[]byte, pos int, typ Type, v uint64) int {
	if !typ.IsBitfield() {
		var tmp []byte
		tcPutRaw(&tmp, typ, v, typ.Size())
		return tcWriteAt(buf, pos, tmp)
	}
	it := typ.(interface {
		BitfieldOffset() uint64
		BitfieldLength() uint64
	})
	v = (v & (1<<it.BitfieldLength() - 1)) << it.BitfieldOffset()
	var tmp []byte
	tcPutRaw(&tmp, typ, v, typ.UnitSize())
	tcWriteAt(buf, pos-int(typ.UnitOffset()), tmp)
	end := pos + int(typ.Size())
	tcWriteAt(buf, end, nil)
	return end
}

func tcPutRaw(buf *[]byte, typ Type, v, size uint64) {
	if typ.Format() == FormatBigEndian {
		v = tcSwapInt(v, size)
	}
	switch size {
	case 1:
		*buf = append(*buf, byte(v))
	case 2:
		*buf = binary.LittleEndian.AppendUint16(*buf, uint16(v))
	case 4:
		*buf = binary.LittleEndian.AppendUint32(*buf, uint32(v))
	case 8:
		*buf = binary.LittleEndian.AppendUint64(*buf, v)
	default:
		// Padding of odd size.
		*buf = append(*buf, make([]byte, size)...)
	}
}

// validateTCArg checks that arg is a well-formed (detached) arg of its type.
func (target *Target) validateTCArg(arg Arg) error {
	d := target.tcDesc()
	if d == nil {
		return fmt.Errorf("no TC descriptions")
	}
	ctx := &validCtx{
		target:      target,
		args:        make(map[Arg]bool),
		uses:        make(map[Arg]Arg),
		currentCall: &Call{Meta: d.sendmsg},
	}
	return ctx.validateArg(arg, arg.Type(), arg.Dir())
}
