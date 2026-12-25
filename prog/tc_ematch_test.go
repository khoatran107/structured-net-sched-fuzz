// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package prog

import (
	"encoding/binary"
	"testing"
)

// TestTCEmatchTrees checks that sanitized ematch trees satisfy tcf_em_tree_validate
// and that all supported ematch kinds (and containers/inversion) are generated.
func TestTCEmatchTrees(t *testing.T) {
	target, rs, iters := initTCTest(t)
	seen := map[string]int{}
	inverted := 0
	r := newRand(target, rs)
	d := target.tcDesc()
	for i := 0; i < iters*10; i++ {
		g := r.newTCGen(&TCTree{}, 0)
		f := &TCFilter{Kind: "basic"}
		f.Options = g.options(d.filterKinds, d.filterKindIdx[f.Kind], nil, nil)
		g.saneFilter(f, false)
		{
			ForeachSubArg(f.Options, func(arg Arg, _ *ArgCtx) {
				u, ok := arg.(*UnionArg)
				if !ok || u.Option.Type().Name() == "" {
					return
				}
				name := u.Type().(*UnionType).Fields[u.Index].Name
				if name != "TCA_BASIC_EMATCHES" {
					return
				}
				hdr := tcArgField(u, "payload")
				arr := tcAttrArray(hdr)
				if arr == nil {
					return
				}
				var nmatches uint64
				var list *GroupArg
				for _, e := range arr.Inner {
					eu := e.(*UnionArg)
					switch eu.Type().(*UnionType).Fields[eu.Index].Name {
					case "TCA_EMATCH_TREE_HDR":
						nmatches = tcGet(tcAttrPayload(e), "nmatches")
					case "TCA_EMATCH_TREE_LIST":
						list = tcAttrArray(tcAttrPayload(e))
					}
				}
				if list == nil {
					return
				}
				if int(nmatches) != len(list.Inner) {
					t.Fatalf("nmatches %v != %v matches", nmatches, len(list.Inner))
				}
				for idx, m := range list.Inner {
					mu := m.(*UnionArg)
					kind := mu.Type().(*UnionType).Fields[mu.Index].Name
					seen[kind]++
					if typ := tcGet(m, "nla_type"); typ != uint64(idx+1) {
						t.Fatalf("match %v: nla_type %v", idx, typ)
					}
					flags := tcGet(m, "payload", "header", "flags")
					if flags&3 == 3 || (idx == len(list.Inner)-1) != (flags&3 == 0) {
						t.Fatalf("match %v/%v: bad relation flags %#x", idx, len(list.Inner), flags)
					}
					if flags&4 != 0 {
						inverted++
					}
					if kind == "TCF_EM_CONTAINER" {
						data := tcGetData(tcArgField(m, "payload", "payload"))
						if len(data) < 4 {
							t.Fatalf("short container payload %v", data)
						}
						ref := binary.LittleEndian.Uint32(data)
						if ref <= uint32(idx) || ref >= uint32(nmatches) {
							t.Fatalf("container %v/%v: bad ref %v", idx, nmatches, ref)
						}
					}
				}
			})
		}
	}
	for _, kind := range []string{"TCF_EM_CMP", "TCF_EM_NBYTE", "TCF_EM_U32", "TCF_EM_META",
		"TCF_EM_TEXT", "TCF_EM_CANID", "TCF_EM_CONTAINER"} {
		if seen[kind] == 0 {
			t.Errorf("ematch kind %v is never generated (seen: %v)", kind, seen)
		}
	}
	if inverted == 0 {
		t.Errorf("inverted matches are never generated")
	}
}
