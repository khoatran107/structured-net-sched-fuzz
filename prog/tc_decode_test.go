// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package prog

import (
	"bytes"
	"encoding/hex"
	"math/rand"
	"testing"
)

// TestTCDecodeRoundTrip generates random typed kind options, serializes them,
// decodes the bytes and checks that the decoded arg serializes to the same bytes.
func TestTCDecodeRoundTrip(t *testing.T) {
	target, rs, iters := initTCTest(t)
	d := target.tcDesc()
	r := newRand(target, rs)
	ct := target.DefaultChoiceTable()
	unions := []*UnionType{d.qdiscKinds, d.classKinds, d.filterKinds, d.actions,
		d.qdiscAttrs, d.classAttrs, d.filterAttrs}
	total, exact := 0, 0
	for i := 0; i < iters*5; i++ {
		u := unions[i%len(unions)]
		s := newState(target, ct, nil)
		arg, _ := r.generateArg(s, u, DirIn)
		tcDetachArg(arg, 1)
		tcAssignSizes(target, arg)
		data := EncodeTCArg(arg)
		if uint64(len(data)) != arg.Size() {
			t.Fatalf("encoded %v bytes, arg size %v: %x\n%v", len(data), arg.Size(), data, tcArgString(target, arg))
		}
		dec, n, stats, err := target.DecodeTCArg(u, data)
		if err != nil {
			t.Fatalf("decode failed: %v\n%v", err, hex.EncodeToString(data))
		}
		if err := target.validateTCArg(dec); err != nil {
			t.Fatalf("decoded arg is invalid: %v", err)
		}
		total++
		got := EncodeTCArg(dec)
		if n != len(data) || !bytes.Equal(got, data) {
			// Random args may be ambiguous or not representable (e.g. a random
			// attribute payload that is shorter than its own header), allow a few.
			t.Logf("mismatch (n=%v/%v, stats %+v) %v:\n%v\n%v", n, len(data), stats,
				u.Fields[arg.(*UnionArg).Index].Name, hex.EncodeToString(data), hex.EncodeToString(got))
			continue
		}
		exact++
	}
	t.Logf("%v/%v exact round trips", exact, total)
	if exact*100 < total*95 {
		t.Fatalf("too many round trip mismatches: %v/%v exact", exact, total)
	}
}

// Real messages sent by iproute2 6.15 (captured with tools/syz-tcseed/capture/nlshim.c,
// all of them were accepted by the kernel).
var tcDecodeFixtures = []struct {
	name, cmd, msg string
	// penalty is the expected number of lossy decisions (NLA_F_NESTED flags on plain
	// nlattr types, synthesized attributes, ...). With 0 the attributes must re-encode
	// into exactly the same bytes.
	penalty int
}{
	{
		name: "htb",
		cmd:  "tc qdisc add dev lo root handle 1: htb",
		msg: "48000000240005065d852e6b00000000000000000100000000000100ffffffff0000000008000100687462001c000200" +
			"18000200030000000a000000000000000000000000000000",
		penalty: 0,
	},
	{
		name: "pedit",
		cmd:  "tdc actions/pedit.json 319a",
		msg: "7800000030000506a7912e6b000000000000000064000100600001000a00010070656469740000005000028034000400" +
			"00000000000000000000000000000000000000000100000000ffffff0a00000008000000000000000000000000000000" +
			"180005801400068006000100020000000600020000000000",
		penalty: 4,
	},
	{
		name: "police",
		cmd:  "tdc actions/police.json cdd7",
		msg: "8000000030000506ba912e6b00000000000000006c000100680001000b000100706f6c6963650000580002803c000100" +
			"010000000100000000000000000000000000000000000000000000000000000000000000000000000000000000000000" +
			"00000000000000000c000a00e8030000000000000c000b0008af2f0000000000",
		penalty: 5,
	},
	{
		name: "flower",
		cmd:  "tdc filters/flower.json 2ff3",
		msg: "740000002c000506f5912e6b000000000000000009000000fffffffff2ffffff080001000b000100666c6f7765720000" +
			"44000200300003002c0001000900010067616374000000001c0002801800020000000000000000000000000000000000" +
			"0000000008001600000000000600080008000000",
		penalty: 3,
	},
	{
		name: "u32",
		cmd:  "tdc filters/u32.json afa9",
		msg: "8c0000002c0005060b922e6b00000000000000000a00000000000000f2ffffff08000100080001007533320060000200" +
			"0800010001000100300007002c0001000900010067616374000000001c00028018000200000000000000000000000000" +
			"00000000000000002400050001000100000000000000000000000000ffffffff7f0000010c00000000000000",
		penalty: 3,
	},
	{
		name: "netem",
		cmd:  "tdc qdiscs/netem.json cb28",
		msg: "4c00000024000506aa922e6b00000000000000000b00000000000100ffffffff000000000a0001006e6574656d000000" +
			"1c00020000000000e803000000000000000000000000000000000000",
		penalty: 0,
	},
	{
		name: "taprio",
		cmd:  "tdc qdiscs/taprio.json ba39",
		msg: "c800000024000506bc922e6b00000000000000000a00000000000100ffffffff000000000b00010074617072696f0000" +
			"98000200080005000b00000008000a000100000056000100030202010002020202020202020202020200010001000100" +
			"000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000" +
			"0000000000000000000000000c00030000ca9a3b00000000200002801c00010005000200000000000800030001000000" +
			"08000400e0930400",
		penalty: 1,
	},
}

func TestTCDecodeFixtures(t *testing.T) {
	target, _, _ := initTCTest(t)
	for _, test := range tcDecodeFixtures {
		data, err := hex.DecodeString(test.msg)
		if err != nil {
			t.Fatal(err)
		}
		m, err := target.DecodeTCMsg(data)
		if err != nil {
			t.Fatalf("%v: %v", test.name, err)
		}
		if m.Stats.Penalty != test.penalty {
			t.Errorf("%v: penalty %+v, want %v", test.name, m.Stats, test.penalty)
		}
		hdr := 36
		if m.Op == "newtaction" {
			hdr = 20
		}
		got := EncodeTCAttrs(m.Attrs)
		if test.penalty == 0 && !bytes.Equal(got, data[hdr:]) {
			t.Errorf("%v: re-encoded attrs differ:\n%x\n%x", test.name, got, data[hdr:])
		}
		// Whatever was lossy, the result must be a valid tree element.
		asm := target.NewTCAssembler(0)
		if m.Op != "newtaction" && m.Op != "newqdisc" {
			continue
		}
		if err := asm.Add(m); err != nil {
			t.Errorf("%v: assemble: %v", test.name, err)
			continue
		}
		for _, tree := range asm.Trees(true) {
			if _, err := target.LowerTCTree(rand.NewSource(0), tree); err != nil {
				t.Errorf("%v: lower: %v", test.name, err)
			}
		}
	}
}

func TestTCDecodeUnknownAttr(t *testing.T) {
	target, _, _ := initTCTest(t)
	d := target.tcDesc()
	// TCA_KIND "pfifo", TCA_OPTIONS {limit 100}, unknown attribute 0x77.
	data, _ := hex.DecodeString("0a00010070666966" + "6f000000" + "0800020064000000" + "0800770001000000")
	arr := tcStructFieldType(d.msg.Fields[d.opIdx["newqdisc"]].Type.(*StructType), "attrs")
	arg, n, stats, err := target.DecodeTCArg(arr, data)
	if err != nil {
		t.Fatal(err)
	}
	if n != len(data) || stats.Dropped != 1 {
		t.Fatalf("n=%v stats=%+v", n, stats)
	}
	if got := len(arg.(*GroupArg).Inner); got != 1 {
		t.Fatalf("got %v attrs, want 1", got)
	}
}
