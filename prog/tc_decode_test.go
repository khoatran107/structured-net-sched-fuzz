// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package prog

import (
	"bytes"
	"encoding/hex"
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

// Real messages captured from iproute2 with tools/syz-tcseed/capture/nlshim.c.
var tcDecodeFixtures = []struct {
	name, msg string
}{
	{
		// tc qdisc add dev lo root handle 1: htb
		name: "htb",
		msg: "48000000240005065d852e6b00000000000000000100000000000100ffffffff00000000" +
			"08000100687462001c00020018000200030000000a000000000000000000000000000000",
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
		if m.Stats.Penalty != 0 {
			t.Errorf("%v: lossy decoding: %+v", test.name, m.Stats)
		}
		if got := EncodeTCAttrs(m.Attrs); !bytes.Equal(got, data[36:]) {
			t.Errorf("%v: re-encoded attrs differ:\n%x\n%x", test.name, got, data[36:])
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
