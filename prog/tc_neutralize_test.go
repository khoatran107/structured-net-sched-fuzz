// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package prog

import (
	"fmt"
	"strings"
	"testing"
)

// TestTCNeutralizeActionIndexes checks the neutralization of the tc action index livelock
// (see tcLivelockActionIndexes) done by the linux target's Neutralize callback.
func TestTCNeutralizeActionIndexes(t *testing.T) {
	target, _, _ := initTCTest(t)
	gact := func(prio, index int) string {
		return fmt.Sprintf("@m_gact={0x4c, 0x%x, 0x0, 0x0, {{0x9}, {0x1c, 0x2, 0x0, 0x1, "+
			"[@TCA_GACT_PARMS={0x18, 0x2, {0x%x, 0x1, 0x1, 0x4, 0x1}}]}, {0x5, 0x6, \"cf\"}, "+
			"{0xc, 0x7, {0x0, 0x1}}, {0xc, 0x8, {0x1, 0x1}}}}", prio, index)
	}
	csum := func(prio, index int) string {
		return fmt.Sprintf("@m_csum={0x4c, 0x%x, 0x0, 0x0, {{0x9}, {0x20, 0x2, 0x0, 0x1, "+
			"[@TCA_CSUM_PARMS={0x1c, 0x1, {{0x%x, 0x1, 0x1, 0x4, 0x1}, 0x2}}]}, {0x5, 0x6, \"cf\"}, "+
			"{0xc, 0x7, {0x0, 0x1}}, {0xc, 0x8, {0x1, 0x1}}}}", prio, index)
	}
	filter := func(acts ...string) string {
		return "@newtfilter={0x0, 0x2c, 0x601, 0x0, 0x0, {0x0, 0x0, 0x0, 0x1, {}, {0x0, 0x1}, {0x8, 0x1}}, " +
			"[@filter_kind_options=@f_matchall={{0xd}, {0x0, 0x2, [@TCA_MATCHALL_ACT={0x0, 0x2, [" +
			strings.Join(acts, ", ") + "]}]}}]}"
	}
	action := func(acts ...string) string {
		return "@newtaction={0x0, 0x30, 0x601, 0x0, 0x0, {}, [{0x0, 0x1, [" + strings.Join(acts, ", ") + "]}]}"
	}
	tests := []struct {
		msg  string
		want []uint64
	}{
		// Same explicit index of two gact actions; the single csum keeps its index.
		{filter(gact(1, 7), csum(2, 9), gact(3, 7)), []uint64{0, 9, 0}},
		// Auto-allocated index (0) and an explicit index that equals it.
		{filter(gact(1, 0), gact(2, 1)), []uint64{0, 0}},
		// Different explicit indexes are neutralized as well (one could be auto-allocated).
		{filter(gact(1, 3), gact(2, 4)), []uint64{0, 0}},
		// Different kinds: no conflict.
		{filter(gact(1, 7), csum(2, 7)), []uint64{7, 7}},
		// RTM_NEWACTION retries -EAGAIN a bounded number of times: left as is.
		{action(gact(1, 7), gact(2, 7)), []uint64{7, 7}},
	}
	for i, test := range tests {
		text := "r0 = socket$nl_route(0x10, 0x3, 0x0)\n" +
			"sendmsg$nl_route_sched(r0, &(0x7f0000000000)={0x0, 0x0, &(0x7f0000000040)={&(0x7f0000000080)=" +
			test.msg + ", 0x0}, 0x1, 0x0, 0x0, 0x0}, 0x0)\n"
		p, err := target.Deserialize([]byte(text), NonStrict)
		if err != nil {
			t.Fatalf("test #%v: failed to deserialize: %v\n%s", i, err, text)
		}
		d := target.tcDesc()
		var got []uint64
		ForeachArg(p.Calls[1], func(arg Arg, _ *ArgCtx) {
			if u, ok := arg.(*UnionArg); ok && u.Type() == d.actions {
				for _, v := range tcActionIndexes(u) {
					got = append(got, v.Val)
				}
			}
		})
		if fmt.Sprint(got) != fmt.Sprint(test.want) {
			t.Errorf("test #%v: indexes %v, want %v\n%s", i, got, test.want, p.Serialize())
		}
		// Neutralization is idempotent.
		if target.NeutralizeTCActionIndexes(p.Calls[1]) {
			t.Errorf("test #%v: second neutralization changed the call", i)
		}
	}
}
