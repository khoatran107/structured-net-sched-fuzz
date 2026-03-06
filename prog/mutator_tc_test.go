// Copyright 2015 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package prog

import (
	"encoding/hex"
	"fmt"
	"math/rand"
	"testing"
)

// TestTcGenerateBlobFromDescription exercises tcGenerateBlobFromDescription for various (role, kind)
// pairs and prints the generated blobs. Run with: go test -v -run TestTcGenerateBlobFromDescription
func TestTcGenerateBlobFromDescription(t *testing.T) {
	target := InitTargetTest(t, "linux", "amd64")
	rs := rand.NewSource(0)
	r := newRand(target, rs)
	ct := target.DefaultChoiceTable()

	// Minimal prog - tcGenerateBlobFromDescription only needs p.Target, ct, corpus
	p := &Prog{Target: target}
	ctx := &mutator{
		p:      p,
		r:      r,
		ncalls: 1,
		ct:     ct,
		corpus: nil,
		opts:   DefaultMutateOpts,
	}

	// Test cases: (role, kind) where role=0 is qdisc, role=1 is class
	// kind is index into tcQdiscKindDefs
	testCases := []struct {
		role, kind uint64
		desc       string
	}{
		{tcRoleQdisc, 15, "htb qdisc (htb_policy)"},
		{tcRoleClass, 15, "htb class (htb_policy$class)"},
		{tcRoleQdisc, 18, "netem qdisc (tc_netem_message)"},
		{tcRoleQdisc, 0, "cake qdisc (cake_policy)"},
		{tcRoleClass, 26, "drr class (drr_policy)"},
		{tcRoleClass, 28, "qfq class (qfq_policy)"},
	}

	for _, tc := range testCases {
		t.Run(tc.desc, func(t *testing.T) {
			blob, ok := ctx.tcGenerateBlobFromDescription(tc.role, tc.kind)
			if !ok {
				t.Logf("role=%d kind=%d: no blob (policy type empty or generation failed)", tc.role, tc.kind)
				return
			}
			t.Logf("role=%d kind=%d len=%d hex=%s", tc.role, tc.kind, len(blob), hex.EncodeToString(blob))
		})
	}
}

// TestGenerateTcRunScenarioCall verifies the custom call generator produces valid programs.
func TestGenerateTcRunScenarioCall(t *testing.T) {
	target := InitTargetTest(t, "linux", "amd64")
	meta := target.SyscallMap["syz_tc_run_scenario"]
	if meta == nil {
		t.Skip("syz_tc_run_scenario not found")
	}
	if len(meta.Args) != 8 {
		t.Skipf("syz_tc_run_scenario has %d args, expected 8", len(meta.Args))
	}
	if target.TypeByName("tc_node_header") == nil {
		t.Skip("tc_node_header type not found")
	}
	topoPtrType, ok := meta.Args[0].Type.(*PtrType)
	if !ok {
		t.Skip("topology arg type invalid")
	}
	if _, ok := topoPtrType.Elem.(*ArrayType); !ok {
		t.Skip("topology arg type invalid")
	}
	rs := rand.NewSource(16) // 16 to return DRR
	r := newRand(target, rs)
	s := newState(target, target.DefaultChoiceTable(), nil)
	g := &Gen{r, s}
	c, _ := GenerateTcRunScenarioCall(g, meta)
	if c == nil {
		t.Fatal("GenerateTcRunScenarioCall returned nil")
	}
	if len(c.Args) != 8 {
		t.Fatalf("expected 8 args, got %d", len(c.Args))
	}
	tc := getTCArgs(c)
	if tc == nil {
		t.Fatal("getTCArgs failed")
	}
	topoArr, ok := tc.topology.Res.(*GroupArg)
	if !ok || len(topoArr.Inner) == 0 {
		t.Fatalf("topology empty or invalid")
	}
	if tc.blobLen.Val == 0 && len(topoArr.Inner) > 0 {
		t.Log("warning: blob_len is 0 but topology has nodes - root may have empty blob")
	}
	t.Logf("generated %d nodes, blob_len=%d", len(topoArr.Inner), tc.blobLen.Val)
	if tc.timeCnt.Val == 0 {
		t.Fatal("timeline should have at least 1 action")
	}
	p := &Prog{Target: target, Calls: []*Call{c}}
	t.Logf("generated call:\n%s", string(p.SerializeVerbose()))
}

// TestEnsureMinimalTimeline verifies that EnsureMinimalTimeline fixes empty timeline from generateArgs fallback.
func TestEnsureMinimalTimeline(t *testing.T) {
	target := InitTargetTest(t, "linux", "amd64")
	meta := target.SyscallMap["syz_tc_run_scenario"]
	if meta == nil {
		t.Skip("syz_tc_run_scenario not found")
	}
	// Create a call via generateArgs (simulate CustomCallGenerator returning nil).
	// We temporarily clear CustomCallGenerators so generateParticularCallUnsafe uses generateArgs.
	orig := target.CustomCallGenerators
	target.CustomCallGenerators = nil
	defer func() { target.CustomCallGenerators = orig }()

	rs := rand.NewSource(42)
	r := newRand(target, rs)
	s := newState(target, target.DefaultChoiceTable(), nil)
	calls := r.generateParticularCallUnsafe(s, meta)
	if len(calls) == 0 {
		t.Fatal("expected at least one call")
	}
	c := calls[len(calls)-1]
	if c.Meta.Name != syzTcRunScenarioName {
		t.Fatalf("expected syz_tc_run_scenario, got %s", c.Meta.Name)
	}
	tc := getTCArgs(c)
	if tc == nil {
		t.Fatal("getTCArgs failed")
	}
	if tc.timeCnt.Val == 0 {
		t.Error("EnsureMinimalTimeline should have fixed empty timeline (time_cnt=0)")
	}
	timelineArr, ok := tc.timeline.Res.(*GroupArg)
	if !ok || len(timelineArr.Inner) == 0 {
		t.Error("timeline should have at least 1 act_traffic after EnsureMinimalTimeline")
	}
}

// Example-style output for manual inspection. Run: go test -v -run TestTcGenerateBlobFromDescription/htb
func TestTcGenerateBlobFromDescription_ManualInspect(t *testing.T) {
	target := InitTargetTest(t, "linux", "amd64")
	rs := rand.NewSource(42)
	r := newRand(target, rs)
	ct := target.DefaultChoiceTable()
	p := &Prog{Target: target}
	ctx := &mutator{p: p, r: r, ncalls: 1, ct: ct, corpus: nil, opts: DefaultMutateOpts}

	// Try a few (role, kind) and print
	for _, pair := range []struct{ role, kind uint64 }{
		{tcRoleQdisc, 15}, // htb
		{tcRoleClass, 15},
		{tcRoleQdisc, 18}, // netem
	} {
		blob, ok := ctx.tcGenerateBlobFromDescription(pair.role, pair.kind)
		fmt.Printf("role=%d kind=%d ok=%v len=%d\n", pair.role, pair.kind, ok, len(blob))
		if ok {
			fmt.Printf("  hex: %s\n", hex.EncodeToString(blob))
		}
	}
}
